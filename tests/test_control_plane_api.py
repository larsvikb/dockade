# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the control plane's request-handling flow
(``control-plane/app.py`` and the ``api_*`` surfaces it mounts): the ``authorize``
handler's allow/deny/hold orchestration (including the timeout-defaults-to-deny path
and the resolve-wakes-the-waiter handshake), the ``resolve`` handler (persist-writes-a-
rule, bad-action, and the already-resolved race), and the seed's load at boot.

Feasible dependency-free because the FastAPI stub (``tests/_loader.py``) leaves
the decorated handlers as plain callables, so we invoke ``authorize`` / ``resolve``
directly with stub pydantic models. The hold handshake uses a real background
thread; ``HOLD_TIMEOUT`` is shortened per-test so a bug fails fast instead of
blocking the default 120s."""
from __future__ import annotations

import ast
import asyncio
import atexit
import contextlib
import importlib.util
import inspect
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import typing
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

_TMP = tempfile.mkdtemp(prefix="dockade-cp-api-test-")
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
    load_outcomes,
    use_control_store,
)

cp = load_control_plane()


def setUpModule():
    use_control_store(cp, _DB, _SEED)


# The client class these tests decide as, and an address that maps to it under the
# default CIDR map. Rules are scoped to a class, so a test that writes one and a
# request that must match it have to agree — naming both here keeps that agreement in
# one place rather than in every fixture.
CLASS = cp.store.LEGACY_CLIENT_CLASS
CLASS_IP = "172.30.0.130"

#: The whole of what every refusal of a seed rule tells the operator to do. The page's
#: copies are held to the same words in tests/test_control_plane_ui_js.py.
SEED_RULE_CHANGE = (
    "Editing policies/egress-allowlist.txt and rebuilding changes only a fresh store; "
    "changing or retiring a seed rule on an existing store takes a migration shipped "
    "with the code.")

#: Every module that answers a request, as one text: app.py and the ``api_*`` surfaces
#: it mounts. For the source-reading guards, which must see every handler wherever it
#: lives — a glob, so a new surface module is covered without being registered here.
_HANDLER_SOURCE = "\n".join(
    p.read_text() for p in [*sorted((ROOT / "control-plane").glob("api_*.py")),
                            ROOT / "control-plane" / "app.py"])


def _set_rules(rules):
    """(pattern, action) tuples, or (pattern, action, client_class) where the class
    is what a test is actually about."""
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM rules")
        conn.executemany(
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?, 'test', 0, ?)",
            [r if len(r) == 3 else (*r, CLASS) for r in rules])
        conn.commit()


def _clear_all():
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM rules")
        conn.execute("DELETE FROM leases")
        conn.execute("DELETE FROM tool_rules")
        conn.execute("DELETE FROM tool_pins")
        conn.execute("DELETE FROM mcp_servers")
        conn.execute("DELETE FROM approvals")
        conn.execute("DELETE FROM tool_approvals")
        conn.execute("DELETE FROM tool_call_tokens")
        conn.execute("DELETE FROM repo_rules")
        conn.execute("DELETE FROM repo_leases")
        conn.execute("DELETE FROM repo_approvals")
        conn.execute("DELETE FROM push_approvals")
        conn.execute("DELETE FROM push_rules")
        conn.execute("DELETE FROM audit")
        conn.commit()
    cp.holds._PENDING_EVENTS.clear()
    cp.holds._PENDING_CLIENT.clear()
    cp.holds._PENDING_WAITERS.clear()
    cp.holds._PENDING_DEADLINE.clear()
    cp.holds._GROUPS.clear()
    # Module state like those above, and reset for the same reason: it is
    # process-lifetime by design, which across tests means it leaks.
    cp.holds._SATURATION.update(count=0, last_ts=None, last_scope=None, last_host=None,
                          acked=0, acked_ts=None)
    cp.inventory._SEEN.clear()


def _auth_req(host, **kw):
    """An /authorize request that classifies as ``CLASS`` unless a test says otherwise.

    The client defaults to a real sandbox-net address rather than being left unset,
    because the class is derived from it, and a request with no client is refused before
    any rule is read (``NoClientTests``)."""
    kw.setdefault("client", CLASS_IP)
    return cp.api_authorize.AuthorizeRequest(host=host, **kw)


#: Self-reported values a caller could send to make a stored actor read as if it
#: asserted a field: task 420's two examples, a value ending in a backslash, one made of
#: quotes, backslash-quote together, and a tab and an ESC, which h11 lets through;
#: and an empty one, which h11 delivers too and which writes no field. ActorTests.HOSTILE
#: (tests/test_task_registry_operator.py) holds the same values for the registry.
HOSTILE_ACTOR_VALUES = (
    "http://x via-ui=10.9.9.9", 'curl" via-ui=10.9.9.9', "curl\\", '"""',
    '\\" via-ui=10.9.9.9 \\"', "a\tb", "a\x1b[31mb", "")


class _FakeRequest:
    """Stand-in for the Starlette Request that ``resolve`` reads provenance from
    (``_actor``). Headers are lowercased like Starlette's case-insensitive mapping.

    ``is_disconnected`` is here for ``approvals_stream``, the one handler that reads
    the connection rather than the request: still connected unless a test says
    otherwise, which is what makes the stream produce a tick to assert on."""

    def __init__(self, peer="172.31.0.3", headers=None, disconnected=False):
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.headers = types.SimpleNamespace(get=self._headers.get)
        self.client = types.SimpleNamespace(host=peer) if peer else None
        self._disconnected = disconnected

    async def is_disconnected(self):
        return self._disconnected


def _resolve(approval_id, action, request=None, **fields):
    """resolve() with a default request, so tests that don't care about provenance
    stay readable. Extra kwargs go on the ResolveRequest (e.g. ``pattern=``)."""
    return cp.api_approvals.resolve(
        approval_id, cp.api_approvals.ResolveRequest(action=action, **fields),
        request if request is not None else _FakeRequest())


# Held hosts too long to be rules: a 259-character name, over the 253 a name may have
# with or without a leading dot, and one with a 64-character label, over the 63 a label
# may have, whose registrable domain is fine.
LONG_NAME = "a" * 129 + "." + "b" * 129
LONG_LABEL = "x" * 64 + ".example.com"


def _hold(host, approval_id="hold-1", client=None, client_class=CLASS):
    """Register an INDEPENDENT pending approval with no blocked authorize() behind it:
    the durable row plus the in-process slot ``resolve`` looks for. Enough for every
    resolve-side assertion, and no thread to wait on — the wake path has its own tests.

    The in-process half goes through the REAL ``_reserve_hold`` rather than assigning
    to the registries by hand. It used to do the latter, and when the registry grew a
    waiter count and a group key the fixture kept building a half-registered hold that
    the production code would never produce — tests passing against a state that cannot
    occur.

    ``client`` defaults to the approval id — unique, therefore a distinct group key —
    so two ``_hold``s on the same host are two cards. Callers that want them GROUPED
    (which is what a real duplicate does) pass the same client explicitly.

    ``client_class`` is stored EXPLICITLY rather than derived from that client, and
    defaults to a real one: a persist needs a class to scope the rule to, so leaving it
    NULL would make every ``*_persist`` test exercise the unclassified refusal instead
    of the write it means to assert. Tests about that refusal pass None."""
    with cp.store._connect() as conn:
        conn.execute(
            "INSERT INTO approvals(id, ts, host, client, client_class, status) "
            "VALUES (?,?,?,?,?, 'pending')",
            (approval_id, time.time(), host,
             approval_id if client is None else client, client_class))
        conn.commit()
    cp.holds._reserve_hold(approval_id, threading.Event(),
                     approval_id if client is None else client, host)
    return approval_id


class _FailsTheApprovalsInsert:
    """A real connection that refuses one statement: the approvals INSERT.

    Wrapped rather than counted. Failing the Nth ``_connect`` would pass vacuously the
    day ``policy._decide`` opens a second one — the reservation would never be reached,
    the registries would be empty for the wrong reason, and the test would still be
    green. Naming the statement pins the failure to the window the guard is about.

    ``__enter__`` returns SELF, not the wrapped connection: ``sqlite3``'s own returns
    the connection, and delegating to it would hand the caller an unguarded handle."""

    def __init__(self, conn):
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def execute(self, sql, *args, **kwargs):
        if "INSERT INTO approvals" in sql:
            raise sqlite3.OperationalError("disk I/O error")
        return self._conn.execute(sql, *args, **kwargs)


def _rules():
    with cp.store._connect() as conn:
        return {(r["pattern"], r["action"]) for r in
                conn.execute("SELECT pattern, action FROM rules")}


class _WritesAfterTheRead:
    """A real connection that, right after the first statement starting with
    ``after``, runs ``statement`` from a second connection: another writer trying to
    land between a handler's read and its write. Appends to ``landed`` whether it did.

    Wraps the connection rather than patching it: sqlite3.Connection.execute is
    read-only, so the write has to be injected from outside the object."""

    def __init__(self, conn, after, statement, params, landed):
        object.__setattr__(self, "_conn", conn)
        object.__setattr__(self, "_hook", (after, statement, params, landed))

    def execute(self, sql, *a):
        cur = self._conn.execute(sql, *a)
        after, statement, params, landed = self._hook
        if not landed and sql.startswith(after):
            # No busy wait: against the handler's lock this must fail now, not stall
            # for store._connect's timeout.
            other = sqlite3.connect(cp.store.DB_PATH, timeout=0)
            try:
                other.execute(statement, params)
                other.commit()
                landed.append(True)
            except sqlite3.OperationalError as e:
                # Only the lock counts: a renamed table or a moved DB_PATH would
                # otherwise pass without the fix.
                if e.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY:
                    raise
                landed.append(False)
            finally:
                other.close()
        return cur

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __setattr__(self, name, value):
        setattr(self._conn, name, value)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)


@contextlib.contextmanager
def _write_after_the_read(after, statement, params=()):
    """While open, every ``store._connect`` is a ``_WritesAfterTheRead``. Yields the
    list the hook appends to: empty if it never fired, else ``[landed]``."""
    landed = []
    real_connect = cp.store._connect
    with mock.patch.object(
            cp.store, "_connect",
            lambda: _WritesAfterTheRead(real_connect(), after, statement, params,
                                        landed)):
        yield landed


def _without_comments(ddl):
    """``ddl`` with its whole-line ``--`` comments dropped, for a migration helper's
    check that a cut DDL lacks a later column: a comment may name any column, and only
    the column lines are the guard's business."""
    return re.sub(r"(?m)^[ \t]*--.*\n", "", ddl)


class _SteppedClock:
    """Stands in for ``time`` in the modules that hold requests: a wall clock a test
    can step, and a steady one that only ``pass_time`` moves."""

    def __init__(self):
        self.wall, self.steady = 1_800_000_000.0, 5_000.0

    def time(self):
        return self.wall

    def monotonic(self):
        return self.steady

    def pass_time(self, seconds, wall_step):
        """``seconds`` go by, and the wall clock is set off by ``wall_step`` besides."""
        self.steady += seconds
        self.wall += seconds + wall_step


@contextlib.contextmanager
def _clocked_holds(on_first_wait=lambda: None):
    """Holds of 120 s on a ``_SteppedClock``, whose waits return at once, unanswered:
    yields the clock and the timeouts waited, in the order the waits began.
    ``on_first_wait`` runs inside the first, where a joiner can be sent in while the
    card is still open. Only the holding modules' names are replaced, so a poll or a
    thread elsewhere keeps the real clock and events."""
    clock, waits = _SteppedClock(), []

    class Event(threading.Event):
        def wait(self, timeout=None):
            waits.append(timeout)
            if len(waits) == 1:
                on_first_wait()
            return False

    with contextlib.ExitStack() as patches:
        for module in (cp.holds, cp.api_authorize):
            patches.enter_context(mock.patch.object(module, "time", clock))
            patches.enter_context(mock.patch.object(
                module, "threading", types.SimpleNamespace(Event=Event)))
        patches.enter_context(mock.patch.object(cp.holds, "HOLD_TIMEOUT", 120.0))
        yield clock, waits


#: What happens to the clocks under a waiting card of ``_clocked_holds``: the seconds
#: that go by, the wall clock's step besides, and what is then left to wait. The last
#: is a card past its deadline that no waiter has expired yet.
CLOCK_CASES = ((5.0, -60.0, 115.0), (5.0, 60.0, 115.0), (125.0, 0.0, 0.0))


class _CPTestCase(unittest.TestCase):
    """Fresh schema + empty tables per test, and ``_audit`` muted by default — it
    prints the ``make logs-cp`` live feed to stdout, which is noise for a test about
    decision logic, and its DB write is a side effect orthogonal to that.

    A subclass that is ABOUT what lands in the table sets ``audits = True`` and gets
    the real writer. That distinction has to be a switch rather than a second base
    class: the columns a row carries are worth asserting on the way THROUGH the write,
    since a kwarg that reaches ``_audit`` and not the INSERT would satisfy a
    mock-based assertion and leave the column empty."""

    #: Whether this test's audit rows are real. See the class docstring.
    audits = False

    def setUp(self):
        cp.store._init_db()
        _clear_all()
        if not self.audits:
            patch = mock.patch.object(cp.store, "_audit")
            patch.start()
            self.addCleanup(patch.stop)


class AuthorizeDecisionTests(_CPTestCase):
    def test_allow_rule_returns_allow_without_holding(self):
        _set_rules([("example.com", "allow")])
        resp = cp.api_authorize.authorize(_auth_req("example.com"))
        self.assertEqual(resp.decision, "allow")
        self.assertIsNone(resp.refusal)
        # An allow decision must not create an approval row.
        self.assertEqual(cp.holds._list_pending(), [])

    def test_block_rule_returns_deny(self):
        _set_rules([("blocked.com", "block")])
        resp = cp.api_authorize.authorize(_auth_req("blocked.com"))
        self.assertEqual(resp.decision, "deny")
        # An answer: the proxy's 403, which tells the agent to stop.
        self.assertEqual(resp.refusal, "policy")

    def test_over_cap_hold_fails_closed_immediately(self):
        # With every hold slot taken, an unmatched host must deny at once (not block).
        _hold("held.example")
        saved = cp.holds.MAX_PENDING
        cp.holds.MAX_PENDING = 1
        try:
            start = time.monotonic()
            resp = cp.api_authorize.authorize(_auth_req("unknown.com", client="a"))
            elapsed = time.monotonic() - start
        finally:
            cp.holds.MAX_PENDING = saved
        self.assertEqual(resp.decision, "deny")
        self.assertIn("hold capacity exceeded", resp.reason)
        self.assertLess(elapsed, 1.0)                      # did not block
        # Nobody decided it, so not an answer: the proxy's 503, ask again later.
        self.assertEqual(resp.refusal, "busy")

    def test_a_global_cap_of_zero_is_answered_as_policy(self):
        # It refuses every hold and never clears, so an answer: the proxy's 403.
        with mock.patch.object(cp.holds, "MAX_PENDING", 0), \
                mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05):
            resp = cp.api_authorize.authorize(_auth_req("unknown.com", client="a"))
        self.assertEqual(
            (resp.decision, resp.refusal, resp.reason),
            ("deny", "policy", "hold capacity exceeded (global cards, 0 at once; "
                               "refuses every hold) — fail-closed"))
        self.assertEqual(cp.holds._list_pending(), [])
        [call] = cp.store._audit.call_args_list
        self.assertEqual((call.args, call.kwargs["host"], call.kwargs["reason"]),
                         (("deny",), "unknown.com", resp.reason))

    def test_a_failed_store_write_does_not_leak_the_hold_slot(self):
        # The slot is reserved BEFORE the approvals row is written, so a store failure
        # in between used to leave it registered for the life of the process — and the
        # leaked _GROUPS entry was the sharp end: every later request for the same
        # (client, host, port, proto) joined a card with no row and no waiter behind
        # it, blocked out the original window, default-denied with a reason that reads
        # as operator inaction, and never appeared on anyone's screen. That destination
        # became permanently un-decidable, and MAX_WAITERS of them fail every sandbox's
        # holds closed until a restart.
        real = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _FailsTheApprovalsInsert(real())), \
                self.assertRaises(sqlite3.OperationalError):
            cp.api_authorize.authorize(_auth_req("unknown.com", client=CLASS_IP))

        # Every registry, because a partial release is the same defect wearing fewer
        # entries — and _GROUPS is the one that decides whether the next request for
        # this host gets a card or inherits a phantom.
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(cp.holds._PENDING_WAITERS, {})
        self.assertEqual(cp.holds._PENDING_CLIENT, {})
        self.assertEqual(cp.holds._PENDING_DEADLINE, {})
        self.assertEqual(cp.holds._GROUPS, {})

    def test_a_hold_after_a_failed_store_write_still_gets_its_own_card(self):
        # The consequence, asserted from the outside: with the slot released the next
        # request raises a REAL card rather than joining the leaked one. Without the
        # release this call blocks for the full window and returns a timeout deny, so
        # the short timeout here is what keeps the failure fast instead of a hang.
        real = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _FailsTheApprovalsInsert(real())), \
                self.assertRaises(sqlite3.OperationalError):
            cp.api_authorize.authorize(_auth_req("unknown.com", client=CLASS_IP))

        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 0.05
        try:
            resp = cp.api_authorize.authorize(_auth_req("unknown.com", client=CLASS_IP))
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(resp.decision, "deny")
        self.assertIn("timeout", resp.reason)
        # A row exists at all, which is what says a card was raised for the second
        # request rather than it silently inheriting the first one's slot.
        with cp.store._connect() as conn:
            statuses = [r[0] for r in conn.execute(
                "SELECT status FROM approvals WHERE host='unknown.com'").fetchall()]
        self.assertEqual(statuses, ["expired"])

    def test_hold_times_out_to_deny(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 0.05
        try:
            resp = cp.api_authorize.authorize(_auth_req("slow.com", client="a"))
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(resp.decision, "deny")
        self.assertIn("timeout", resp.reason)
        self.assertEqual(resp.refusal, "unanswered")
        # The approval row is left as 'expired', not stuck 'pending'.
        with cp.store._connect() as conn:
            statuses = [r[0] for r in conn.execute(
                "SELECT status FROM approvals WHERE host='slow.com'").fetchall()]
        self.assertEqual(statuses, ["expired"])


class HoldHandshakeTests(_CPTestCase):
    """The full hold path: a blocked authorize is woken by a human resolve."""

    def _authorize_in_thread(self, host, client=CLASS_IP):
        result = {}

        def worker():
            result["resp"] = cp.api_authorize.authorize(_auth_req(host, client=client))

        t = threading.Thread(target=worker)
        t.start()
        # Wait for the pending approval to register.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pending = cp.holds._list_pending()
            if pending:
                return t, result, pending[0]["id"]
            time.sleep(0.01)
        t.join(1)
        raise AssertionError("approval never became pending")

    def test_allow_persist_wakes_waiter_and_writes_rule(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = self._authorize_in_thread("newsite.com")
            resolve_resp = _resolve(approval_id, "allow_persist")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertFalse(t.is_alive())
        self.assertEqual(result["resp"].decision, "allow")
        self.assertIsNone(result["resp"].refusal)
        self.assertTrue(resolve_resp.args[0]["ok"])
        # persist wrote an operator allow rule, so a re-decide skips the hold.
        self.assertEqual(cp.policy._decide("newsite.com", CLASS)[0], "allow")

    def test_deny_once_wakes_waiter_without_writing_rule(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = self._authorize_in_thread("nope.com")
            _resolve(approval_id, "deny_once")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertFalse(t.is_alive())
        self.assertEqual(result["resp"].decision, "deny")
        # A human's no is an answer, as a rule's is.
        self.assertEqual(result["resp"].refusal, "policy")
        # deny_once must NOT persist a rule — the host stays held next time.
        self.assertEqual(cp.policy._decide("nope.com", CLASS)[0], "hold")


class DuplicateHoldTests(_CPTestCase):
    """Grouping through the real ``authorize`` path, which is the only place its
    concurrency shows: N blocked workers, one card, one decision, N audit lines."""

    def _authorize_many(self, n, host, client=CLASS_IP, urls=None):
        """Start n concurrent authorize() calls for the same request. Returns the
        threads and a results list that fills in as each returns."""
        results = [None] * n

        def worker(i):
            results[i] = cp.api_authorize.authorize(_auth_req(
                host, client=client, url=(urls[i] if urls else None)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        return threads, results

    def _await_card(self, requests):
        """Wait for exactly one pending card carrying ``requests`` blocked waiters."""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pending = cp.holds._list_pending()
            if len(pending) == 1 and pending[0]["requests"] == requests:
                return pending[0]
            time.sleep(0.01)
        raise AssertionError(
            f"never saw one card with {requests} waiters; saw {cp.holds._list_pending()}")

    def test_four_retries_raise_one_card_that_says_it_is_four_requests(self):
        # The motivating case. Before grouping this was four cards, and with the
        # per-client cap at 4 the fifth retry was refused with no card at all.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 10
        try:
            threads, results = self._authorize_many(4, "dup.example")
            card = self._await_card(4)
            # The count is ON THE CARD because grouping changed what one click means.
            self.assertEqual(card["requests"], 4)
            _resolve(card["id"], "allow_once")
            for t in threads:
                t.join(5)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual([r.decision for r in results], ["allow"] * 4)
        with cp.store._connect() as conn:
            rows = conn.execute("SELECT id FROM approvals").fetchall()
        self.assertEqual(len(rows), 1, "duplicates must not each get a durable row")
        # "once" still means no standing rule — it now means four requests, not one.
        self.assertEqual(_rules(), set())
        self.assertEqual(cp.policy._decide("dup.example", CLASS)[0], "hold")

    def test_a_timeout_tells_every_waiter_it_was_a_timeout(self):
        # Only ONE waiter wins the expiry UPDATE; the rest read the row. Reporting
        # from `did I win the UPDATE` told the losers a human had rejected them —
        # an audit trail inventing a human decision for a timeout is worse than none.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 0.3
        try:
            threads, results = self._authorize_many(3, "slow.example")
            for t in threads:
                t.join(5)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual([r.decision for r in results], ["deny"] * 3)
        for r in results:
            self.assertIn("timeout", r.reason)
            self.assertNotIn("rejection", r.reason)
        # From the status read, not the expiry UPDATE: a loser told "policy" would get
        # the 403 that says stop, for a card nobody answered.
        self.assertEqual([r.refusal for r in results], ["unanswered"] * 3)
        with cp.store._connect() as conn:
            statuses = [r[0] for r in conn.execute(
                "SELECT status FROM approvals").fetchall()]
        self.assertEqual(statuses, ["expired"])

    def test_a_wait_runs_to_the_cards_deadline_whatever_the_wall_clock_does(self):
        for passed, step, left in CLOCK_CASES:
            with self.subTest(passed=passed, step=step):
                _clear_all()

                def join(passed=passed, step=step):
                    clock.pass_time(passed, step)
                    cp.api_authorize.authorize(_auth_req("step.example"))

                with _clocked_holds(join) as (clock, waits):
                    opened = clock.wall
                    cp.api_authorize.authorize(_auth_req("step.example"))
                self.assertEqual(waits, [120.0, left])
                with cp.store._connect() as conn:
                    rows = conn.execute(
                        "SELECT status, ts, resolved_at FROM approvals").fetchall()
                # The row's own times are the operator's, so they follow the wall clock.
                self.assertEqual([tuple(r) for r in rows],
                                 [("expired", opened, opened + passed + step)])

    def test_every_joined_request_is_audited_on_its_own_terms(self):
        # Grouping is a concept of the screen and the worker pool, never of the
        # record: each request keeps its own audit line and its own url, and the
        # joiners' reason names the card, so the log explains why four requests
        # produced one approval without anyone having to know about grouping.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 10
        urls = ["https://dup.example/a", "https://dup.example/b",
                "https://dup.example/c"]
        try:
            threads, results = self._authorize_many(3, "dup.example", urls=urls)
            card = self._await_card(3)
            _resolve(card["id"], "deny_once")
            for t in threads:
                t.join(5)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        calls = [c for c in cp.store._audit.call_args_list if c.args[0] == "hold"]
        self.assertEqual(sorted(c.kwargs["url"] for c in calls), sorted(urls))
        reasons = [c.kwargs["reason"] for c in calls]
        self.assertEqual(sum(r == "held for approval" for r in reasons), 1)
        joined = [r for r in reasons if r.startswith("joined hold ")]
        self.assertEqual(len(joined), 2)
        for r in joined:
            self.assertIn(card["id"], r)
        # And a terminal line per request, not per card.
        self.assertEqual(
            sum(1 for c in cp.store._audit.call_args_list if c.args[0] == "deny"), 3)
        self.assertEqual([r.decision for r in results], ["deny"] * 3)

    def test_a_decided_card_stops_accepting_joiners_at_the_click(self):
        # The window closes with the DECISION, not when the last woken worker happens
        # to return. Asserted while the waiters are still registered, because that gap
        # is the whole risk: a retry landing in it would attach to an already-resolved
        # card and inherit an outcome nobody was shown it beside.
        approval = _hold("clicked.example", "held-1", client=CLASS_IP)
        before = cp.holds._reserve_hold("dup", threading.Event(), CLASS_IP,
                                  "clicked.example")
        self.assertTrue(before.joined, "joinable while pending")
        _resolve(approval, "deny_once")
        self.assertIn(approval, cp.holds._PENDING_EVENTS, "waiters not drained yet")
        after = cp.holds._reserve_hold("late", threading.Event(), CLASS_IP,
                                 "clicked.example")
        self.assertFalse(after.joined)
        self.assertEqual(after.approval_id, "late")

    def test_an_expired_card_stops_accepting_joiners_before_its_waiters_drain(self):
        # Same invariant on the other terminal path. A phantom waiter (registered, with
        # no thread that will ever release it) keeps the card in the registry after the
        # real waiter returns, so the group can only have been closed by the EXPIRY
        # path — not incidentally by the last release.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 0.3
        try:
            threads, _ = self._authorize_many(1, "drain.example")
            card = self._await_card(1)
            phantom = cp.holds._reserve_hold("phantom", threading.Event(), CLASS_IP,
                                       "drain.example")
            self.assertTrue(phantom.joined)
            for t in threads:
                t.join(5)
            self.assertIn(card["id"], cp.holds._PENDING_EVENTS)
            late = cp.holds._reserve_hold("late", threading.Event(), CLASS_IP,
                                    "drain.example")
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertFalse(late.joined)

    def test_a_duplicate_arriving_after_the_decision_opens_a_new_card(self):
        # The joining window closes with the decision, so a retry that lands after
        # the click is held again rather than inheriting an outcome nobody was shown
        # it beside.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 10
        try:
            threads, _ = self._authorize_many(2, "again.example")
            card = self._await_card(2)
            _resolve(card["id"], "deny_once")
            for t in threads:
                t.join(5)
            cp.holds.HOLD_TIMEOUT = 0.2
            late = cp.api_authorize.authorize(
                _auth_req("again.example", client=CLASS_IP))
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(late.decision, "deny")
        self.assertIn("timeout", late.reason)   # held afresh, then defaulted
        with cp.store._connect() as conn:
            rows = conn.execute("SELECT status FROM approvals ORDER BY ts").fetchall()
        self.assertEqual([r[0] for r in rows], ["denied", "expired"])


class _HoldAuditCase(_CPTestCase):
    """Real audit rows, and real blocked ``authorize()`` calls to raise a card."""

    audits = True

    def _hold_many(self, n, host, timeout):
        """n concurrent authorize() calls for one (client, host): one card. Returns
        the threads and a results list that fills in as each returns."""
        results = [None] * n

        def worker(i):
            results[i] = cp.api_authorize.authorize(_auth_req(host, client=CLASS_IP))

        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = timeout
        self.addCleanup(setattr, cp.holds, "HOLD_TIMEOUT", saved)
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        return threads, results

    def _card(self, requests):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pending = cp.holds._list_pending()
            if len(pending) == 1 and pending[0]["requests"] == requests:
                return pending[0]["id"]
            time.sleep(0.01)
        raise AssertionError(f"never saw one card with {requests} waiters")

    def _rows(self, host):
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(
                "SELECT kind, approval_id FROM audit WHERE host=? ORDER BY id",
                (host,)).fetchall()]


class HoldAuditApprovalIdTests(_HoldAuditCase):
    """An egress hold's hold row and final row carry the card's approval id, so the
    record view's search by id (``audit.EVENT_SEARCH``) finds the hold and how it
    ended. Rows written before any card exists carry none."""

    def _resolved(self, action, final):
        threads, _ = self._hold_many(1, "held.example", 10)
        card = self._card(1)
        _resolve(card, action)
        for t in threads:
            t.join(5)
        self.assertEqual(self._rows("held.example"), [("hold", card), (final, card)])

    def test_an_allowed_hold_names_its_card_on_both_rows(self):
        self._resolved("allow_once", "allow")

    def test_a_denied_hold_names_its_card_on_both_rows(self):
        self._resolved("deny_once", "deny")

    def test_an_expired_hold_names_its_card_on_both_rows(self):
        threads, results = self._hold_many(1, "held.example", 0.05)
        for t in threads:
            t.join(5)
        self.assertIn("timeout", results[0].reason)
        with cp.store._connect() as conn:
            (card,), = conn.execute("SELECT id FROM approvals").fetchall()
        self.assertEqual(self._rows("held.example"), [("hold", card), ("deny", card)])

    def test_a_joiner_names_the_card_it_joined(self):
        # Its reason names the card, and so does the column a search reads.
        threads, _ = self._hold_many(2, "held.example", 10)
        card = self._card(2)
        _resolve(card, "deny_once")
        for t in threads:
            t.join(5)
        self.assertEqual(sorted(self._rows("held.example")),
                         sorted([("hold", card)] * 2 + [("deny", card)] * 2))

    def test_a_decision_before_any_hold_names_no_card(self):
        # No card exists for these, so there is no id to carry.
        _set_rules([("allowed.example", "allow"), ("blocked.example", "block")])
        cp.api_authorize.authorize(_auth_req("allowed.example"))
        cp.api_authorize.authorize(_auth_req("blocked.example"))
        saved = cp.holds.MAX_PENDING
        cp.holds.MAX_PENDING = 0
        try:
            resp = cp.api_authorize.authorize(_auth_req("capped.example"))
        finally:
            cp.holds.MAX_PENDING = saved
        self.assertIn("hold capacity exceeded", resp.reason)
        self.assertEqual(self._rows("allowed.example"), [("allow", None)])
        self.assertEqual(self._rows("blocked.example"), [("deny", None)])
        self.assertEqual(self._rows("capped.example"), [("deny", None)])

    def test_searching_a_card_id_finds_its_hold_and_how_it_ended(self):
        threads, _ = self._hold_many(1, "held.example", 10)
        card = self._card(1)
        _resolve(card, "allow_once")
        for t in threads:
            t.join(5)
        rows = cp.api_views.api_audit_events(q=card)["rows"]
        self.assertEqual(sorted((r["kind"], r["host"], r["approval_id"]) for r in rows),
                         [("allow", "held.example", card),
                          ("hold", "held.example", card)])

    def test_the_glance_folds_egress_holds_across_cards_and_splits_tool_asks(self):
        """Five expired holds on one host are five cards and one hold line plus one
        deny line in the glance: the id is for search, and a retrying agent is
        repetition. Two tool asks that look alike stay two lines, one per grant."""
        for _ in range(5):
            threads, _ = self._hold_many(1, "held.example", 0.05)
            for t in threads:
                t.join(5)
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(DISTINCT approval_id) FROM audit "
                "WHERE host='held.example'").fetchone()[0], 5)
            for card in ("a" * 32, "b" * 32):
                conn.execute(
                    "INSERT INTO audit(ts, kind, stage, client, server, tool, "
                    "approval_id) VALUES (?, 'hold', 'tool-call', ?, 'mcp-github', "
                    "'create_pull_request', ?)", (time.time(), CLASS_IP, card))
            conn.commit()
            rows = cp.audit.grouped(conn, 50, cp.audit.parse(), 500)
        self.assertEqual(sorted((r["kind"], r["n"]) for r in rows
                                if r["host"] == "held.example"),
                         [("deny", 5), ("hold", 5)])
        self.assertEqual([r["n"] for r in rows if r["tool"] == "create_pull_request"],
                         [1, 1])


class _FailsOneExpiry(_FailsTheApprovalsInsert):
    """A real connection that refuses the first UPDATE to ``table``'s expired status,
    after running ``first`` on it. One refusal across every connection sharing
    ``failed``, since retiring an abandoned card is the same statement."""

    def __init__(self, conn, table, failed, first):
        super().__init__(conn)
        self._expiry = f"UPDATE {table} SET status='expired'"  # noqa: S608
        self._failed, self._first = failed, first

    def execute(self, sql, *args, **kwargs):
        if sql.startswith(self._expiry) and not self._failed:
            self._failed.append(True)
            if self._first is not None:
                self._conn.execute(self._first)
                self._conn.commit()
            raise sqlite3.OperationalError("disk I/O error")
        return self._conn.execute(sql, *args, **kwargs)


def _one_expiry_fails(table, first=None):
    real, failed = cp.store._connect, []
    return mock.patch.object(cp.store, "_connect",
                             lambda: _FailsOneExpiry(real(), table, failed, first))


def _hold_audit_fails(opening=""):
    """While open, a hold row whose reason starts with ``opening`` cannot be audited;
    every other row is written."""
    real = cp.store._audit

    def audit(kind, **fields):
        if kind == "hold" and fields["reason"].startswith(opening):
            raise sqlite3.OperationalError("database is locked")
        real(kind, **fields)

    return mock.patch.object(cp.store, "_audit", audit)


#: What the audit says of a card whose last waiter failed: not the timeout's reason, not
#: a rejection's, not the boot sweep's.
ABANDONED = ("the control plane failed while this hold was open — default-deny; "
             "no request is left waiting on its card")


class AbandonedEgressCardTests(_HoldAuditCase):
    """A request that fails after its card was raised leaves no pending card without a
    waiter: the last waiter to go retires it, and says so in the audit."""

    def setUp(self):
        super().setUp()
        self.request = {"port": 443, "proto": "https", "client": CLASS_IP,
                        "method": "GET", "url": "https://held.example/x",
                        "stage": "http"}

    def _fail(self):
        with self.assertRaises(sqlite3.OperationalError):
            cp.api_authorize.authorize(_auth_req("held.example", **self.request))

    def _card_rows(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, status, resolved_at FROM approvals "
                "WHERE host='held.example'")]

    def _denies(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT host, port, proto, client, client_class, method, url, stage, "
                "actor, approval_id, reason FROM audit WHERE kind='deny'")]

    def _assert_retired(self):
        [row] = self._card_rows()
        self.assertEqual(row["status"], "expired")
        self.assertIsNotNone(row["resolved_at"])
        self.assertEqual(self._denies(), [
            {**self.request, "host": "held.example", "client_class": CLASS,
             "actor": None, "approval_id": row["id"], "reason": ABANDONED}])

    def test_a_failed_hold_audit_leaves_no_card(self):
        # Another client's card, still waited on, is not this failure's to touch.
        _hold("other.example", "other")
        with _hold_audit_fails():
            self._fail()
        self.assertEqual(self._card_rows(), [])
        self.assertEqual(self._denies(), [])
        self.assertEqual([c["id"] for c in cp.holds._list_pending()], ["other"])
        for registry in (cp.holds._PENDING_EVENTS, cp.holds._PENDING_WAITERS,
                         cp.holds._PENDING_CLIENT, cp.holds._PENDING_DEADLINE):
            self.assertEqual(list(registry), ["other"])
        self.assertEqual(list(cp.holds._GROUPS.values()), ["other"])

    def test_a_failed_expiry_retires_the_card(self):
        with mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05), \
                _one_expiry_fails("approvals"):
            self._fail()
        self._assert_retired()

    def test_a_card_answered_before_the_failure_keeps_its_answer(self):
        with mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05), \
                _one_expiry_fails("approvals", "UPDATE approvals SET status='allowed'"):
            self._fail()
        self.assertEqual([r["status"] for r in self._card_rows()], ["allowed"])
        self.assertEqual(self._denies(), [])

    def test_a_card_that_was_never_written_is_not_audited_as_retired(self):
        real = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _FailsTheApprovalsInsert(real())):
            self._fail()
        self.assertEqual(self._card_rows(), [])
        self.assertEqual(self._denies(), [])

    def test_a_joiner_that_fails_leaves_the_card_to_the_request_still_waiting(self):
        threads, results = self._hold_many(1, "held.example", 10)
        card = self._card(1)
        with _hold_audit_fails("joined hold"), \
                self.assertRaises(sqlite3.OperationalError):
            cp.api_authorize.authorize(_auth_req("held.example"))
        self.assertEqual(self._card(1), card)
        self.assertEqual(_resolve(card, "allow_once").status_code, 200)
        for t in threads:
            t.join(5)
        self.assertEqual(results[0].decision, "allow")
        self.assertEqual(self._denies(), [])

    def test_a_hold_that_ends_normally_retires_nothing(self):
        with mock.patch.object(cp.holds, "_retire_abandoned_card") as retire:
            threads, _ = self._hold_many(1, "held.example", 0.05)
            for t in threads:
                t.join(5)
            threads, _ = self._hold_many(1, "held.example", 10)
            _resolve(self._card(1), "deny_once")
            for t in threads:
                t.join(5)
        self.assertEqual([r["status"] for r in self._card_rows()],
                         ["expired", "denied"])
        retire.assert_not_called()


class LeaseAuditApprovalIdTests(_HoldAuditCase):
    """What rode a lease, and the lease's revoke, carry the card the lease was granted
    from, so searching that card's id finds them beside the hold that raised it."""

    CARD = "c" * 32

    def _leased(self, host):
        """A live lease for ``host`` granted from ``CARD``; its lease id."""
        _hold(host, approval_id=self.CARD)
        _resolve(self.CARD, "allow_lease")
        with cp.store._connect() as conn:
            (lease_id,), = conn.execute("SELECT id FROM leases").fetchall()
        return lease_id

    def _found(self, card=CARD):
        """What searching ``card`` finds, each reason cut to the words that say which
        writer wrote it: a lease's remaining time is not stable enough to compare."""
        return sorted((r["kind"], r["host"], r["approval_id"],
                       " ".join(r["reason"].split()[:3]))
                      for r in cp.api_views.api_audit_events(q=card)["rows"])

    def test_searching_a_card_id_finds_the_requests_that_rode_its_lease(self):
        threads, _ = self._hold_many(1, "leased.example", 10)
        card = self._card(1)
        _resolve(card, "allow_lease")
        for t in threads:
            t.join(5)
        for _ in range(2):
            self.assertEqual(cp.api_authorize.authorize(
                _auth_req("leased.example")).decision, "allow")
        self.assertEqual(self._found(card),
                         [("allow", "leased.example", card, "allowed by lease")] * 2
                         + [("allow", "leased.example", card, "human approval (lease"),
                            ("create", "leased.example", card, "lease created from"),
                            ("hold", "leased.example", card, "held for approval")])

    def test_a_rule_allow_for_a_leased_host_names_no_card(self):
        # The rule decided, so the lease is not credited (``policy._ruling_in``).
        self._leased("leased.example")
        _set_rules([("leased.example", "allow")])
        cp.api_authorize.authorize(_auth_req("leased.example"))
        self.assertEqual(self._rows("leased.example"),
                         [("create", self.CARD), ("allow", None)])

    def test_revoking_a_live_lease_names_its_card(self):
        lease_id = self._leased("leased.example")
        cp.api_authorize.authorize(_auth_req("leased.example"))
        cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        self.assertEqual(self._rows("leased.example"),
                         [("create", self.CARD), ("allow", self.CARD),
                          ("revoke", self.CARD)])
        self.assertEqual(
            self._found(),
            [("allow", "leased.example", self.CARD, "allowed by lease"),
             ("create", "leased.example", self.CARD, "lease created from"),
             ("revoke", "leased.example", self.CARD, "lease revoked with")])

    def test_removing_an_expired_lease_names_its_card(self):
        now = time.time()
        with cp.store._connect() as conn:
            lease_id = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('leased.example', ?, ?, ?, ?, 'x')",
                (CLASS, self.CARD, now - 7200, now - 3600)).lastrowid
            conn.commit()
        cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        self.assertEqual(
            self._found(),
            [("revoke", "leased.example", self.CARD, "expired lease removed;")])


class ResolveTests(_CPTestCase):
    def test_bad_action_is_rejected(self):
        resp = _resolve("whatever", "nonsense")
        self.assertEqual(resp.kwargs.get("status_code"), 400)

    def test_unknown_or_expired_id_is_conflict(self):
        # No pending event registered for this id -> 409.
        resp = _resolve("missing-id", "allow_once")
        self.assertEqual(resp.kwargs.get("status_code"), 409)


class PersistConflictTests(_CPTestCase):
    """A `*_persist` cannot write over a rule that already holds its pattern.

    The insert was `INSERT OR IGNORE` against `UNIQUE(pattern)`, so it silently wrote
    NOTHING while the endpoint reported `persisted: true` and the card confirmed a
    standing rule. Deny-over-allow was the dangerous direction: the operator believed a
    subtree was permanently blocked and every later request to it was allowed without
    even raising a hold. Now the check reads under `BEGIN IMMEDIATE`, so what it finds
    is the table the write commits to."""

    def test_a_persist_that_contradicts_an_existing_rule_is_refused(self):
        _set_rules([(".example.com", "allow")])
        resp = _resolve(_hold("b.example.com"), "deny_persist", pattern=".example.com")
        self.assertEqual(resp.kwargs.get("status_code"), 409)
        body = resp.args[0]
        self.assertFalse(body["ok"])
        # Names the rule standing in the way, so the operator can act on it rather
        # than guess — including WHICH class it is in, since the same pattern can
        # stand in two and only one of them is the obstacle.
        self.assertEqual(body["conflict"],
                         {"pattern": ".example.com", "action": "allow",
                          "client_class": CLASS})
        # And policy is untouched — no half-application.
        self.assertEqual(_rules(), {(".example.com", "allow")})

    def test_the_refused_approval_stays_pending_and_decidable(self):
        # Same reasoning as a rejected pattern: a persist that consumed the approval
        # without writing the rule would be the worst of both. The operator must get
        # to choose again.
        _set_rules([(".example.com", "allow")])
        approval = _hold("b.example.com")
        _resolve(approval, "deny_persist", pattern=".example.com")
        self.assertEqual([p["id"] for p in cp.holds._list_pending()], [approval])
        # A one-off decides the request without touching policy, and now succeeds.
        ok = _resolve(approval, "deny_once")
        self.assertTrue(ok.args[0]["ok"])
        self.assertEqual(_rules(), {(".example.com", "allow")})

    def test_the_conflict_is_refused_in_both_directions(self):
        # allow-over-block fails safe and is merely a lie; it is still refused, because
        # a response claiming a write that did not happen is the defect either way.
        _set_rules([("blocked.example", "block")])
        resp = _resolve(_hold("blocked.example"), "allow_persist",
                        pattern="blocked.example")
        self.assertEqual(resp.kwargs.get("status_code"), 409)
        self.assertEqual(_rules(), {("blocked.example", "block")})

    def test_the_same_rule_already_present_is_not_a_conflict(self):
        # The policy being asked for is already in force, so refusing would be noise.
        # It succeeds — and reports that it wrote nothing.
        _set_rules([(".example.com", "allow")])
        resp = _resolve(_hold("b.example.com"), "allow_persist", pattern=".example.com")
        body = resp.args[0]
        self.assertTrue(body["ok"])
        self.assertFalse(body["persisted"], "no row was written; do not claim one")
        self.assertTrue(body["already_present"])

    def test_a_same_action_persist_is_stored_as_present_not_written(self):
        _set_rules([(".example.com", "allow")])
        approval = _hold("b.example.com")
        _resolve(approval, "allow_persist", pattern=".example.com")
        with cp.store._connect() as conn:
            row = conn.execute("SELECT mode, pattern FROM approvals WHERE id=?",
                               (approval,)).fetchone()
        self.assertEqual((row["mode"], row["pattern"]), ("present", ".example.com"))

    def test_no_rule_can_land_between_the_check_and_the_write(self):
        # Each interloper writes from a second connection right after resolve's
        # opposite-rule SELECT. Unlocked, every one landed: the opposite insert and the
        # edit to `block` left an allow_persist audited as written, or confirmed as
        # already in place, over a block rule.
        pattern = ".example.com"
        insert = ("INSERT INTO rules(pattern, action, source, created_at, "
                  "client_class) VALUES (?, ?, 'interloper', 0, ?)")
        cases = {
            # name: (rules before, interloper, its params, whether resolve writes)
            "opposite insert": ([], insert, (pattern, "block", CLASS), True),
            "same-action insert": ([], insert, (pattern, "allow", CLASS), True),
            "edit to the opposite": (
                [(pattern, "allow")],
                "UPDATE rules SET action='block' WHERE pattern=?", (pattern,), False),
            # Guards the reliance on the read: unlocked, a `present` would be
            # recorded over no rule at all.
            "delete": ([(pattern, "allow")], "DELETE FROM rules WHERE pattern=?",
                       (pattern,), False),
        }
        for name, (before, statement, params, writes) in cases.items():
            with self.subTest(name):
                _clear_all()
                _set_rules(before)
                approval = _hold("b.example.com")
                with _write_after_the_read("SELECT action FROM rules", statement,
                                           params) as landed:
                    body = _resolve(approval, "allow_persist",
                                    pattern=pattern).args[0]
                self.assertEqual(landed, [False], "the interloper landed, or the "
                                 "hook never saw resolve's SELECT")
                with cp.store._connect() as conn:
                    rules = {tuple(r) for r in conn.execute(
                        "SELECT pattern, action, source FROM rules")}
                    mode = conn.execute("SELECT mode FROM approvals WHERE id=?",
                                        (approval,)).fetchone()["mode"]
                self.assertEqual(
                    rules, {(pattern, "allow", "operator" if writes else "test")})
                self.assertEqual(mode, "persist" if writes else "present")
                self.assertEqual((body["persisted"], body["already_present"]),
                                 (writes, not writes))

    def test_an_expired_card_does_not_leave_a_standing_rule_behind(self):
        # The persist twin of the lease test: the waiter's timeout expired the card and
        # default-denied its request, so a click in the window before the slot is
        # released matches no row, and must write no rule either.
        _hold("api.example.com")
        with cp.store._connect() as conn:
            conn.execute("UPDATE approvals SET status='expired' WHERE id='hold-1'")
            conn.commit()
        resp = _resolve("hold-1", "allow_persist")
        self.assertEqual(resp.kwargs.get("status_code"), 409)
        self.assertEqual(_rules(), set())

    def test_persisted_reports_a_write_not_an_intention(self):
        resp = _resolve(_hold("fresh.example"), "allow_persist",
                        pattern="fresh.example")
        body = resp.args[0]
        self.assertTrue(body["persisted"])
        self.assertFalse(body["already_present"])
        self.assertEqual(_rules(), {("fresh.example", "allow")})

    def test_a_once_action_reports_neither(self):
        body = _resolve(_hold("once.example"), "deny_once").args[0]
        self.assertFalse(body["persisted"])
        self.assertFalse(body["already_present"])

    def test_the_offered_patterns_say_which_already_exist(self):
        # The prevention half: the confirm panel can warn BEFORE the click, because
        # each candidate carries any rule already holding it. The backend check still
        # has to exist — the rule can appear between this render and the click, which
        # is the only way the conflict arises at all.
        _set_rules([(".example.com", "allow")])
        _hold("a.b.example.com")
        options = {o["pattern"]: o["existing"]
                   for o in cp.holds._list_pending()[0]["persist_options"]}
        self.assertEqual(options["a.b.example.com"], None)
        self.assertEqual(options[".example.com"], "allow")


class ResponseShapeTests(_CPTestCase):
    """FastAPI derives each endpoint's response_model from its RETURN ANNOTATION and
    validates the handler's output against it. An annotation that disagrees with what
    the function actually returns is therefore not a type-checker nag — it is a 500
    in the browser, at runtime, on a path every other test says is fine.

    Nothing else in this suite can see that. The fastapi stub these tests run against
    is an identity decorator with no validation, which is precisely what keeps them
    dependency-free; the cost is that annotations are invisible. Not hypothetical:
    ``/api/audit`` kept ``-> list[dict]`` after it began returning ``{rows, total}``,
    every test passed, and the decisions view read "the control plane may be
    unreachable" until someone loaded the page.

    The roster is explicit rather than discovered, because the endpoints that cannot
    simply be called — ``authorize`` blocks on a hold, ``resolve`` and ``revoke_rule``
    return a Response directly — need judgement rather than reflection."""

    def test_each_json_endpoint_returns_what_it_declares(self):
        for name, call in (("healthz", cp.healthz),
                           ("approvals", cp.api_approvals.approvals),
                           ("api_rules", cp.api_egress.api_rules),
                           ("api_audit", cp.api_views.api_audit),
                           ("api_config", cp.api_views.api_config),
                           ("tool_roster", cp.api_tool.tool_roster)):
            with self.subTest(endpoint=name):
                # get_type_hints, not __annotations__: the module carries
                # `from __future__ import annotations`, so the raw values are
                # STRINGS. FastAPI resolves them the same way, which is why a
                # mismatch reaches runtime rather than import.
                declared = typing.get_type_hints(call).get("return")
                self.assertIsNotNone(declared, f"{name} declares no return type, so "
                                               f"FastAPI will not validate it")
                # An async endpoint hands back a coroutine; run it for its value.
                # The roster is about what each one RETURNS, and that must not
                # depend on which side of the threadpool it is answered from.
                result = call()
                if asyncio.iscoroutine(result):
                    result = asyncio.run(result)
                # `list[dict]` -> `list`; a bare `dict` has no origin and is its own.
                self.assertIsInstance(result, typing.get_origin(declared) or declared)


#: A lone surrogate: a JSON string can carry it, UTF-8 cannot.
_SURROGATE = chr(0xD800)
#: What the store writes for it: its backslash-u escape.
_ESCAPED = chr(92) + "ud800"


class InvalidRequestTests(unittest.TestCase):
    """``cp.invalid`` and the handler that serves it; its docstring says why. The stub
    cannot show FastAPI routing a validation failure here; a venv with the real one
    does."""

    def test_a_422_names_each_field_and_never_its_value(self):
        status, body = cp.invalid([
            {"loc": ("query", "limit"), "msg": "Input should be a valid integer",
             "input": "SECRET-INPUT", "type": "int_parsing"},
            {"loc": ("body", "pattern", 0), "msg": "Input should be a valid string",
             "input": _SURROGATE},
        ])
        self.assertEqual((status, body["ok"]), (422, False))
        self.assertEqual(body["detail"], "query.limit: Input should be a valid integer; "
                                         "body.pattern.0: Input should be a valid string")
        self.assertNotIn("SECRET", json.dumps(body))
        self.assertNotIn(_SURROGATE, json.dumps(body, ensure_ascii=False))

    def test_a_field_the_request_named_is_escaped_and_cut_short(self):
        _, body = cp.invalid([{"loc": ("body", "args", _SURROGATE + "x" * 300),
                               "msg": "Input should be a valid string"}])
        body["detail"].encode("utf-8")
        self.assertEqual(body["detail"], "body.args.\\ud800" + "x" * 99
                                         + ": Input should be a valid string")

    def test_only_the_first_faults_are_named_and_the_rest_counted(self):
        errors = [{"loc": ("body", "pattern", i), "msg": "bad"}
                  for i in range(cp.FAULTS_SHOWN + 5)]
        _, body = cp.invalid(errors)
        self.assertEqual(body["detail"].count("bad"), cp.FAULTS_SHOWN)
        self.assertTrue(body["detail"].endswith("; and 5 more"))
        _, body = cp.invalid(errors[:cp.FAULTS_SHOWN])
        self.assertNotIn("more", body["detail"])

    def test_every_listener_answers_a_malformed_request_itself(self):
        rejected = cp.RequestValidationError
        for name in ("app", "authorize_app", "tool_app", "git_app"):
            with self.subTest(listener=name):
                handlers = getattr(cp, name).__dict__.get("exception_handlers", {})
                self.assertIs(handlers.get(rejected), cp.invalid_request)
        exc = rejected([{"loc": ("body", "pattern", 0), "msg": "bad",
                         "input": _SURROGATE}])
        response = asyncio.run(cp.invalid_request(None, exc))
        self.assertEqual((response.status_code, response.body), cp.invalid(exc.errors()))


class HealthProbeTests(unittest.TestCase):
    """The probe is answered on the event loop, for the reason the gateway's is.

    `authorize` is a plain `def` that blocks on a hold for up to `HOLD_TIMEOUT`, and
    Starlette runs it in a bounded threadpool. A sync `/healthz` shares that pool, so
    enough blocked authorizes queue the probe. Nothing restarts an unhealthy container
    (`docker-compose.yml`), but it reads unhealthy in `docker ps` and holds up
    `make up` (which waits on health — and the egress proxy and UI wait on the control
    plane's `service_healthy` gate during `up`). `MAX_WAITERS` is under the pool's
    default size today, which is what keeps it theoretical; this stops it depending
    on two numbers in different files agreeing."""

    def test_healthz_is_answered_on_the_event_loop(self):
        self.assertTrue(inspect.iscoroutinefunction(cp.healthz))

    def test_every_listener_serves_the_same_probe(self):
        # One function, every app: the split is about which ROUTES each listener
        # carries, and liveness is the one they deliberately share.
        self.assertEqual(asyncio.run(cp.healthz()), {"status": "ok"})


class RevokeRuleTests(_CPTestCase):
    """The other half of a governance plane that could grant but never take back.

    The asymmetry is the point: revoking an ALLOW tightens (with no other rule, the
    host reverts to unknown and is held), revoking a BLOCK loosens — an explicit
    operator denial becomes a request that can be approved by someone who never knew
    it had been refused. The backend treats both as the same operation and the UI
    carries the distinction in its confirm; what the backend owes is that the
    operation is recorded, attributed, and refused for seed rules."""

    def _rule(self, pattern, action="allow", source="operator"):
        with cp.store._connect() as conn:
            cur = conn.execute(
                "INSERT INTO rules(pattern, action, source, created_at) "
                "VALUES (?,?,?,0)", (pattern, action, source))
            conn.commit()
            return cur.lastrowid

    def _patterns(self):
        with cp.store._connect() as conn:
            return {r["pattern"] for r in conn.execute("SELECT pattern FROM rules")}

    def test_an_operator_rule_is_removed(self):
        rid = self._rule("evil.example", "block")
        resp = _revoke_rule(rid, _FakeRequest())
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("evil.example", self._patterns())

    def test_a_seed_rule_is_refused_by_the_backend(self):
        """Refused HERE, not merely hidden in the UI. The UI is a convenience layer
        over a backend that validates every input — and this particular refusal also
        guards a trap: a boot loads the seed file whenever the rules table is
        empty, so a store whose every rule could be revoked would resurrect the entire
        seed allowlist on the next restart."""
        rid = self._rule("pypi.org", "allow", source="seed")
        resp = _revoke_rule(rid, _FakeRequest())
        self.assertEqual(resp.status_code, 403)
        self.assertIn("pypi.org", self._patterns())

    def test_the_refusal_says_how_it_changes_instead(self):
        # A refusal with no next step is a dead end; a migration IS the next step.
        rid = self._rule("pypi.org", "allow", source="seed")
        self.assertEqual(
            _revoke_rule(rid, _FakeRequest()).body["detail"],
            f"pypi.org came from the policy seed and cannot be revoked here. "
            f"{SEED_RULE_CHANGE}")

    def test_the_rules_table_can_never_be_emptied_by_revocation(self):
        """The property that makes the seed refusal load-bearing rather than
        decorative. Stated as behaviour rather than trusted as a consequence."""
        self._rule("seeded.example", "allow", source="seed")
        ids = [self._rule(f"op{i}.example") for i in range(3)]
        for rid in ids:
            _revoke_rule(rid, _FakeRequest())
        self.assertEqual(self._patterns(), {"seeded.example"})
        # And therefore a restart does not re-seed.
        self.assertEqual(cp.store._seed_if_empty(["reseeded.example"]), 0)
        self.assertEqual(self._patterns(), {"seeded.example"})

    def test_an_unknown_id_is_a_404_not_a_silent_success(self):
        self.assertEqual(
            _revoke_rule(999999, _FakeRequest()).status_code, 404)

    def test_an_id_sqlite_cannot_hold_is_a_404_and_changes_nothing(self):
        rid = self._rule("evil.example", "block")
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(rule_id=bad):
                resp = cp.api_egress.revoke_rule(
                    bad, cp.api_egress.RuleRevokeRequest(**_unseen_rule()),
                    _FakeRequest())
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown rule"})
        self.assertEqual(_rules(), {("evil.example", "block")})
        self.assertEqual(_revoke_rule(rid).status_code, 200)

    def test_a_stale_revoke_does_not_uncover_a_wider_allow(self):
        # The page shows old.test; the id now holds a block on evil.example.com, under
        # an allow on .example.com. Revoking that block would let it through.
        self._rule(".example.com", "allow")
        rid = self._rule("old.test", "allow")
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM rules WHERE id=?", (rid,))
            conn.execute("INSERT INTO rules(id, pattern, action, source, created_at) "
                         "VALUES (?, 'evil.example.com', 'block', 'operator', 0)",
                         (rid,))
        resp = _revoke_rule(rid, seen={"pattern": "old.test", "action": "allow"})
        self.assertEqual(resp.status_code, 409)
        self.assertIn("evil.example.com (block)", resp.body["detail"])
        self.assertEqual(cp.policy._decide("evil.example.com", CLASS)[0], "deny")

    def test_a_revoke_racing_another_write_is_refused(self):
        # As the edit's race test: the DELETE carries the checked row in its WHERE.
        _assert_a_racing_write_stands(self, _revoke_rule)

    def test_a_revoke_from_a_page_older_than_another_edit_is_refused(self):
        # Another operator turned the block into an allow; this page still offers to
        # revoke the block, and its confirm said so.
        rid = self._rule("example.com", "block")
        _edit_rule(rid, "example.com", "allow")
        resp = _revoke_rule(rid, seen={"action": "block"})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(self._patterns(), {"example.com"})

    def test_revocation_is_audited_with_provenance(self):
        """Editing standing policy is more consequential than any single egress
        decision, and nothing recorded that it had happened at all. Attribution is
        detection rather than prevention — the fields are forgeable by a host-local
        caller — but a revocation, forged or not, is at least on the record
        afterwards."""
        rid = self._rule(".github.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            _revoke_rule(rid, _FakeRequest(peer="172.31.0.9"))
        self.assertEqual(audit.call_args.args[0], "revoke")
        kwargs = audit.call_args.kwargs
        self.assertEqual(kwargs["host"], ".github.com")
        self.assertIn("peer=172.31.0.9", kwargs["actor"])
        self.assertIn("allow rule revoked", kwargs["reason"])

    def test_the_audit_reason_says_where_the_hosts_land(self):
        """Computed from `_decide` after the revoke, never assumed to be a hold: another
        rule may still decide the host, and then "held" would record the opposite of
        the decision in force. Each case: the rules left standing, the rule revoked,
        and the hosts whose post-revoke `_decide` reason the audit row must carry.
        `fresh.example.com` stands for a subdomain no narrower rule names."""
        cases = (
            ("block under a wider allow", [(".example.com", "allow")],
             ("evil.example.com", "block"), ["evil.example.com"], "allow"),
            ("allow under a wider allow", [(".example.com", "allow")],
             ("api.example.com", "allow"), ["api.example.com"], "allow"),
            ("wildcard over an exact apex allow", [("example.com", "allow")],
             (".example.com", "allow"), ["example.com", "fresh.example.com"], None),
            ("allow under a wider block", [(".example.com", "block")],
             ("api.example.com", "allow"), ["api.example.com"], "deny"),
            ("nothing else left", [], ("evil.example", "block"), ["evil.example"],
             "hold"),
        )
        for name, standing, (pattern, action), hosts, decision in cases:
            with self.subTest(case=name):
                _set_rules(standing)
                rid = self._rule(pattern, action)
                with mock.patch.object(cp.store, "_audit") as audit:
                    _revoke_rule(rid, _FakeRequest())
                reason = audit.call_args.kwargs["reason"]
                self.assertIn(f"{action} rule revoked", reason)
                for host in hosts:
                    self.assertIn(cp.policy._decide(host, CLASS)[1], reason)
                if decision is not None:
                    self.assertEqual(cp.policy._decide(hosts[0], CLASS)[0], decision)
                if decision in ("allow", "deny"):
                    self.assertNotIn("held for approval", reason)

    def test_a_wildcard_whose_apex_and_subdomains_land_alike_reads_as_one_clause(self):
        # Two clauses only when they differ, so the common case stays one line.
        self._rule(".com", "block")
        rid = self._rule(".example.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            _revoke_rule(rid, _FakeRequest())
        reason = audit.call_args.kwargs["reason"]
        self.assertIn("example.com and its subdomains that no narrower rule or lease "
                      "names: blocked by rule (.com", reason)
        self.assertEqual(reason.count("blocked by rule"), 1)

    def test_the_one_clause_form_keeps_the_subdomains_qualified(self):
        """A narrower rule under the wildcard lands its hosts elsewhere, so "and its
        subdomains" unqualified would state the wrong decision for them: a revoked
        block audited "held" while `api.example.com` is allowed."""
        _set_rules([("api.example.com", "allow")])
        rid = self._rule(".example.com", "block")
        with mock.patch.object(cp.store, "_audit") as audit:
            _revoke_rule(rid, _FakeRequest())
        reason = audit.call_args.kwargs["reason"]
        self.assertIn("example.com and its subdomains that no narrower rule or lease "
                      "names: no matching rule", reason)
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")

    def test_a_wildcard_whose_apex_lands_apart_names_both(self):
        self._rule("example.com", "allow")
        rid = self._rule(".example.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            _revoke_rule(rid, _FakeRequest())
        reason = audit.call_args.kwargs["reason"]
        self.assertIn("example.com: allowed by rule (example.com", reason)
        self.assertIn("its subdomains that no narrower rule or lease names: no "
                      "matching rule", reason)

    def test_one_decision_for_two_reasons_is_still_two_clauses(self):
        # Apex and subdomains are both allowed, by different rules; one clause would
        # name the wrong rule for half of them.
        _set_rules([("a.example.com", "allow"), (".example.com", "allow")])
        rid = self._rule(".a.example.com", "block")
        with mock.patch.object(cp.store, "_audit") as audit:
            _revoke_rule(rid, _FakeRequest())
        reason = audit.call_args.kwargs["reason"]
        self.assertIn("a.example.com: allowed by rule (a.example.com", reason)
        self.assertIn("its subdomains that no narrower rule or lease names: allowed "
                      "by rule (.example.com", reason)

    def test_a_revoke_reports_its_own_class_not_anothers(self):
        # The same pattern is a separate rule in another class, and decides nothing
        # for this one. Both ways round, so neither class can be the one assumed.
        other = next(c for c in cp.policy._class_names() if c != CLASS)
        for mine, theirs in ((CLASS, other), (other, CLASS)):
            with self.subTest(revoked_in=mine):
                _set_rules([("evil.example", "block", theirs),
                            ("evil.example", "allow", mine)])
                with cp.store._connect() as conn:
                    rid = conn.execute("SELECT id FROM rules WHERE client_class=?",
                                       (mine,)).fetchone()["id"]
                with mock.patch.object(cp.store, "_audit") as audit:
                    _revoke_rule(rid, _FakeRequest())
                reason = audit.call_args.kwargs["reason"]
                self.assertIn(cp.policy._decide("evil.example", mine)[1], reason)
                self.assertIn(f"matched only for: {theirs}", reason)
                self.assertNotIn("blocked by rule", reason)

    def test_a_revoked_allow_stops_deciding_requests(self):
        # The whole point, asserted end to end through _decide rather than by
        # inspecting the table: policy actually changes.
        rid = self._rule("gone.example", "allow")
        self.assertEqual(cp.policy._decide("gone.example", CLASS)[0], "allow")
        _revoke_rule(rid, _FakeRequest())
        self.assertEqual(cp.policy._decide("gone.example", CLASS)[0], "hold")

    def test_a_revoked_block_reverts_to_hold_not_allow(self):
        # The loosening direction, and the reason the UI warns differently about it:
        # with no other rule, it does NOT become allowed, it becomes decidable.
        rid = self._rule("bad.example", "block")
        self.assertEqual(cp.policy._decide("bad.example", CLASS)[0], "deny")
        _revoke_rule(rid, _FakeRequest())
        self.assertEqual(cp.policy._decide("bad.example", CLASS)[0], "hold")


class PatternValidationTests(unittest.TestCase):
    """``policy._normalize_pattern`` and ``policy._rule_error`` — what a pattern must be
    to be stored, whether an operator typed it, the seed file lists it or a persist
    derived it from a held host.

    No source makes a pattern well-formed: a held host is the agent's string. So it has
    to be checked, and the failure being guarded against is not a crash: SQLite stores
    any text, ``_match`` compares it to nothing, and the result is a rule that appears
    in the standing-policy view while deciding no request that will ever be made."""

    def test_a_trailing_fqdn_dot_is_removed(self):
        # `_decide` strips it from the HOST before comparing, so a pattern that keeps
        # one can never match — the inert-rule case, which reads as policy in force.
        self.assertEqual(cp.policy._normalize_pattern("Example.COM."), "example.com")

    def test_a_leading_dot_survives_normalization(self):
        # It is the wildcard marker, not punctuation — which is why this cannot be the
        # `.strip('.')` a host goes through.
        self.assertEqual(cp.policy._normalize_pattern("  .Example.com  "),
                         ".example.com")

    def test_a_normalized_pattern_still_matches_the_host_it_names(self):
        # The property the two functions exist for, asserted through the matcher rather
        # than by string comparison.
        p = cp.policy._normalize_pattern(".EXAMPLE.com.")
        self.assertTrue(cp.policy._match("api.example.com", p))

    def test_a_persist_candidate_that_validates_is_already_normalized(self):
        """What a persist relies on when it runs ``_rule_error`` on a candidate without
        normalizing it first, and what the card relies on when it filters by one action
        for both buttons. The actions agree on every host here; the candidates they
        differ on are the wildcards of a host whose last label is all digits
        (``test_a_wildcard_ending_in_an_all_digit_label_is_refused_as_an_allow``)."""
        well_formed = ("example.com", "api.example.com", "a.b.c.example.com",
                       "localhost", "10.0.0.7", "2001:db8::1")
        malformed = ("a b.example.com", "a. .com", "a\n.b.com",
                     "a..b", "foo$.com", "foo$.com.", "EX$.com", LONG_NAME, LONG_LABEL,
                     "fe80::1%eth0", "2606:4700::1111%zz")
        for host in well_formed + malformed:
            for candidate in cp.policy._persist_candidates(host):
                with self.subTest(host=host, pattern=candidate):
                    error = cp.policy._rule_error(candidate, "allow")
                    if host in well_formed:
                        self.assertIsNone(error)
                    if error is None:
                        self.assertEqual(
                            cp.policy._normalize_pattern(candidate), candidate)
                    self.assertEqual(
                        error is None,
                        cp.policy._rule_error(candidate, "block") is None)

    def test_a_single_label_wildcard_is_refused_as_an_allow(self):
        # `.com` as an allow ends governance for a TLD in one call, and nothing
        # afterwards raises a hold to notice it by.
        self.assertIsNotNone(cp.policy._rule_error(".com", "allow"))

    def test_the_same_wildcard_is_permitted_as_a_block(self):
        # The asymmetry is deliberate: a block only tightens, it announces itself the
        # first time anything is denied, and it is revocable. Refusing it would make
        # the broadest blocks the ones this endpoint cannot express.
        self.assertIsNone(cp.policy._rule_error(".com", "block"))

    def test_a_two_label_wildcard_is_permitted_either_way(self):
        for action in ("allow", "block"):
            with self.subTest(action=action):
                self.assertIsNone(cp.policy._rule_error(".example.com", action))

    def test_a_wildcard_ending_in_an_all_digit_label_is_refused_as_an_allow(self):
        for pattern in (".3.4", ".foo.3.4", ".0.0", ".3.04", ".123.456"):
            with self.subTest(pattern=pattern):
                self.assertEqual(
                    cp.policy._rule_error(pattern, "allow"),
                    f"{pattern!r} is a wildcard whose last label is all digits; an "
                    f"allow cannot be one, because such a wildcard can match IP "
                    f"addresses by their ending, as '.3.4' matches 8.8.3.4 (a block may "
                    f"be this broad)")
                self.assertIsNone(cp.policy._rule_error(pattern, "block"))

    def test_the_suffix_match_is_why_an_all_digit_ending_is_refused(self):
        for address in ("8.8.3.4", "::ffff:8.8.3.4"):
            with self.subTest(address=address):
                self.assertTrue(cp.policy._match(address, ".3.4"))
                self.assertFalse(cp.policy._match(address, "foo.3.4"))

    def test_digits_elsewhere_in_a_pattern_are_permitted_as_an_allow(self):
        for pattern in ("foo.3.4", "3.4", ".v2.example.com", ".4.example", ".foo.4a",
                        ".foo.a4", ".foo.3.4com", ".foo.4-", ".foo.4_"):
            with self.subTest(pattern=pattern):
                self.assertIsNone(cp.policy._rule_error(pattern, "allow"))

    def test_an_all_digit_ending_keeps_the_more_specific_refusals(self):
        """Each of these ends in digits too, and has a fault of its own to name."""
        for pattern, reason, actions in (
                (".4", "is a wildcard over a single label", ("allow",)),
                (".10.0.0.7", "an IP address has no subdomains", ("allow", "block")),
                (".example." + "0" * 64, "a label is 64 characters",
                 ("allow", "block")),
                ("." + "a." * 126 + "4", "pattern is 254 characters",
                 ("allow", "block")),
                (".foo.3\n.4", "is not a hostname pattern", ("allow", "block"))):
            for action in actions:
                with self.subTest(pattern=pattern, action=action):
                    self.assertIn(reason, cp.policy._rule_error(pattern, action))
        self.assertIsNone(cp.policy._rule_error(".4", "block"))

    def test_a_malformed_pattern_is_refused(self):
        for pattern in ("", "a..b", "exa mple.com", "http://example.com",
                        "example.com/path", "*.example.com", "ex@mple.com"):
            with self.subTest(pattern=pattern):
                self.assertIsNotNone(
                    cp.policy._rule_error(cp.policy._normalize_pattern(pattern),
                                          "allow"))

    def test_a_newline_ending_an_inner_label_is_refused(self):
        # `$` matches before a final newline, and normalizing strips only the ends of
        # the whole pattern, so a newline ending any label but the last reaches the
        # label check. Stored, it is a rule that never matches.
        for pattern in ("example\n.com", "a.b\n.com", ".example\n.com"):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertIsNotNone(
                        cp.policy._rule_error(cp.policy._normalize_pattern(pattern),
                                              action))

    def test_a_pattern_is_bounded_at_253_characters(self):
        # Every label is short, so only the bound on the whole pattern can refuse these.
        accepted, refused = "a." * 125 + "com", "a." * 125 + "comm"
        self.assertEqual((len(accepted), len(refused)), (253, 254))
        for action in ("allow", "block"):
            with self.subTest(action=action):
                self.assertIsNone(cp.policy._rule_error(accepted, action))
                self.assertEqual(
                    cp.policy._rule_error(refused, action),
                    f"pattern is 254 characters; the DNS ceiling is "
                    f"{cp.policy._PATTERN_MAX_LEN}")

    def test_a_63_character_label_is_accepted(self):
        label = "a" * 63
        for pattern in (label + ".example.com", "." + label + ".example.com"):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertIsNone(cp.policy._rule_error(pattern, action))

    def test_a_64_character_label_is_refused_naming_the_limit(self):
        # No DNS name has one, so stored it is a rule that never matches. The last
        # pattern is also under the wildcard floor, whose reason would send the operator
        # to add a label to a pattern that stays refused.
        label = "a" * 64
        for pattern in (label + ".example.com", "." + label + ".example.com",
                        "a." + label + ".com", "." + label):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertEqual(
                        cp.policy._rule_error(pattern, action),
                        f"a label is 64 characters; the DNS ceiling is "
                        f"{cp.policy._LABEL_MAX_LEN} per label")

    def test_a_long_label_outside_the_charset_gets_the_charset_reason(self):
        # DNS counts octets, which a character count equals only for ASCII.
        self.assertIn("is not a hostname pattern",
                      cp.policy._rule_error("\u00e9" * 64 + ".com", "allow"))

    def test_an_ip_literal_is_a_valid_exact_pattern(self):
        self.assertIsNone(cp.policy._rule_error("10.0.0.7", "allow"))

    def test_a_wildcard_over_an_ip_literal_is_refused(self):
        # `.10.0.0.7` would be compared as a suffix and match nothing — inert again,
        # and it passes the label check, so it needs its own refusal.
        self.assertIsNotNone(cp.policy._rule_error(".10.0.0.7", "allow"))

    def test_an_ipv6_scope_id_is_refused(self):
        # `ipaddress` accepts any text after the `%`, so an address literal skips the
        # label check with a space or a newline in it. An ordinary scope id goes too.
        for pattern in ("fe80::1%a b", "fe80::1%a\nb", "fe80::1%$$", "[fe80::1%zz]",
                        "fe80::1%eth0", "2606:4700::1111%zz"):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertEqual(
                        cp.policy._rule_error(cp.policy._normalize_pattern(pattern),
                                              action),
                        f"{pattern!r} has an IPv6 scope id (the part from '%'); write "
                        f"the address without it")

    def test_an_address_in_square_brackets_is_refused(self):
        # For a well-formed request the proxy asks about the bare address, so even the
        # balanced form would not match it.
        for pattern in ("[2001:db8::1]", "[1.2.3.4]", "[::1", "::1]", "[[::1]]",
                        "]1.2.3.4[", "1.2.3.4["):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertEqual(
                        cp.policy._rule_error(cp.policy._normalize_pattern(pattern),
                                              action),
                        f"{pattern!r} has square brackets; write the address without "
                        f"them")

    def test_a_bare_ipv6_address_is_a_valid_exact_pattern(self):
        for pattern in ("2001:db8::1", "2001:db8:0:0:0:0:0:1", "::ffff:1.2.3.4"):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    self.assertIsNone(cp.policy._rule_error(pattern, action))

    def test_whatever_is_accepted_is_already_normalized(self):
        """Over raw input, not only what today's callers send."""
        for pattern in ("example.com", ".example.com", "10.0.0.7", "2001:db8::1",
                        "2001:DB8::1", "::FFFF:1.2.3.4", "fe80::1%a ", "fe80::1%A",
                        "fe80::1%a.", " example.com", "example.com ", "example.com.",
                        ".example.com.", " 10.0.0.7", "10.0.0.7 ", "10.0.0.7.",
                        " 2001:db8::1 ", "2001:db8::1.", "Example.com",
                        ".EXAMPLE.com"):
            for action in ("allow", "block"):
                with self.subTest(pattern=pattern, action=action):
                    if cp.policy._rule_error(pattern, action) is None:
                        self.assertEqual(cp.policy._normalize_pattern(pattern), pattern)
        # Not met by refusing everything: normalized, the upper-case address passes.
        for action in ("allow", "block"):
            with self.subTest(action=action):
                self.assertEqual(
                    cp.policy._rule_error("2001:DB8::1", action),
                    "'2001:DB8::1' is not in the form rules are stored in (lower case)")
                self.assertIsNone(cp.policy._rule_error(
                    cp.policy._normalize_pattern("2001:DB8::1"), action))

    def test_an_unknown_action_is_refused(self):
        self.assertIsNotNone(cp.policy._rule_error("example.com", "hold"))

    def test_the_configured_class_names_exclude_the_unclassified_one(self):
        # A rule scoped to "whoever we could not identify" would grant to every future
        # unidentified client. `resolve` refuses it explicitly; here it is excluded by
        # construction, and this asserts that construction rather than trusting it.
        self.assertNotIn(cp.policy.UNCLASSIFIED, cp.policy._class_names())
        self.assertIn(CLASS, cp.policy._class_names())


def _create(pattern, action="allow", client_class=CLASS, request=None):
    return cp.api_egress.create_rule(
        cp.api_egress.RuleCreateRequest(pattern=pattern, action=action,
                                        client_class=client_class),
        request if request is not None else _FakeRequest())


def _shown_rule(rule_id, seen=None):
    """The ``RuleExpectation`` fields a page showing the rule as it stands sends;
    ``seen`` overrides fields of that row, for a page that is out of date."""
    with cp.store._connect() as conn:
        row = conn.execute("SELECT pattern, action, client_class FROM rules WHERE id=?",
                           (rule_id,)).fetchone()
    shown = {**(dict(row) if row else {}), **(seen or {})}
    return {"expected_pattern": shown.get("pattern"),
            "expected_action": shown.get("action"),
            "expected_client_class": shown.get("client_class")}


def _edit_rule(rule_id, pattern, action, request=None, seen=None):
    return cp.api_egress.edit_rule(
        rule_id, cp.api_egress.RuleEditRequest(pattern=pattern, action=action,
                                               **_shown_rule(rule_id, seen)),
        request if request is not None else _FakeRequest())


def _revoke_rule(rule_id, request=None, seen=None):
    return cp.api_egress.revoke_rule(
        rule_id, cp.api_egress.RuleRevokeRequest(**_shown_rule(rule_id, seen)),
        request if request is not None else _FakeRequest())


#: What another operator can do to `race.example (block)` between the check and the
#: write: the column it changes and the new value, or None for a revoke. No route
#: changes a rule's class, so that one is a backstop, as the id-reuse tests are.
_RACING_WRITES = (("action", "allow"), ("pattern", "moved.example"),
                  ("client_class", "mcp"), None)


def _assert_a_racing_write_stands(case, write):
    """``write(rule_id)`` loses to each of ``_RACING_WRITES`` committing after
    ``_stale``'s check, which only its own WHERE can notice: a 409 naming the rule as
    it now is, or a 404 where it is gone, with the store as the other write left it."""
    def stored():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM rules")]

    for change in _RACING_WRITES:
        with case.subTest(other=change or "revoked"):
            _set_rules([("race.example", "block")])
            rule_id = stored()[0]["id"]
            left = []

            def other_operator(rid, row, req, change=change, left=left):
                with cp.store._connect() as conn:
                    if change is None:
                        conn.execute("DELETE FROM rules WHERE id=?", (rid,))
                    else:
                        conn.execute(f"UPDATE rules SET {change[0]}=? WHERE id=?",  # noqa: S608 (fixed names)
                                     (change[1], rid))
                left.extend(stored())

            with mock.patch.object(cp.api_egress, "_stale",
                                   side_effect=other_operator):
                resp = write(rule_id)
            if change is None:
                case.assertEqual(resp.status_code, 404)
                case.assertEqual(resp.body, {"ok": False, "detail": "unknown rule"})
            else:
                case.assertEqual(resp.status_code, 409)
                case.assertEqual(resp.body["current"], {
                    "id": rule_id, "pattern": "race.example", "action": "block",
                    "client_class": CLASS, change[0]: change[1]})
            case.assertEqual(stored(), left)


class RuleWriterTests(unittest.TestCase):
    """Every pattern written to the egress ``rules`` table was first passed to
    ``policy._rule_error``, in the function that writes it or, for the seed, before
    the writer is called. The writers' own tests hold what each does with a refusal;
    this fails when a new write skips the check.

    It reads source, so it does not see:

      - a table name built at run time, quoted or schema-qualified (``"rules"``,
        ``[rules]``, ``main.rules``);
      - a check in a branch the write does not depend on: it compares line numbers,
        not control flow;
      - a variable reassigned between the check and the write;
      - a result that is ignored."""

    #: ``rules`` alone: ``rules_migrating`` and ``repo_rules`` are other tables.
    _WRITE = re.compile(
        r"(?:INSERT(?:\s+OR\s+\w+)?|REPLACE)\s+INTO\s+rules\b"
        r"|UPDATE(?:\s+OR\s+\w+)?\s+rules\s+SET", re.IGNORECASE)

    def _unvalidated(self, source):
        """The function around each write to ``rules`` in ``source`` that is not seen to
        be validated, one entry per write, ``<module>`` for one outside any function.

        Validated is one shape only: the statement passed straight to a call with a
        tuple whose first two values are, as written, the arguments of an earlier
        ``policy._rule_error`` call in the same function."""
        tree = ast.parse(source)
        parents = {child: node for node in ast.walk(tree)
                   for child in ast.iter_child_nodes(node)}

        def scope(node):
            while node in parents and not isinstance(
                    node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                node = parents[node]
            return node

        checks = [(scope(node), node.lineno, [ast.unparse(arg) for arg in node.args])
                  for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and ast.unparse(node.func) == "policy._rule_error"]
        found = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and self._WRITE.search(node.value)):
                continue
            around = scope(node)
            # An f-string's text is a constant inside it; the f-string is the statement.
            statement = parents[node] if isinstance(parents[node], ast.JoinedStr) else node
            match parents[statement]:
                case ast.Call(args=[_, ast.Tuple(elts=[pattern, action, *_])], lineno=line):
                    bound = [ast.unparse(pattern), ast.unparse(action)]
                    validated = any(where is around and at < line and given == bound
                                    for where, at, given in checks)
                case _:
                    validated = False
            if not validated:
                found.append(getattr(around, "name", "<module>"))
        return sorted(found)

    def test_every_write_to_rules_is_validated(self):
        found = [(path.name, name)
                 for path in sorted((ROOT / "control-plane").glob("*.py"))
                 for name in self._unvalidated(path.read_text(encoding="utf-8"))]
        # The one exception: store.py sits below policy and cannot call it, so the seed
        # is validated by its caller, app.py's boot, which SeedTests holds. A new caller
        # of _seed_if_empty adds no SQL, so it is not seen here.
        self.assertEqual(
            found, [("store.py", "_seed_if_empty")],
            "a write to the egress rules table is not seen to be validated: call "
            "policy._rule_error(pattern, action) earlier in the same function and bind "
            "those two first, in a tuple passed with the statement. If the write is "
            "validated elsewhere, update this test to say where")

    _CHECK = "    error = policy._rule_error(pattern, action)\n"
    _INSERT = ("    conn.execute('INSERT INTO rules(pattern, action) VALUES (?, ?)', "
               "(pattern, action))\n")

    def test_a_write_of_the_values_just_validated_is_accepted(self):
        update = ("    conn.execute(f'UPDATE rules SET pattern=?, action=? WHERE {ROW}', "
                  "(pattern, action, rule_id))\n")
        for write in (self._INSERT, update):
            with self.subTest(write=write):
                self.assertEqual(
                    self._unvalidated("def f():\n" + self._CHECK + write), [])

    def test_a_write_not_seen_to_be_validated_is_reported(self):
        check, insert = self._CHECK, self._INSERT
        other_pattern = insert.replace("(pattern, action))", "(row['host'], action))")
        other_action = insert.replace("(pattern, action))", "(pattern, 'allow'))")
        as_list = insert.replace("(pattern, action))", "[pattern, action])")
        for label, source, expected in (
            ("no check", "def f():\n" + insert, ["f"]),
            ("no check, async", "async def f():\n" + insert, ["f"]),
            ("another check", "def f():\n"
             + check.replace("_rule_error", "_repo_rule_error") + insert, ["f"]),
            ("another pattern bound", "def f():\n" + check + other_pattern, ["f"]),
            ("another action bound", "def f():\n" + check + other_action, ["f"]),
            ("values not in a tuple", "def f():\n" + check + as_list, ["f"]),
            ("the values of another statement", "def f():\n" + check
             + insert.replace("execute(", "execute(other, (pattern, action), ")
             .replace(", (pattern, action))", ")"), ["f"]),
            ("checked after", "def f():\n" + insert + check, ["f"]),
            ("checked after, on one line",
             "def f():\n" + insert.rstrip() + "; " + check.strip(), ["f"]),
            ("checked in another function",
             "def g():\n" + check + "def f():\n" + insert, ["f"]),
            ("a second write, not validated",
             "def f():\n" + check + insert + other_pattern, ["f"]),
            ("two writes, neither validated", "def f():\n" + insert + insert, ["f", "f"]),
            ("SQL in a constant",
             "SQL = 'INSERT INTO rules(pattern, action) VALUES (?, ?)'\n"  # noqa: S608 (parsed, never run)
             "def f():\n" + check + "    conn.execute(SQL, (pattern, action))\n",
             ["<module>"]),
        ):
            with self.subTest(label):
                self.assertEqual(self._unvalidated(source), expected)

    def test_which_statements_write_to_rules(self):
        for sql, expected in (
            ("INSERT INTO rules(pattern) VALUES (?)", ["<module>"]),
            ("INSERT OR IGNORE INTO rules(pattern) VALUES (?)", ["<module>"]),
            ("REPLACE INTO rules(pattern) VALUES (?)", ["<module>"]),
            ("UPDATE rules SET pattern=?", ["<module>"]),
            ("UPDATE OR REPLACE rules SET pattern=?", ["<module>"]),
            ("insert\nor\tignore\n into\trules (pattern) values (?)", ["<module>"]),
            ("update\nor\treplace\n rules\n set pattern=?", ["<module>"]),
            ("INSERT INTO rules_migrating(pattern) VALUES (?)", []),
            ("INSERT INTO repo_rules(pattern) VALUES (?)", []),
            ("UPDATE repo_rules SET pattern=?", []),
            ("SELECT pattern FROM rules", []),
            ("DELETE FROM rules WHERE id=?", []),
            ("cannot update rules from here", []),
        ):
            with self.subTest(sql):
                self.assertEqual(self._unvalidated(f"conn.execute({sql!r})"), expected)


#: Integers SQLite cannot bind (``store.SQLITE_INTEGERS``): the first past each end,
#: and one far out. FastAPI hands any of them to a handler as an int, a path id or
#: ``/authorize``'s port, and unguarded each raises OverflowError in the query, a 500.
_OUT_OF_RANGE = (2**63, -2**63 - 1, 10**23)

#: The ends of that range, which do bind: an id at either names no row, and is
#: answered by the lookup as any unknown id is; a port at either is recorded.
_RANGE_ENDS = (2**63 - 1, -2**63)


def _unseen_rule():
    """The expectation fields of a page that shows no rule. ``_shown_rule`` reads the
    row first, which an out-of-range id cannot do."""
    return {"expected_pattern": None, "expected_action": None,
            "expected_client_class": None}


class CreateRuleTests(_CPTestCase):
    """``create_rule`` — the config-first half of policy.

    Every other rule in the store is downstream of something the agent already did:
    the seed file is a declared allowlist, and a `*_persist` approval can only write
    about a host that was requested. So an operator could answer questions and never
    state a position — pre-authorizing a registry meant letting a build block for the
    hold window first, and writing a BLOCK before anything asked for it was not
    expressible at all."""

    def _row(self, pattern, client_class=CLASS):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT * FROM rules WHERE pattern=? AND client_class=?",
                (pattern, client_class)).fetchone()

    def test_a_rule_is_written_and_decides_immediately(self):
        # End to end through `_decide` rather than by inspecting the table: the point
        # is that policy changes, not that a row exists.
        self.assertEqual(cp.policy._decide("pypi.example", CLASS)[0], "hold")
        resp = _create("pypi.example", "allow")
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(cp.policy._decide("pypi.example", CLASS)[0], "allow")

    def test_a_block_can_be_written_before_anything_asks_for_it(self):
        # The case the resolve path cannot express at all: there is no card to click,
        # because nothing has been requested.
        _create("evil.example", "block")
        self.assertEqual(cp.policy._decide("evil.example", CLASS)[0], "deny")

    def test_the_stored_rule_is_the_normalized_pattern(self):
        _create(" .Example.COM. ", "allow")
        self.assertIsNotNone(self._row(".example.com"))

    def test_the_source_is_server_set_and_not_caller_supplied(self):
        """'seed' is the value ``revoke_rule`` refuses to delete, so a caller that
        could set it could write an UNREVOCABLE rule — and one that would also stop
        every later boot from loading the seed file, since the table is no longer
        empty. The model has no such field; this asserts the model stays that way."""
        req = cp.api_egress.RuleCreateRequest(pattern="sneaky.example", action="allow",
                                              client_class=CLASS, source="seed")
        cp.api_egress.create_rule(req, _FakeRequest())
        self.assertEqual(self._row("sneaky.example")["source"], "operator")

    def test_an_unconfigured_client_class_is_refused(self):
        """The quiet failure this endpoint is most exposed to: a typo inserts cleanly,
        lists cleanly, and decides nothing — while the operator reads the rules view
        and believes the host is covered."""
        resp = _create("example.com", "allow", client_class="sandox")
        self.assertEqual(resp.status_code, 400)
        self.assertIsNone(self._row("example.com", "sandox"))
        # And the refusal names the classes that would work, so it has a next step.
        self.assertIn(CLASS, json.dumps(resp.body))

    def test_the_unclassified_pseudo_class_is_refused(self):
        # Same refusal `resolve` makes on its persist path, and for the same reason: a
        # rule keyed to "whoever we could not identify" grants to every future one.
        resp = _create("example.com", "allow",
                       client_class=cp.policy.UNCLASSIFIED)
        self.assertEqual(resp.status_code, 400)

    def test_a_single_label_wildcard_allow_is_refused(self):
        resp = _create(".com", "allow")
        self.assertEqual(resp.status_code, 400)
        self.assertIsNone(self._row(".com"))

    def test_a_wildcard_that_would_match_addresses_is_refused_as_an_allow_only(self):
        self.assertEqual(_create(".3.4", "allow").status_code, 400)
        self.assertEqual(_rules(), set())
        self.assertEqual(cp.policy._decide("8.8.3.4", CLASS)[0], "hold")
        self.assertEqual(_create(".3.4", "block").status_code, 201)
        self.assertEqual(_rules(), {(".3.4", "block")})

    def test_a_malformed_pattern_is_refused_rather_than_stored_inert(self):
        resp = _create("http://example.com", "allow")
        self.assertEqual(resp.status_code, 400)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 0)

    def test_a_newline_inside_a_label_is_refused_rather_than_stored_inert(self):
        resp = _create("example\n.com", "allow")
        self.assertEqual(resp.status_code, 400)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 0)

    def test_a_newline_inside_a_scope_id_is_refused_rather_than_stored_inert(self):
        resp = _create("fe80::1%a\nb", "allow")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(_rules(), set())

    def test_the_opposite_action_is_a_conflict_not_a_replacement(self):
        """Nothing in this service replaces a rule. The dangerous direction is
        allow-over-block: the operator believes a subtree is permanently blocked, and
        every later request to it is allowed without even raising a hold."""
        _create("evil.example", "block")
        resp = _create("evil.example", "allow")
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(self._row("evil.example")["action"], "block")
        # And the conflict is described, so the UI can say which rule is in the way.
        self.assertEqual(resp.body["conflict"]["action"], "block")

    def test_the_conflict_names_the_fix_that_works_for_that_rule(self):
        # The UI shows `detail` verbatim, so it has to be advice the operator can take.
        # An operator rule can be edited or revoked; a seed rule can be neither here
        # (edit_rule and revoke_rule both refuse it), so its fix is a migration.
        _create("evil.example", "block")
        detail = _create("evil.example", "allow").body["detail"]
        self.assertTrue(detail.endswith(
            " nothing here replaces a rule. Edit it, or revoke it first, or write a "
            "different pattern."), detail)
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('pypi.org', 'allow', 'seed', 0, ?)",
                         (CLASS,))
            conn.commit()
        detail = _create("pypi.org", "block").body["detail"]
        self.assertTrue(detail.endswith(
            f" nothing here replaces a rule. {SEED_RULE_CHANGE} Or write a different "
            f"pattern."), detail)

    def test_the_same_rule_twice_reports_a_non_write_rather_than_an_error(self):
        # The policy asked for IS the policy — but the response must not claim a write
        # it did not make, which is the distinction `resolve` already draws.
        first = _create("example.com", "allow")
        second = _create("example.com", "allow")
        self.assertEqual(second.status_code, 200)
        body = second.body
        self.assertFalse(body["created"])
        self.assertTrue(body["already_present"])
        self.assertEqual(body["id"], first.body["id"])

    def test_the_same_pattern_in_another_class_is_a_separate_rule(self):
        # Not a conflict: uniqueness is the PAIR, and refusing here would make one
        # class's policy unwritable because another's already covered the host.
        other = next(c for c in cp.policy._class_names() if c != CLASS)
        self.assertEqual(_create("example.com", "allow").status_code, 201)
        self.assertEqual(_create("example.com", "block", client_class=other)
                         .status_code, 201)
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("example.com", other)[0], "deny")

    def test_creation_is_audited_with_provenance(self):
        """Stronger version of the reason revocation is audited: this writes standing
        policy from nothing, so once the rule is in the table it looks exactly like one
        a human approved at a card. The record is the only thing that can tell them
        apart."""
        with mock.patch.object(cp.store, "_audit") as audit:
            _create(".github.example", "allow",
                    request=_FakeRequest(peer="172.31.0.9"))
        self.assertEqual(audit.call_args.args[0], "create")
        kwargs = audit.call_args.kwargs
        self.assertEqual(kwargs["host"], ".github.example")
        self.assertIn("peer=172.31.0.9", kwargs["actor"])
        # The class the rule governs is part of what was written, so the reason names
        # it; `client_class` stays empty, since no client made this row.
        self.assertIn(f"client class {CLASS}", kwargs["reason"])
        self.assertIsNone(kwargs.get("client_class"))
        # The scope, in words, because a leading dot is a wildcard that looks like a
        # hostname — the same thing the rules view spells out.
        self.assertIn("host + subdomains", kwargs["reason"])

    def test_the_reason_and_the_response_say_where_the_host_lands(self):
        """Computed from `_decide` after the write, not assumed from the action: an
        allow under a wider block is still denied, and "now allows" would record the
        opposite. The response carries the same words, for the page's notice."""
        cases = (
            ("decided by itself", [], "api.example.com", "allow"),
            ("allow under a wider block", [(".example.com", "block")],
             "api.example.com", "deny"),
        )
        for name, standing, host, decision in cases:
            with self.subTest(case=name):
                _set_rules(standing)
                with mock.patch.object(cp.store, "_audit") as audit:
                    resp = _create(host, "allow")
                reason = audit.call_args.kwargs["reason"]
                after = cp.policy._decide(host, CLASS)
                self.assertEqual(after[0], decision)
                self.assertIn(after[1], reason)
                self.assertNotIn("without being held", reason)
                self.assertEqual(resp.status_code, 201)
                self.assertIn(resp.body["landing"], reason)
                self.assertIn(after[1], resp.body["landing"])
                # The decision itself too, so the page need not parse the words.
                self.assertEqual(resp.body["landing_decisions"], [decision])

    def test_a_wildcard_create_reports_apex_and_subtree_decisions(self):
        # A narrower block under the new allow denies its own host; the reason keeps
        # the subdomains qualified, and the decisions are the apex's and the subtree's.
        _set_rules([("evil.example.com", "block"), ("example.com", "block")])
        with mock.patch.object(cp.store, "_audit") as audit:
            resp = _create(".example.com", "allow")
        reason = audit.call_args.kwargs["reason"]
        self.assertIn("its subdomains that no narrower rule or lease names: allowed "
                      "by rule (.example.com", reason)
        self.assertEqual(resp.body["landing_decisions"], ["deny", "allow"])
        self.assertEqual(cp.policy._decide("evil.example.com", CLASS)[0], "deny")

    def test_a_refused_creation_is_not_audited(self):
        # A refusal changed nothing, and a `create` row for a rule that does not exist
        # would be a decision log describing policy that was never in force.
        with mock.patch.object(cp.store, "_audit") as audit:
            _create(".com", "allow")
        audit.assert_not_called()

    def test_a_created_rule_can_be_revoked(self):
        # The round trip: what this writes is an operator rule, so the other half of
        # the governance plane can take it back.
        rid = _create("example.com", "allow").body["id"]
        self.assertEqual(
            _revoke_rule(rid, _FakeRequest()).status_code, 200)
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "hold")


def _served(**kw):
    """The grouped rows ``/api/audit`` serves.

    The endpoint returns ``{"rows": [...], "total": n}`` — the total being what the
    view is a window onto. These tests are about the rows unless they say otherwise,
    so the unwrapping lives here rather than in forty assertions."""
    return cp.api_views.api_audit(**kw)["rows"]


class EditRuleTests(_CPTestCase):
    """``edit_rule`` — the third verb, and the one that makes the other two a plane
    rather than a pair.

    Create and revoke could express every END STATE already; what they could not
    express is a TRANSITION. Narrowing `.example.com` to `api.example.com` meant
    revoking and re-creating, which is two audit rows that each describe half of an
    intent, and a window in between where the whole subtree was unknown and every
    request under it was held one card at a time. The window failed closed, so this is
    not a hole being closed — it is an operation that was being simulated by two."""

    def _rule(self, pattern, action="allow", source="operator", client_class=CLASS):
        with cp.store._connect() as conn:
            cur = conn.execute(
                "INSERT INTO rules(pattern, action, source, created_at, client_class) "
                "VALUES (?,?,?,?,?)", (pattern, action, source, 1234.0, client_class))
            conn.commit()
            return cur.lastrowid

    def _edit(self, rule_id, pattern, action, request=None):
        return _edit_rule(rule_id, pattern, action, request)

    def test_an_action_flips_in_one_operation(self):
        # Through `_decide`, like the create tests: the assertion is that policy moved,
        # not that a column did.
        rid = self._rule("evil.example", "block")
        self.assertEqual(cp.policy._decide("evil.example", CLASS)[0], "deny")
        resp = self._edit(rid, "evil.example", "allow")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(cp.policy._decide("evil.example", CLASS)[0], "allow")

    def test_a_pattern_narrows_in_one_operation(self):
        """The motivating case. Afterwards the subtree is unknown again and the one
        host is allowed — and at no point was the rule absent."""
        rid = self._rule(".example.com", "allow")
        self._edit(rid, "api.example.com", "allow")
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("other.example.com", CLASS)[0], "hold")

    def test_the_rule_keeps_its_id_and_its_age(self):
        """The same rule with different terms, not a new one. ``created_at`` says when
        the policy came into force and the rules view sorts on it; the audit row is
        where the change is dated."""
        rid = self._rule("example.com", "allow")
        self._edit(rid, "api.example.com", "block")
        with cp.store._connect() as conn:
            row = conn.execute("SELECT * FROM rules WHERE id=?", (rid,)).fetchone()
        self.assertEqual(row["pattern"], "api.example.com")
        self.assertEqual(row["action"], "block")
        self.assertEqual(row["created_at"], 1234.0)
        self.assertEqual(row["source"], "operator")

    def test_the_stored_pattern_is_normalized(self):
        rid = self._rule("example.com", "allow")
        self._edit(rid, " .Example.NET. ", "allow")
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT pattern FROM rules WHERE id=?",
                             (rid,)).fetchone()["pattern"], ".example.net")

    def test_a_seed_rule_is_refused_by_the_backend(self):
        """Refused for a STRONGER reason than the revoke case. A revoked seed rule at
        least leaves, and the next boot on an empty table loads the file again; an
        edited one stays, deciding, while the reviewed file under version
        control says something else about the same host."""
        rid = self._rule("pypi.org", "allow", source="seed")
        resp = self._edit(rid, "evil.example", "allow")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(
            resp.body["detail"],
            f"pypi.org came from the policy seed and cannot be edited here. "
            f"{SEED_RULE_CHANGE}")
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT pattern FROM rules WHERE id=?",
                             (rid,)).fetchone()["pattern"], "pypi.org")

    def test_an_unknown_id_is_a_404_not_a_silent_success(self):
        self.assertEqual(self._edit(999999, "example.com", "allow").status_code, 404)

    def _edit_unseen(self, rule_id, pattern, action):
        return cp.api_egress.edit_rule(
            rule_id, cp.api_egress.RuleEditRequest(pattern=pattern, action=action,
                                                   **_unseen_rule()),
            _FakeRequest())

    def test_an_id_sqlite_cannot_hold_is_a_404_and_changes_nothing(self):
        self._rule("example.com", "block")
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(rule_id=bad):
                resp = self._edit_unseen(bad, "example.com", "allow")
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown rule"})
        self.assertEqual(_rules(), {("example.com", "block")})

    def test_a_bad_pattern_is_a_400_whatever_the_id(self):
        # The pattern is checked before the row is looked up, so an id SQLite cannot
        # hold meets the same refusal an unknown one does.
        for rid in (999999, *_OUT_OF_RANGE):
            with self.subTest(rule_id=rid):
                self.assertEqual(
                    self._edit_unseen(rid, "http://evil.example", "allow").status_code,
                    400)

    def test_a_stale_edit_does_not_land_on_the_rule_created_after_a_revoke(self):
        # The edit writes the typed pattern and action, so landing on another rule
        # would replace it wholesale: here, turn a block into an allow.
        stale = self._rule("old.example", "block")
        _revoke_rule(stale, _FakeRequest())
        fresh = self._rule("evil.example", "block")
        self.assertNotEqual(fresh, stale)
        resp = _edit_rule(stale, "evil.example", "allow", seen={
            "pattern": "old.example", "action": "block", "client_class": CLASS})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(cp.policy._decide("evil.example", CLASS)[0], "deny")

    def test_an_edit_over_another_operators_edit_is_refused(self):
        # Two pages show `evil.example` blocked; one allows it, then the other, still
        # showing the block, narrows it. Without the expectation the second write would
        # silently undo the first operator's decision.
        rid = self._rule("evil.example", "block")
        self._edit(rid, "evil.example", "allow")
        resp = _edit_rule(rid, "api.evil.example", "block", seen={"action": "block"})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["current"]["action"], "allow")
        self.assertEqual(_rules(), {("evil.example", "allow")})

    def test_an_edit_landing_on_a_different_rule_under_the_same_id_is_refused(self):
        # The id names whatever row holds it now. Reused here by hand; the store
        # does not hand an id on, so this is the backstop for a row that reached it
        # some other way.
        # Same action on both, so only the pattern tells them apart; the stale save
        # would turn the block on evil.example into one on old.example.
        rid = self._rule("old.example", "block")
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM rules WHERE id=?", (rid,))
            conn.execute("INSERT INTO rules(id, pattern, action, source, created_at, "
                         "client_class) VALUES (?, 'evil.example', 'block', "
                         "'operator', 0, ?)", (rid, CLASS))
        resp = _edit_rule(rid, "old.example", "allow",
                          seen={"pattern": "old.example"})
        self.assertEqual(resp.status_code, 409)
        self.assertIn("evil.example (block)", resp.body["detail"])
        self.assertEqual(cp.policy._decide("evil.example", CLASS)[0], "deny")

    def test_a_write_landing_after_the_check_is_not_overwritten(self):
        # Another operator's write commits between `_stale`'s read and this one. The
        # write's own WHERE is what notices.
        _assert_a_racing_write_stands(
            self, lambda rule_id: self._edit(rule_id, "api.race.example", "block"))

    def test_the_class_is_part_of_what_the_edit_expects(self):
        rid = self._rule("example.com", "block")
        resp = _edit_rule(rid, "example.com", "allow", seen={"client_class": "mcp"})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "deny")

    def test_a_malformed_pattern_is_refused_and_changes_nothing(self):
        rid = self._rule("example.com", "allow")
        resp = self._edit(rid, "http://evil.example", "allow")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(_rules(), {("example.com", "allow")})

    def test_a_newline_inside_a_label_is_refused_and_changes_nothing(self):
        rid = self._rule("example.com", "allow")
        resp = self._edit(rid, "example\n.com", "allow")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(_rules(), {("example.com", "allow")})

    def test_a_newline_inside_a_scope_id_is_refused_and_changes_nothing(self):
        rid = self._rule("example.com", "allow")
        resp = self._edit(rid, "fe80::1%a\nb", "allow")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(_rules(), {("example.com", "allow")})

    def test_the_wildcard_floor_applies_here_too(self):
        """``policy._rule_error`` is the whole of the validation, exactly as it is for
        ``create_rule`` — there is no ``_persist_candidates`` bounded set behind an
        edit either, so an unvalidated one would be the widest input in the service."""
        rid = self._rule("example.com", "allow")
        self.assertEqual(self._edit(rid, ".com", "allow").status_code, 400)
        # Still permitted as a BLOCK, which is the asymmetry that floor encodes.
        self.assertEqual(self._edit(rid, ".com", "block").status_code, 200)

    def test_an_edit_to_a_wildcard_that_would_match_addresses_is_refused(self):
        rid = self._rule("foo.3.4", "allow")
        self.assertEqual(self._edit(rid, ".3.4", "allow").status_code, 400)
        self.assertEqual(_rules(), {("foo.3.4", "allow")})
        self.assertEqual(self._edit(rid, ".3.4", "block").status_code, 200)
        self.assertEqual(_rules(), {(".3.4", "block")})

    def test_colliding_with_another_rule_is_a_conflict_not_a_merge(self):
        """``UNIQUE(pattern, client_class)`` would otherwise surface as an opaque 500,
        and silently merging two rules into one would lose whichever action lost."""
        keep = self._rule("evil.example", "block")
        rid = self._rule("other.example", "allow")
        resp = self._edit(rid, "evil.example", "allow")
        self.assertEqual(resp.status_code, 409)
        # Both rules survive the refusal, unchanged.
        self.assertEqual(_rules(), {("evil.example", "block"),
                                    ("other.example", "allow")})
        self.assertIn(str(keep), json.dumps(resp.body))

    def test_the_clash_names_the_fix_that_works_for_the_other_rule(self):
        # The UI shows `detail` verbatim. A seed rule cannot be revoked here, so a clash
        # with one says how it changes instead.
        self._rule("evil.example", "block")
        self._rule("pypi.org", "allow", source="seed")
        rid = self._rule("other.example", "allow")
        for pattern, held, action, fix in (
                ("evil.example", "block", "allow", "Revoke one of them first."),
                ("pypi.org", "allow", "block",
                 f"{SEED_RULE_CHANGE} Or write a different pattern.")):
            with self.subTest(pattern=pattern):
                resp = self._edit(rid, pattern, action)
                self.assertEqual(resp.status_code, 409)
                self.assertEqual(
                    resp.body["detail"],
                    f"another standing rule already covers '{pattern}' for client class "
                    f"'{CLASS}' and {held}s it; nothing here merges two rules. {fix}")

    def test_changing_only_the_action_does_not_collide_with_itself(self):
        """The bug the ``id<>?`` clause exists for: the row being edited already holds
        the target pattern, so a naive uniqueness check refuses every action flip."""
        rid = self._rule("evil.example", "block")
        self.assertEqual(self._edit(rid, "evil.example", "allow").status_code, 200)

    def test_a_rule_in_another_class_is_not_a_collision(self):
        # Uniqueness is (pattern, class), and the edit stays inside its own class.
        self._rule("evil.example", "block", client_class="mcp")
        rid = self._rule("other.example", "allow")
        self.assertEqual(self._edit(rid, "evil.example", "allow").status_code, 200)

    def test_an_edit_that_changes_nothing_reports_a_non_write(self):
        """The policy asked for IS the policy — not an error. Reported as a non-write
        so nothing confirms a change, and so the log does not gain a row saying
        standing policy moved on a request that moved nothing."""
        rid = self._rule("example.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            resp = self._edit(rid, "example.com", "allow")
        self.assertEqual(resp.status_code, 200)
        self.assertIs(resp.body["changed"], False)
        # Nothing was written, so there is no landing to report.
        self.assertNotIn("landing", resp.body)
        self.assertNotIn("landing_decisions", resp.body)
        audit.assert_not_called()

    def _assert_lands(self, resp, audit, host, client_class, decision):
        """The answer and the one audit reason say where ``host`` lands, as
        ``_decide`` answers it after the write."""
        after = cp.policy._decide(host, client_class)
        self.assertEqual(after[0], decision)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["landing_decisions"], [decision])
        self.assertEqual(resp.body["landing"],
                         f"for client class {client_class}, {host}: {after[1]}")
        self.assertEqual(audit.call_count, 1)
        self.assertIn(resp.body["landing"], audit.call_args.kwargs["reason"])

    def test_the_reason_and_the_response_say_where_the_new_pattern_lands(self):
        # As for a create: an edit into an allow under a wider block is still denied.
        wider = (".example.com", "block")
        for name, standing, before, after, decision in (
                ("allow under a wider block", [wider], "block", "allow", "deny"),
                ("allow with no wider block", [], "block", "allow", "allow"),
                ("into a block", [], "allow", "block", "deny")):
            with self.subTest(case=name):
                _set_rules(standing)
                rid = self._rule("old.example.com", before)
                with mock.patch.object(cp.store, "_audit") as audit:
                    resp = self._edit(rid, "api.example.com", after)
                self._assert_lands(resp, audit, "api.example.com", CLASS, decision)

    def test_an_edit_to_a_wildcard_reports_apex_and_subtree_decisions(self):
        _set_rules([("example.com", "block")])
        rid = self._rule("api.example.com", "allow")
        resp = self._edit(rid, ".example.com", "allow")
        self.assertEqual(resp.body["landing_decisions"], ["deny", "allow"])

    def test_the_landing_is_for_the_rules_own_class(self):
        # The block is another population's, so it does not decide for this rule.
        _set_rules([(".example.com", "block")])
        rid = self._rule("old.example.com", "block", client_class="mcp")
        with mock.patch.object(cp.store, "_audit") as audit:
            resp = self._edit(rid, "api.example.com", "allow")
        self._assert_lands(resp, audit, "api.example.com", "mcp", "allow")

    def test_a_landing_that_cannot_be_computed_leaves_the_rule_as_it_was(self):
        # It is computed before the commit, so the write goes with it.
        rid = self._rule("evil.example", "block")
        with mock.patch.object(cp.store, "_audit") as audit, \
                mock.patch.object(cp.api_egress, "_landing_words",
                                  side_effect=RuntimeError("no landing")), \
                self.assertRaises(RuntimeError):
            self._edit(rid, "api.example.com", "allow")
        self.assertEqual(_rules(), {("evil.example", "block")})
        audit.assert_not_called()

    def test_the_edit_is_audited_once_with_both_states(self):
        """ONE row carrying the before AND the after. That is the whole difference from
        revoke-then-create, which wrote two rows that each described half of an intent
        with nothing tying them together."""
        rid = self._rule(".example.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            resp = self._edit(rid, "api.example.com", "block",
                              request=_FakeRequest(peer="172.31.0.9"))
        self.assertEqual(audit.call_count, 1)
        self.assertEqual(audit.call_args.args[0], "edit")
        # The whole reason: the landing names the new pattern too, so a looser check
        # would pass with the new state missing.
        self.assertEqual(audit.call_args.kwargs["reason"],
                         "rule edited; .example.com (allow) is now api.example.com "
                         f"(block, exact host); {resp.body['landing']}")
        self.assertIn("peer=172.31.0.9", audit.call_args.kwargs["actor"])
        # `host` is the NEW pattern: it is what decides from now on.
        self.assertEqual(audit.call_args.kwargs["host"], "api.example.com")

    def test_a_refused_edit_is_not_audited(self):
        rid = self._rule("example.com", "allow")
        with mock.patch.object(cp.store, "_audit") as audit:
            self._edit(rid, ".com", "allow")
        audit.assert_not_called()

    def test_the_client_class_is_not_editable(self):
        """Not an omission. Moving a rule between classes takes policy from one
        population and gives it to another, which is two changes wearing one audit row;
        revoke-then-create says that honestly. This asserts the model stays shut, the
        same way the create tests assert ``source`` does."""
        rid = self._rule("example.com", "allow")
        req = cp.api_egress.RuleEditRequest(
            pattern="example.com", action="allow", client_class="mcp",
            expected_pattern="example.com", expected_action="allow",
            expected_client_class=CLASS)
        cp.api_egress.edit_rule(rid, req, _FakeRequest())
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT client_class FROM rules WHERE id=?",
                             (rid,)).fetchone()["client_class"], CLASS)


class AuditViewTests(_CPTestCase):
    """``/api/audit`` backs the decisions table, and had no tests at all — which is
    how it went this long selecting ``stage`` that nothing rendered while omitting
    ``client``, the one column a shared control plane most needs."""

    def _rows(self, *rows):
        """REPLACE the audit table with these rows. Not via ``_audit`` — that is mocked
        by _CPTestCase, and these tests are about what the ENDPOINT serves, not about
        what the writer records.

        Replacing rather than appending, so a test can call this more than once in a
        loop. Appending made the grouping subtests count leftovers from the previous
        iteration and read 6 where they meant 2."""
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            for r in rows:
                conn.execute(
                    "INSERT INTO audit(ts, kind, stage, host, port, proto, "
                    "client, actor, method, url, reason) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (r.get("ts", 0.0), r.get("kind", "allow"), r.get("stage"),
                     r.get("host"), r.get("port"), r.get("proto"), r.get("client"),
                     r.get("actor"), r.get("method"), r.get("url"), r.get("reason")))
            conn.commit()

    def test_a_denial_says_whether_it_was_policy_or_an_outage(self):
        # The two are visually identical in the UI — same red `deny` tag, same host —
        # and mean opposite things: one is governance working, the other governance
        # absent with everything being refused. An evening was spent on that
        # ambiguity, hence the flag.
        self._rows(
            {"host": "a.example", "kind": "deny",
             "reason": "blocked by rule (a.example)"},
            {"host": "b.example", "kind": "deny", "ts": 1.0,
             "reason": "control-plane unreachable, fail-closed (timed out)"})
        got = {r["host"]: r["fail_closed"] for r in _served()}
        self.assertEqual(got, {"a.example": False, "b.example": True})

    def test_the_marker_matches_what_the_proxy_actually_writes(self):
        """The reason text is produced in proxies/egress/addon.py and classified in
        control-plane/api_views.py — two services, two images, no shared module.
        Nothing but this test connects them, and the drift is silent: a renamed reason
        simply stops being recognised and the row reverts to looking like a policy
        denial.

        Reads the addon's SOURCE rather than importing it, because the point is to pin
        the literal that ships in the other image."""
        addon = (ROOT / "proxies" / "egress" / "addon.py").read_text()
        produced = re.findall(r'Verdict\(False,\s*f?"([^"{]*)', addon)
        self.assertTrue(
            any(p.startswith(cp.api_views.FAIL_CLOSED_REASON) for p in produced),
            f"no fail-closed Verdict reason in addon.py starts with "
            f"{cp.api_views.FAIL_CLOSED_REASON!r}; found {produced!r}. If the wording "
            f"moved, move FAIL_CLOSED_REASON with it — otherwise outage denials go "
            f"back to being indistinguishable from policy denials in the UI.")

    def test_an_unrecognised_reason_is_not_marked_as_an_outage(self):
        # The classification must not fire on a word that appears in ordinary reasons
        # too — a host can legitimately be named after the control plane.
        self._rows({"host": "c.example", "kind": "deny",
                    "reason": "blocked by rule (control-plane-mirror.example)"})
        self.assertFalse(_served()[0]["fail_closed"])

    def test_the_marker_must_anchor_at_the_start_of_the_reason(self):
        # A substring search would also match a reason that merely MENTIONS the
        # condition rather than being one. The proxy writes the phrase as a PREFIX and
        # appends the exception, so the anchor is what distinguishes "this request was
        # refused because governance was unreachable" from any future reason that
        # refers to that state while describing something else.
        #
        # Without this the guard is decorative: `startswith` loosened to `in` passed
        # every other test in this class.
        self._rows({"host": "d.example", "kind": "deny",
                    "reason": "blocked by rule, recorded while "
                              "control-plane unreachable"})
        self.assertFalse(_served()[0]["fail_closed"])

    def test_a_row_says_whose_request_it_was(self):
        # The gap this closes. One control plane serves every sandbox, so a row that
        # records "egress to pypi.org was allowed" without saying which agent asked
        # is not answering the question an audit trail exists for.
        self._rows({"host": "pypi.org", "client": "172.30.0.135", "kind": "allow"})
        self.assertEqual(_served()[0]["client"], "172.30.0.135")

    def test_the_served_columns_are_pinned(self):
        # Named, so adding or dropping one is a deliberate act with a failing test
        # attached rather than a silent change of what the operator can see. `stage`
        # was served and rendered by nothing for as long as this endpoint existed.
        # `fail_closed` is DERIVED rather than stored — it is the one field here the
        # audit table does not hold, computed in _audit_view from the reason. Listed
        # alongside the columns anyway, because from the UI's side there is no
        # difference and this set is the contract.
        self._rows({"host": "a.example"})
        self.assertEqual(
            set(_served()[0]),
            {"ts", "kind", "stage", "host", "client", "client_class", "reason",
             "n", "first_ts", "fail_closed",
             # Who acted, shown under the client, so in the group key too: two rules
             # written by different people are two facts.
             "actor",
             # The tool columns. They are in the GLANCE — unlike url/method/port —
             # because an outcome row identifies itself with them: an egress row names
             # a host in that cell, and a tool row names `server__tool`. They are also
             # in the group key, since two `ok` outcomes for different tools are
             # different facts and would otherwise fold into one unattributable "2x".
             "server", "tool", "status",
             # The repo a git-surface row concerns, for the same reason: two allows
             # of two repos under one `owner/*` rule are two facts.
             "repo"})

    def test_the_unbounded_fields_stay_out_of_the_list_view(self):
        # url is AGENT-CONTROLLED and unbounded; method/port/proto are recorded and
        # queryable but noise in a forty-row glance. They are in the table on purpose
        # and out of this response on purpose.
        self._rows({"host": "a.example", "url": "https://a.example/" + "x" * 4000,
                    "method": "GET", "port": 443, "proto": "connect"})
        served = _served()[0]
        for field in ("url", "method", "port", "proto"):
            self.assertNotIn(field, served)

    def test_newest_first(self):
        self._rows({"host": "old.example", "ts": 100.0},
                   {"host": "new.example", "ts": 200.0})
        self.assertEqual([r["host"] for r in _served()],
                         ["new.example", "old.example"])

    def test_the_limit_is_clamped_at_both_ends(self):
        self._rows(*[{"host": f"h{i}.example", "ts": float(i)} for i in range(12)])
        self.assertEqual(len(_served(limit=5)), 5)
        # Zero or negative would serve nothing and read as "no decisions"; the
        # ceiling stops one request dragging the whole unbounded table across.
        self.assertEqual(len(_served(limit=0)), 1)
        self.assertEqual(len(_served(limit=-3)), 1)
        self.assertEqual(len(_served(limit=100_000)), 12)

    def test_an_empty_table_is_an_empty_list_not_an_error(self):
        # The frontend distinguishes "nothing yet" from "the poll failed", which only
        # works if this reports the first as success.
        self.assertEqual(_served(), [])
        self.assertEqual(cp.api_views.api_audit()["total"], 0)

    def test_the_total_counts_decisions_not_rows(self):
        """The list is a window and used to say so nowhere. Grouping made that worse
        rather than better: forty rows carrying counts read like a complete picture,
        because the counts appear to explain the volume away.

        The total is RAW decisions, so it can be compared against the sum of the
        counts on screen — a total of groups would be a second number that agrees
        with the first and tells the reader nothing."""
        self._rows(*[{"host": "chatty.example", "kind": "deny",
                      "ts": 1000.0 + i} for i in range(30)])
        served = cp.api_views.api_audit()
        self.assertEqual(len(served["rows"]), 1)     # one group
        self.assertEqual(served["rows"][0]["n"], 30)
        self.assertEqual(served["total"], 30)        # thirty decisions

    def test_the_total_is_not_bounded_by_the_display_limit(self):
        # The limit shapes what is SHOWN; the total exists precisely to say how much
        # was not. A total that moved with the limit would always equal the rows and
        # could never report truncation.
        self._rows(*[{"host": f"h{i}.example", "ts": float(i)} for i in range(12)])
        self.assertEqual(len(_served(limit=3)), 3)
        self.assertEqual(cp.api_views.api_audit(limit=3)["total"], 12)

    def test_identical_decisions_collapse_to_one_row(self):
        """The case that forced this: a client retrying a host that a standing rule
        refuses, once a minute, forever. Ungrouped it writes 1440 rows a day and the
        forty-row list covers under an hour — so a fronting refusal from this morning
        is already off the bottom."""
        self._rows(*[{"host": "chatty.example", "kind": "deny", "stage": "connect",
                      "client": "172.30.0.130", "reason": "blocked by rule",
                      "ts": 1000.0 + 60 * i} for i in range(30)])
        served = _served()
        self.assertEqual(len(served), 1)
        self.assertEqual(served[0]["n"], 30)
        # The LATEST occurrence is the row's instant; the span's start is separate,
        # because a bare count cannot tell a burst from a day-long retry loop.
        self.assertEqual(served[0]["ts"], 1000.0 + 60 * 29)
        self.assertEqual(served[0]["first_ts"], 1000.0)

    def test_interleaved_repeats_still_collapse(self):
        """Two periodic sources chop each other's runs apart, which is why this groups
        by key over a window rather than collapsing consecutive rows: run-detection
        would have folded almost nothing on the very log that motivated it."""
        rows = []
        for i in range(10):
            rows.append({"host": "chatty.example", "kind": "deny", "ts": 100.0 + 2 * i})
            rows.append({"host": "api.example", "kind": "allow", "ts": 101.0 + 2 * i})
        self._rows(*rows)
        served = _served()
        self.assertEqual({r["host"]: r["n"] for r in served},
                         {"chatty.example": 10, "api.example": 10})

    def test_a_single_decision_reports_itself_as_one(self):
        # The ordinary row. n==1 is what the frontend keys "render exactly as before".
        self._rows({"host": "a.example", "ts": 5.0})
        self.assertEqual(_served()[0]["n"], 1)
        self.assertEqual(_served()[0]["first_ts"], 5.0)

    def test_the_group_key_is_exactly_what_is_displayed(self):
        """Rows that differ ONLY in a served field must stay apart, and rows that
        differ only in an unserved one must merge — otherwise the list shows entries
        a reader cannot tell apart, which is the failure being fixed."""
        base = {"host": "a.example", "kind": "deny", "stage": "connect",
                "client": "172.30.0.130", "reason": "blocked by rule"}
        for field, other in (("kind", "allow"), ("stage", "sni"),
                             ("host", "b.example"), ("client", "172.30.0.137"),
                             ("actor", "peer=172.31.0.3"),
                             ("reason", "no matching rule")):
            with self.subTest(field=field):
                self._rows(base, {**base, field: other})
                self.assertEqual(len(_served()), 2)
        # port/proto/method/url are recorded but never shown, so keying on them would
        # split one group into rows that render identically.
        self._rows({**base, "port": 443, "proto": "connect", "method": "GET"},
                   {**base, "port": 8443, "proto": "https", "method": "POST"})
        self.assertEqual(len(_served()), 1)

    def test_one_sandbox_never_absorbs_another(self):
        # Attribution is the whole reason the client column exists; folding two
        # sandboxes into one row would quietly undo it.
        self._rows({"host": "a.example", "client": "172.30.0.130"},
                   {"host": "a.example", "client": "172.30.0.131"})
        self.assertEqual({r["client"] for r in _served()},
                         {"172.30.0.130", "172.30.0.131"})

    def test_groups_are_ordered_by_their_latest_occurrence(self):
        self._rows({"host": "chatty.example", "ts": 10.0},
                   {"host": "chatty.example", "ts": 20.0},
                   {"host": "quiet.example", "ts": 15.0})
        self.assertEqual([r["host"] for r in _served()],
                         ["chatty.example", "quiet.example"])

    def test_the_scan_bounds_the_rows_read_and_the_limit_bounds_the_groups_served(self):
        """Two different bounds doing two different jobs, and swapping them is a real
        mistake with no symptom at the default settings — the scan would collapse to
        forty rows while the response grew to five thousand groups.

        Distinguishing them needs a fixture where the two answers differ: the newest
        ten events are all ONE host, behind thirty distinct older ones. Reading the
        scan window and grouping it gives ONE row; reading everything and truncating
        the groups gives ten. A first version of this test used forty distinct hosts,
        where both orderings happen to return the same ten rows, and the swap survived
        it."""
        cp.api_views.AUDIT_GROUP_SCAN = 10
        try:
            self._rows(*([{"host": f"old{i}.example", "ts": float(i)}
                          for i in range(30)]
                         + [{"host": "chatty.example", "ts": 30.0 + i}
                            for i in range(10)]))
            served = _served(limit=50)
            self.assertEqual(len(served), 1)
            self.assertEqual(served[0]["host"], "chatty.example")
            # The count is over the SCAN WINDOW, which is the honest claim: this view
            # summarises recent events, not the whole table.
            self.assertEqual(served[0]["n"], 10)
        finally:
            cp.api_views.AUDIT_GROUP_SCAN = 5000

    def test_rows_older_than_the_scan_are_kept_but_not_shown(self):
        # Cost has to be fixed as the table grows, since this is polled every few
        # seconds against a table that only ever gets longer. The trade is stated
        # rather than hidden: the record keeps everything, this view does not.
        cp.api_views.AUDIT_GROUP_SCAN = 5
        try:
            self._rows(*[{"host": f"h{i}.example", "ts": float(i)}
                         for i in range(20)])
            self.assertEqual([r["host"] for r in _served()],
                             [f"h{i}.example" for i in range(19, 14, -1)])
            with cp.store._connect() as conn:
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 20)
        finally:
            cp.api_views.AUDIT_GROUP_SCAN = 5000


def _write_audit(*rows):
    """REPLACE the audit table with these rows, every column writable.

    A second fixture beside ``AuditViewTests._rows`` rather than a widening of it: the
    filter and record tests are about `client_class` and `url`, which that one does not
    write, and the grouping tests depend on their rows being exactly what they say."""
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM audit")
        for r in rows:
            conn.execute(
                "INSERT INTO audit(ts, kind, stage, host, port, proto, client, "
                "client_class, actor, method, url, reason, server, tool, approval_id, "
                "status, result_bytes, result_sha256, duration) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.get("ts", 0.0), r.get("kind", "allow"), r.get("stage"),
                 r.get("host"), r.get("port"), r.get("proto"), r.get("client"),
                 r.get("client_class"), r.get("actor"), r.get("method"), r.get("url"),
                 r.get("reason"),
                 r.get("server"), r.get("tool"), r.get("approval_id"),
                 r.get("status"), r.get("result_bytes"), r.get("result_sha256"),
                 r.get("duration")))
        conn.commit()


class AuditFilterTests(_CPTestCase):
    """Filters on the folded view. What they are FOR is that the audit trail became
    unreadable long before it became large: a chatty client's retries push everything
    else off a forty-row list, and until now the only way past that was `sqlite3`
    against the crown-jewel volume.

    Every refusal here matters more than the matches. A filter that is silently ignored
    answers a different question than the one asked — widened, it reports decisions the
    reader excluded; narrowed, it reports an empty record as a quiet system — and
    neither is visible on screen."""

    def _hosts(self, **kw):
        return [r["host"] for r in cp.api_views.api_audit(**kw)["rows"]]

    def setUp(self):
        super().setUp()
        _write_audit(
            {"host": "pypi.org", "kind": "allow", "client": "172.30.0.130",
             "client_class": "sandbox", "reason": "allowed by rule (pypi.org)",
             "url": "https://pypi.org/simple/", "method": "GET", "ts": 100.0},
            {"host": "evil.example", "kind": "deny", "client": "172.30.0.130",
             "client_class": "sandbox", "reason": "blocked by rule", "ts": 200.0},
            {"host": "slack.com", "kind": "hold", "client": "172.28.0.5",
             "client_class": "mcp", "reason": "held for approval", "ts": 300.0})

    def test_search_matches_the_host(self):
        self.assertEqual(self._hosts(q="evil"), ["evil.example"])

    def test_search_matches_the_client_and_its_class(self):
        # The class is the useful one: "what has the MCP population been doing" is a
        # question about a population, and the address is only how it was worked out.
        self.assertEqual(self._hosts(q="mcp"), ["slack.com"])
        self.assertEqual(self._hosts(q="172.28"), ["slack.com"])

    def test_search_matches_the_reason(self):
        self.assertEqual(self._hosts(q="blocked by rule"), ["evil.example"])

    def test_search_matches_the_actor_in_both_views(self):
        # "What did this operator do" is a question about the actor column, and
        # both views show it. The User-Agent is matched too: the cell's title holds it.
        _write_audit({"host": ".github.com", "kind": "create", "stage": "policy",
                      "actor": 'peer=172.31.0.3 via-ui=10.1.2.3 ua="curl/8.5.0"',
                      "ts": 1.0},
                     {"host": "pypi.org", "client": "172.30.0.130", "ts": 2.0})
        for q in ("via-ui=10.1.2.3", "curl"):
            with self.subTest(q=q):
                self.assertEqual(self._hosts(q=q), [".github.com"])
                self.assertEqual(
                    [r["host"] for r in cp.api_views.api_audit_events(q=q)["rows"]],
                    [".github.com"])

    def test_search_is_case_insensitive(self):
        self.assertEqual(self._hosts(q="EVIL"), ["evil.example"])

    def test_search_does_not_read_the_column_the_view_does_not_show(self):
        """The rule is that a view searches exactly what it DISPLAYS. `url` is not in
        the folded row, so a match on it would put a row on screen whose visible
        content does not contain what was typed, with nothing to explain why — the
        same failure the group key avoids by keying on the displayed fields."""
        self.assertEqual(self._hosts(q="simple"), [])
        # And it IS searchable where it is shown.
        self.assertEqual(
            [r["host"] for r in cp.api_views.api_audit_events(q="simple")["rows"]],
            ["pypi.org"])

    def test_the_record_finds_an_outcome_by_the_approval_id_it_shows(self):
        # The record view shows an outcome row's approval id, so it must search it:
        # an id copied off one row is how an operator pulls up the rest of the story.
        # The glance shows no id, so there it must not match.
        _write_audit(
            {"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
             "tool": "create_pull_request", "status": "ok",
             "approval_id": "d2e24cc51df24451bbed5591d99e33c1", "ts": 1.0},
            {"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
             "tool": "create_pull_request", "status": "ok",
             "approval_id": "1ad86183797045d5941a675492d168e0", "ts": 2.0})
        rows = cp.api_views.api_audit_events(q="d2e24cc5")["rows"]
        self.assertEqual([r["approval_id"] for r in rows],
                         ["d2e24cc51df24451bbed5591d99e33c1"])
        self.assertEqual(cp.api_views.api_audit(q="d2e24cc5")["rows"], [])

    def test_the_record_finds_an_outcome_by_the_hash_it_shows(self):
        # The hash is the key to the gateway's content file, so an operator holding one
        # must be able to find the call it came from. The record view shows it whole;
        # the glance shows no hash, so there it must not match.
        found, other = "7f3a91c0" + "1" * 56, "b40e2d58" + "2" * 56
        _write_audit(
            {"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
             "tool": "get_me", "status": "ok", "result_bytes": 120,
             "result_sha256": found, "duration": 0.4, "ts": 1.0},
            {"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
             "tool": "get_me", "status": "ok", "result_bytes": 98,
             "result_sha256": other, "duration": 0.3, "ts": 2.0})
        rows = cp.api_views.api_audit_events(q="7f3a91c0")["rows"]
        self.assertEqual([r["result_sha256"] for r in rows], [found])
        self.assertEqual(cp.api_views.api_audit(q="7f3a91c0")["rows"], [])

    def test_search_is_a_literal_substring_not_a_like_pattern(self):
        # Unescaped, `%` matches every row and `_` matches any character — so the
        # search box would stop meaning "contains this text" for exactly the inputs an
        # operator pastes out of a URL or a rule pattern.
        self.assertEqual(self._hosts(q="%"), [])
        self.assertEqual(self._hosts(q="_"), [])
        _write_audit({"host": "100%.example", "ts": 1.0},
                     {"host": "plain.example", "ts": 2.0})
        self.assertEqual(self._hosts(q="100%"), ["100%.example"])

    def test_search_finds_a_row_with_no_client_recorded(self):
        # `NULL LIKE x` is NULL, not false, so an un-COALESCEd OR drops rows that
        # match on another column. A row with no client must still be findable by host.
        _write_audit({"host": "lonely.example", "ts": 1.0})
        self.assertEqual(self._hosts(q="lonely"), ["lonely.example"])

    def test_the_decision_facet_narrows_to_one_kind(self):
        self.assertEqual(self._hosts(kind="deny"), ["evil.example"])

    def test_the_decision_facet_takes_a_set(self):
        # "everything that was refused or is waiting" is one question, and a
        # single-valued facet would make the UI merge two responses to answer it.
        self.assertEqual(self._hosts(kind="deny,hold"),
                         ["slack.com", "evil.example"])

    def test_an_unknown_decision_is_refused_rather_than_matching_nothing(self):
        resp = cp.api_views.api_audit(kind="allowed")
        self.assertEqual(resp.status_code, 400)
        # And it says what the words are, so the refusal has a next step.
        self.assertIn("allow", json.dumps(resp.body))

    def test_every_word_the_control_plane_writes_is_filterable(self):
        """The vocabulary and the writers are in different files with no compiler
        between them: a new decision word would be recorded, rendered, and quietly
        unfilterable — its facet a 400. Read from the SOURCE rather than exercised,
        because the point is the set of literals that ship: the handlers', and those
        of ingest, which reports its own failures as rows."""
        ingest_source = (ROOT / "control-plane" / "ingest.py").read_text()
        written = set(re.findall(r'store\._audit\(\s*"([a-z]+)"', _HANDLER_SOURCE))
        self.assertTrue(written, "no literal audit decisions found in the handlers")
        reported = set(re.findall(r'store\._audit\(\s*"([a-z]+)"', ingest_source))
        self.assertTrue(reported, "no literal audit kind found in ingest")
        self.assertLessEqual(written | reported, set(cp.audit.KINDS))
        # The ingest is the other writer, and it validates against its own tuple —
        # so that tuple is the second half of the vocabulary.
        ingested = re.search(r'rec\.get\("decision"\) not in \(([^)]*)\)',
                             ingest_source)
        self.assertIsNotNone(ingested, "the ingest's decision guard moved")
        self.assertLessEqual(set(re.findall(r'"([a-z]+)"', ingested.group(1))),
                             set(cp.audit.KINDS))

    def test_no_caller_facing_error_interpolates_an_underlying_exception(self):
        """Two exception types are served VERBATIM to a caller — ``audit.FilterError``
        and ``inventory.InventoryError`` — and both carry the same contract in their
        docstrings: interpolate the caller's own parameters and this module's
        constants, nothing else. A code scanning rule flags the ``str(exc)`` on the
        receiving end from the shape alone, and that contract is the entire reason it
        is a false positive rather than a finding.

        Until now the contract was PROSE, which is how a bare ``except ValueError``
        got written next to one of them. This checks the half a machine can see: no
        raise site may interpolate an underlying exception, which is the one that turns
        a validation sentence into a disclosure."""
        leaked = []
        for module, name in (("audit", "FilterError"), ("inventory", "InventoryError")):
            source = (ROOT / "control-plane" / f"{module}.py").read_text()
            for raise_site in re.findall(rf"raise {name}\((.*?)\)\n", source, re.S):
                if re.search(r"\{\s*(exc|err|e)\b|str\(\s*(exc|err|e)\b", raise_site):
                    leaked.append(f"{module}.{name}: {raise_site.strip()[:80]}")
        self.assertEqual(leaked, [], "these raise sites put an underlying exception "
                                     "into a message served verbatim to a caller")

    def test_an_exception_reaches_a_response_only_through_a_named_type(self):
        """The receiving half of the same contract. Serving ``str(exc)`` is safe only
        because the exception is one of ours, raised to be read; catching a bare
        ``ValueError`` widens that to anything the call happened to raise, which is
        exactly what a code scanning rule means by information exposure.

        Bare ``except ValueError`` is legitimate elsewhere in this package — parsing a
        CIDR, a timestamp — so the rule is not "never catch it". It is that a handler
        which RELAYS the message may not. Written after doing it: the inventory
        endpoint shipped with a bare catch, and CodeQL found it before review did."""
        offenders = []
        for match in re.finditer(r"except ([\w.]+) as exc:\n", _HANDLER_SOURCE):
            after = _HANDLER_SOURCE[match.end():match.end() + 900]
            # The handler body ends at the next line that is not indented into it.
            body = after.split("\n    def ")[0]
            if "str(exc)" in body and match.group(1) in ("ValueError", "Exception",
                                                         "BaseException"):
                offenders.append(match.group(1))
        self.assertEqual(offenders, [],
                         "a handler relays str(exc) from a catch-all, so an unexpected "
                         "exception's text would be served to the caller")

    def test_the_page_offers_exactly_the_words_the_backend_knows(self):
        # The third end of the same coupling: an <option> the backend does not know is
        # a 400 on click, and a word missing from the page is a filter no operator can
        # reach. Same shape as the fail-closed marker test above — read the file that
        # ships, do not restate its contents.
        section = re.search(r'<select id="audit-kind".*?</select>',
                            (ROOT / "control-plane-ui" / "index.html").read_text(),
                            re.S)
        self.assertIsNotNone(section, "the kind facet moved in index.html")
        offered = [v for v in re.findall(r'value="([^"]*)"', section.group(0)) if v]
        self.assertEqual(sorted(offered), sorted(cp.audit.KINDS))

    def test_the_time_window_is_half_open(self):
        # `since` inclusive, `until` exclusive, which is what makes two adjacent
        # windows partition the record instead of both claiming the instant between.
        self.assertEqual(self._hosts(since=200.0), ["slack.com", "evil.example"])
        self.assertEqual(self._hosts(until=200.0), ["pypi.org"])

    def test_an_inverted_window_is_refused_not_answered_with_nothing(self):
        self.assertEqual(
            cp.api_views.api_audit(since=300.0, until=100.0).status_code, 400)

    def test_an_unusable_time_bound_is_refused(self):
        # NaN is the one worth naming: every comparison against it is false, so it
        # would answer "nothing happened" for a store full of decisions.
        for bad in (float("nan"), float("inf"), "yesterday"):
            with self.subTest(since=bad):
                self.assertEqual(cp.api_views.api_audit(since=bad).status_code, 400)

    def test_the_total_follows_the_filter(self):
        # The total exists to say how much was NOT shown. Measured against the whole
        # table, a complete filtered view would report itself as truncated — on every
        # filtered query.
        self.assertEqual(cp.api_views.api_audit()["total"], 3)
        self.assertEqual(cp.api_views.api_audit(kind="deny")["total"], 1)

    def test_the_response_says_whether_it_filtered(self):
        # The one thing the browser cannot work out for itself: it knows what it sent,
        # not whether this backend understood it. Without it the coverage line would
        # say "matching" against an older backend that ignored the parameters.
        self.assertFalse(cp.api_views.api_audit()["filtered"])
        self.assertTrue(cp.api_views.api_audit(q="evil")["filtered"])
        # Whitespace is not a filter, and treating it as one would make an accidental
        # space in the box relabel the whole view.
        self.assertFalse(cp.api_views.api_audit(q="   ")["filtered"])

    def test_no_filter_value_ever_reaches_the_sql_text(self):
        """The property the whole filter design rests on, asserted DIRECTLY rather than
        argued from the code: the SQL text a filter becomes is independent of the
        values in it. Every value is a bound parameter, every clause is a literal
        assembled here, and the only interpolation is column names from module
        constants.

        Worth a test of its own because the three query builders carry `noqa: S608`
        suppressions — ruff will not warn again on those lines, so what stops an
        injected string reaching the text has to be something that fails loudly."""
        hostile = "x' OR 1=1 --"
        loud = cp.audit.parse(q=hostile, kind="deny,hold", since=1, until=2)
        plain = cp.audit.parse(q="ordinary", kind="deny,hold", since=3, until=4)
        self.assertEqual(loud.where, plain.where,
                         "the WHERE text changed with the VALUES — something is being "
                         "interpolated that must be bound")
        self.assertNotIn("1=1", loud.where)
        self.assertIn(f"%{hostile}%", loud.params)
        # And the same for the paging cursor, which joins its own clause on.
        self.assertEqual(loud.and_("(id < ?)", 5).where, plain.and_("(id < ?)", 9).where)

    def test_a_classic_payload_is_a_search_term_and_nothing_else(self):
        # End to end through the endpoint, because the unit above proves the text is
        # value-independent and this proves the request path actually goes through it:
        # the payload matches no host, and the table is still there afterwards.
        _write_audit({"host": "a.example", "ts": 1.0}, {"host": "b.example", "ts": 2.0})
        for payload in ("x' OR '1'='1", "'; DROP TABLE audit; --",
                        "1); DELETE FROM rules; --", "\\", "%' --"):
            with self.subTest(payload=payload):
                body = cp.api_views.api_audit(q=payload)
                self.assertEqual(body["rows"], [])
                self.assertEqual(cp.api_views.api_audit_events(q=payload)["rows"], [])
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 2)

    def test_the_escape_character_is_itself_escaped_first(self):
        # Order matters: escaping `%` before `\` would leave the escape marker the
        # first pass introduced looking like an operator's own backslash, and the
        # needle would stop matching the text they typed.
        _write_audit({"host": "back\\slash.example", "ts": 1.0},
                     {"host": "plain.example", "ts": 2.0})
        self.assertEqual(self._hosts(q="back\\slash"), ["back\\slash.example"])

    def test_an_overlong_search_is_refused(self):
        self.assertEqual(
            cp.api_views.api_audit(q="x" * (cp.audit.Q_MAX + 1)).status_code, 400)

    def test_filtering_happens_before_the_fold_so_the_scan_reaches_back(self):
        """The property that makes filtering worth having on a bounded window: the scan
        counts MATCHING events, not events. Unfiltered, a chatty host fills the window
        and everything older is invisible — which is the exact complaint that motivated
        grouping, one level up."""
        cp.api_views.AUDIT_GROUP_SCAN = 10
        try:
            _write_audit(*([{"host": "quiet.example", "kind": "deny", "ts": 1.0}]
                           + [{"host": "chatty.example", "ts": 10.0 + i}
                              for i in range(50)]))
            # Unfiltered, the window is all chatter.
            self.assertEqual(self._hosts(), ["chatty.example"])
            # Filtered, it reaches the one row that matters.
            self.assertEqual(self._hosts(q="quiet"), ["quiet.example"])
        finally:
            cp.api_views.AUDIT_GROUP_SCAN = 5000


class AuditRecordTests(_CPTestCase):
    """``/api/audit/events`` — the record itself, one row per decision, paged.

    The glance answers *what is happening*; this answers *what happened*. It is the
    half that makes "the audit log is the artifact this design exists to keep
    trustworthy" a claim an operator can check from the interface rather than from
    `docker compose exec` and SQL against the volume."""

    def _rows(self, **kw):
        return cp.api_views.api_audit_events(**kw)["rows"]

    def test_the_dropped_columns_are_here(self):
        # The glance omits these on purpose (a forty-row list must stay legible, and
        # `url` is agent-controlled and unbounded); this view cannot answer the
        # question it is for without them.
        _write_audit({"host": "a.example", "method": "GET", "port": 443,
                      "proto": "connect", "url": "https://a.example/x", "ts": 1.0})
        row = self._rows()[0]
        self.assertEqual(
            set(row),
            {"id", "ts", "kind", "stage", "host", "port", "proto", "client",
             "client_class", "actor", "method", "url", "reason", "fail_closed",
             # The tool columns. Egress rows carry NULL in `server` and `tool` — the
             # identity of an egress decision is host/port/url — and `approval_id` only
             # on a held request's rows. They are here because this is the view that
             # answers "which one was it" for a TOOL row, whose identity is in none of
             # the columns above.
             "server", "tool", "approval_id",
             # And how it ended, for the tool rows the gateway's stream fills, with
             # what it returned as the gateway measured it, and which handle named
             # its card.
             "status", "result_bytes", "result_sha256", "duration", "settled_by",
             # The repo a git-surface row concerns, its identity as the tool columns
             # are a tool row's.
             "repo"})
        self.assertEqual(row["url"], "https://a.example/x")

    def test_a_tool_outcome_serves_its_result_facts(self):
        _write_audit({"kind": "outcome", "stage": "tool-result", "server": "mcp-github",
                      "tool": "get_pr", "status": "ok", "result_bytes": 42,
                      "result_sha256": "ab" * 32, "duration": 1.5, "ts": 1.0})
        row = self._rows()[0]
        self.assertEqual((row["result_bytes"], row["result_sha256"], row["duration"]),
                         (42, "ab" * 32, 1.5))

    def test_nothing_is_folded(self):
        # The whole difference from the glance: identical decisions are separate
        # facts here, because this is the record and folding is a property of a view.
        _write_audit(*[{"host": "chatty.example", "kind": "deny", "ts": 1.0 + i}
                       for i in range(5)])
        self.assertEqual(len(self._rows()), 5)
        self.assertNotIn("n", self._rows()[0])

    def test_newest_first_with_the_id_breaking_ties(self):
        # Two rows can share a timestamp — one request writes a `hold` and then its
        # outcome, and time.time() need not advance between them — so the order has to
        # be total or a page boundary drops or repeats a row.
        _write_audit({"host": "first.example", "ts": 5.0},
                     {"host": "second.example", "ts": 5.0},
                     {"host": "older.example", "ts": 4.0})
        self.assertEqual([r["host"] for r in self._rows()],
                         ["second.example", "first.example", "older.example"])

    def test_a_denial_still_says_whether_it_was_policy_or_an_outage(self):
        # Same classification as the glance, from the same helper — an outage denial
        # must not read as policy in the view an incident is reconstructed from.
        _write_audit({"host": "b.example", "kind": "deny", "ts": 1.0,
                      "reason": "control-plane unreachable, fail-closed (timed out)"})
        self.assertTrue(self._rows()[0]["fail_closed"])

    def test_paging_walks_the_whole_record_exactly_once(self):
        """The property worth asserting, rather than the mechanics: page through to the
        end and the pages concatenated must equal the ordered record — no gap, no
        repeat. That is what an offset would break under a concurrent insert, and what
        a ts-only cursor would break on a tie."""
        _write_audit(*[{"host": f"h{i}.example", "ts": float(i // 2)}
                       for i in range(20)])          # deliberate ts ties, pairwise
        walked, cursor, pages = [], None, 0
        while True:
            body = cp.api_views.api_audit_events(limit=3, before=cursor)
            walked.extend(r["host"] for r in body["rows"])
            pages += 1
            cursor = body["next"]
            if not cursor:
                break
            self.assertLess(pages, 20, "paging did not terminate")
        self.assertEqual(walked, [r["host"] for r in self._rows(limit=100)])
        self.assertEqual(len(walked), 20)
        self.assertEqual(len(set(walked)), 20)

    def test_the_last_page_reports_no_next(self):
        # How the pager knows to stop. A cursor that always came back would offer an
        # "older" that lands on an empty page.
        _write_audit(*[{"host": f"h{i}.example", "ts": float(i)} for i in range(3)])
        self.assertIsNone(cp.api_views.api_audit_events(limit=3)["next"])
        self.assertIsNotNone(cp.api_views.api_audit_events(limit=2)["next"])

    def test_the_total_does_not_move_while_paging(self):
        # The cursor narrows the query but never the total: a page counter that walked
        # down to zero would read as the record shrinking as it was examined.
        _write_audit(*[{"host": f"h{i}.example", "ts": float(i)} for i in range(10)])
        first = cp.api_views.api_audit_events(limit=4)
        second = cp.api_views.api_audit_events(limit=4, before=first["next"])
        self.assertEqual(first["total"], 10)
        self.assertEqual(second["total"], 10)

    def test_the_filter_survives_paging_and_bounds_the_total(self):
        _write_audit(*[{"host": f"h{i}.example", "ts": float(i),
                        "kind": "deny" if i % 2 else "allow"} for i in range(10)])
        first = cp.api_views.api_audit_events(limit=2, kind="deny")
        second = cp.api_views.api_audit_events(limit=2, kind="deny",
                                               before=first["next"])
        self.assertEqual(first["total"], 5)
        self.assertEqual(second["total"], 5)
        self.assertTrue(all(r["kind"] == "deny"
                            for r in first["rows"] + second["rows"]))

    def test_a_malformed_cursor_is_refused_not_treated_as_the_first_page(self):
        # Serving page 1 while the pager says page 12 is the worst available answer:
        # it looks like data, not like an error.
        # `nan` and `inf` are here because they PARSE: every other string on this list
        # fails float() and would be refused by any implementation, while these two
        # reach the SQL and compare wrongly instead — NaN as an empty page reporting
        # itself as the end of the record, inf as page 1. See audit._finite.
        for bad in ("nonsense", "", ":", "abc:def", "1.0:x",
                    "nan:1", "inf:1", "-inf:1", "1e400:1",
                    # Ids SQLite cannot bind: no previous page wrote one.
                    f"1.0:{2**63}", f"1.0:{-2**63 - 1}"):
            with self.subTest(cursor=bad):
                resp = cp.api_views.api_audit_events(before=bad)
                if bad == "":                      # absent, not malformed
                    self.assertIn("rows", resp)
                else:
                    self.assertEqual(resp.status_code, 400)

    def test_a_cursor_at_either_end_of_sqlites_range_is_a_page(self):
        _write_audit({"host": "a.example", "ts": 1.0})
        for rid in _RANGE_ENDS:
            with self.subTest(id=rid):
                resp = cp.api_views.api_audit_events(before=f"5.0:{rid}")
                self.assertIn("rows", resp)

    def test_the_page_size_is_clamped_at_both_ends(self):
        _write_audit(*[{"host": f"h{i}.example", "ts": float(i)} for i in range(5)])
        self.assertEqual(len(self._rows(limit=0)), 1)
        self.assertEqual(len(self._rows(limit=-9)), 1)
        # The ceiling bounds the response, which carries `url` on every row.
        self.assertLessEqual(len(self._rows(limit=100_000)),
                             cp.audit.EVENTS_LIMIT_MAX)

    def test_the_page_never_asks_for_more_rows_than_this_view_serves(self):
        """The pager's row numbers are arithmetic on the page size the FRONTEND asked
        for ("decisions 101 to 200"), so a ceiling below that request makes every label
        wrong by the difference — silently, because the rows themselves are correct.
        Two ends, one file each, no compiler between them."""
        js = (ROOT / "control-plane-ui" / "audit.js").read_text()
        asked = re.search(r"const EVENTS_LIMIT = (\d+);", js)
        self.assertIsNotNone(asked, "EVENTS_LIMIT moved in audit.js")
        self.assertLessEqual(int(asked.group(1)), cp.audit.EVENTS_LIMIT_MAX,
                             "the page asks for more rows than the backend will serve, "
                             "so the pager's row numbers overstate every page")

    def test_an_empty_record_is_an_empty_page_not_an_error(self):
        body = cp.api_views.api_audit_events()
        self.assertEqual(body["rows"], [])
        self.assertEqual(body["total"], 0)
        self.assertIsNone(body["next"])


class PersistCandidateTests(unittest.TestCase):
    """``_persist_candidates`` is what turns the persisted pattern from an
    AGENT-CONTROLLED STRING into an operator choice from a bounded set.

    The old ``resolve`` stored the requested host verbatim, and a leading dot is a
    subdomain wildcard — so a host spelled ``.example.com`` persisted a rule covering
    every subdomain of example.com, standing until someone revoked it."""

    def test_the_narrowest_choice_is_first_because_it_is_the_default(self):
        self.assertEqual(
            cp.policy._persist_candidates("a.b.example.com"),
            ["a.b.example.com", ".a.b.example.com", ".example.com"])

    def test_a_two_label_host_offers_only_itself_and_its_subtree(self):
        self.assertEqual(cp.policy._persist_candidates("example.com"),
                         ["example.com", ".example.com"])

    def test_no_candidate_is_ever_a_single_label_wildcard(self):
        # `.com` as a standing allow rule would end governance for the whole TLD, and
        # `.localhost` is the same mistake one label down.
        for host in ("example.com", "a.b.example.com", "localhost", "example.co.uk"):
            for pattern in cp.policy._persist_candidates(host):
                labels = pattern.lstrip(".").split(".")
                if pattern.startswith("."):
                    self.assertGreaterEqual(
                        len(labels), 2, f"{host} offers one-label wildcard {pattern}")
        # A bare name has no subtree to offer at all.
        self.assertEqual(cp.policy._persist_candidates("localhost"), ["localhost"])

    def test_an_ip_literal_gets_no_wildcard(self):
        for host in ("1.2.3.4", "::1", "[::1]"):
            self.assertEqual(
                len(cp.policy._persist_candidates(host)), 1,
                f"{host} has no subdomains — `.1.2.3.4` would be a nonsense rule")

    def test_a_host_the_agent_spelled_as_a_wildcard_cannot_stay_one(self):
        # THE case this function exists for: the leading dot is normalized away, so the
        # exact-host default is an exact host and the wildcard is only ever reachable by
        # an operator picking it.
        self.assertEqual(cp.policy._persist_candidates(".example.com")[0], "example.com")
        self.assertEqual(cp.policy._persist_candidates(".example.com"),
                         cp.policy._persist_candidates("example.com"))

    def test_case_and_a_trailing_fqdn_dot_are_normalized(self):
        self.assertEqual(cp.policy._persist_candidates("EXAMPLE.com."),
                         ["example.com", ".example.com"])

    def test_a_malformed_host_gets_no_invented_wildcards(self):
        self.assertEqual(cp.policy._persist_candidates("a..b"), ["a..b"])
        self.assertEqual(cp.policy._persist_candidates(""), [])
        self.assertEqual(cp.policy._persist_candidates("."), [])

    def test_every_candidate_actually_matches_the_host_it_came_from(self):
        # The property that makes the set safe to offer: picking any of them grants at
        # least this request. Asserted against `_match`, the matcher they are derived
        # from, on the form of the host `_decide` hands it, so a change to either side
        # has to keep them consistent.
        for host in ("example.com", "a.b.example.com", "raw.githubusercontent.com",
                     "localhost", "1.2.3.4", " a.example.com", "a.example.com ",
                     " 2001:db8::1 "):
            for pattern in cp.policy._persist_candidates(host):
                self.assertTrue(
                    cp.policy._match(cp.policy._normalize_host(host), pattern),
                    f"{pattern!r} would not even match {host!r}")

    def test_a_host_padded_on_either_side_yields_nothing(self):
        # Not even the wildcard that would match a name padded in front: it would be
        # the first candidate, and so the default.
        for host in ("\r\n a.example.com", "a.example.com ", "a.example.com .",
                     " 1.2.3.4", "2606:4700::1111%z\x1c"):
            with self.subTest(host=host):
                self.assertEqual(cp.policy._persist_candidates(host), [])

    def test_pending_approvals_carry_the_patterns_resolve_will_accept(self):
        # Sent WITH the approval so the UI cannot offer a pattern the backend rejects.
        # One definition of the set, next to the matcher — not a second one in JS.
        cp.store._init_db()
        _clear_all()
        _hold("api.example.com", "opts-1")
        (row,) = cp.holds._list_pending()
        self.assertEqual([o["pattern"] for o in row["persist_options"]],
                         cp.policy._persist_candidates("api.example.com"))
        # Each carries the scope in words, since the dot is easy to miss.
        self.assertEqual(row["persist_options"][0]["scope"], "exact host")
        self.assertEqual(row["persist_options"][1]["scope"], "host + subdomains")

    def test_a_card_offers_only_the_candidates_that_can_be_rules(self):
        cp.store._init_db()
        for host, offered in (
                ("a b.example.com", [".example.com"]),
                (LONG_LABEL, [".example.com"]),
                ("foo$.com", []),
                (LONG_NAME, []),
                ("fe80::1%A .", []),
                ("2606:4700::1111%zz", []),
                ("2001:db8::1", ["2001:db8::1"]),
                ("example.com", ["example.com", ".example.com"]),
                ("a.b.c.example.com",
                 ["a.b.c.example.com", ".a.b.c.example.com", ".example.com"]),
                ("localhost", ["localhost"]),
                ("foo.3.4", ["foo.3.4"]),
                ("3.4", ["3.4"]),
                ("10.0.0.7", ["10.0.0.7"])):
            with self.subTest(host=host):
                _clear_all()
                _hold(host)
                (row,) = cp.holds._list_pending()
                self.assertEqual([o["pattern"] for o in row["persist_options"]],
                                 offered)


class PersistPatternTests(_CPTestCase):
    """The resolve side of the same thing: which pattern actually gets written."""

    def test_persist_without_a_pattern_writes_the_exact_host(self):
        _resolve(_hold("plain.example.com"), "allow_persist")
        self.assertEqual(_rules(), {("plain.example.com", "allow")})

    def test_an_operator_chosen_wildcard_is_written_as_chosen(self):
        resp = _resolve(_hold("api.example.com"), "allow_persist",
                        pattern=".example.com")
        self.assertTrue(resp.args[0]["ok"])
        self.assertEqual(_rules(), {(".example.com", "allow")})
        # And it does what the scope label says: subdomains skip the hold now.
        self.assertEqual(cp.policy._decide("other.example.com", CLASS)[0], "allow")

    def test_deny_persist_writes_a_block_rule_for_the_chosen_pattern(self):
        _resolve(_hold("bad.example.com"), "deny_persist", pattern=".example.com")
        self.assertEqual(_rules(), {(".example.com", "block")})
        self.assertEqual(cp.policy._decide("anything.example.com", CLASS)[0], "deny")

    def test_the_response_names_the_pattern_that_was_stored(self):
        # So the UI reports what was WRITTEN, not what was clicked — and names the
        # string an operator would have to go and delete by hand.
        resp = _resolve(_hold("named.example.com"), "allow_persist")
        self.assertEqual(resp.args[0]["pattern"], "named.example.com")
        resp = _resolve(_hold("named2.example.com", "hold-2"), "allow_persist",
                        pattern=".example.com")
        self.assertEqual(resp.args[0]["pattern"], ".example.com")

    def test_a_once_action_reports_no_pattern_and_writes_none(self):
        resp = _resolve(_hold("once.example.com"), "allow_once")
        self.assertIsNone(resp.args[0]["pattern"])
        self.assertEqual(_rules(), set())

    def test_a_pattern_outside_the_candidate_set_is_refused(self):
        # The whole point of validating server-side: the caller picks FROM the set, it
        # does not supply it. A relay or a scripted POST gets the same answer the UI
        # would.
        for bogus in (".com", "evil.com", ".evil.com", "example.co",
                      ".b.example.com"):
            approval = _hold("a.example.com", f"bogus-{bogus}")
            resp = _resolve(approval, "allow_persist", pattern=bogus)
            self.assertEqual(resp.kwargs.get("status_code"), 400,
                             f"{bogus} must not be persistable")
            self.assertEqual(_rules(), set(), f"{bogus} wrote a rule anyway")

    def test_a_refused_pattern_leaves_the_hold_pending_and_decidable(self):
        # Refused BEFORE the UPDATE, so a rejected pattern must not half-apply: the
        # operator gets to choose again rather than losing the approval to a 409.
        approval = _hold("retry.example.com")
        resp = _resolve(approval, "allow_persist", pattern=".com")
        self.assertEqual(resp.kwargs.get("status_code"), 400)
        self.assertEqual([r["id"] for r in cp.holds._list_pending()], [approval])
        # And the retry works.
        resp = _resolve(approval, "allow_persist")
        self.assertTrue(resp.args[0]["ok"])
        self.assertEqual(_rules(), {("retry.example.com", "allow")})

    def test_a_host_that_yields_no_pattern_refuses_rather_than_guessing(self):
        approval = _hold(".", "dotty")
        resp = _resolve(approval, "allow_persist")
        self.assertEqual(resp.kwargs.get("status_code"), 400)
        self.assertEqual(_rules(), set())

    def test_a_padded_host_persists_nothing_and_stays_pending(self):
        host = "\r\n a.example.com"
        for action in ("allow_persist", "deny_persist"):
            with self.subTest(action=action):
                _clear_all()
                approval = _hold(host)
                resp = _resolve(approval, action)
                self.assertEqual(resp.kwargs.get("status_code"), 400)
                self.assertEqual(
                    resp.args[0],
                    {"ok": False,
                     "detail": f"no rule pattern can be derived from host {host!r}"})
                self.assertEqual(_rules(), set())
                self.assertEqual(
                    [r["id"] for r in cp.holds._list_pending()], [approval])

    def test_a_candidate_that_cannot_be_a_rule_is_refused(self):
        # The candidates bound a pattern's breadth, not its grammar, and the held host
        # is the agent's string.
        for host, rejected in (
                ("a b.example.com", ["a b.example.com", ".a b.example.com"]),
                ("foo$.com", ["foo$.com", ".foo$.com"]),
                (LONG_NAME, [LONG_NAME, "." + LONG_NAME]),
                (LONG_LABEL, [LONG_LABEL, "." + LONG_LABEL])):
            for action, stored in (("allow_persist", "allow"),
                                   ("deny_persist", "block")):
                with self.subTest(host=host, action=action):
                    _clear_all()
                    approval = _hold(host)
                    # No pattern is the exact host, refused rather than widened.
                    for chosen in (None, *rejected):
                        pattern = chosen or rejected[0]
                        resp = _resolve(approval, action, pattern=chosen)
                        self.assertEqual(resp.kwargs.get("status_code"), 400)
                        self.assertEqual(
                            resp.args[0],
                            {"ok": False,
                             "detail": f"pattern {pattern!r} cannot be a standing rule: "
                                       f"{cp.policy._rule_error(pattern, stored)}"})
                        self.assertEqual(_rules(), set())
                        self.assertEqual(
                            [r["id"] for r in cp.holds._list_pending()], [approval])
                    self.assertTrue(_resolve(approval, "allow_once").args[0]["ok"])
                    self.assertEqual(cp.holds._list_pending(), [])

    def test_a_wildcard_that_would_match_addresses_is_refused_as_an_allow(self):
        approval = _hold("foo.3.4")
        for pattern in (".3.4", ".foo.3.4"):
            with self.subTest(pattern=pattern):
                resp = _resolve(approval, "allow_persist", pattern=pattern)
                self.assertEqual(resp.kwargs.get("status_code"), 400)
                self.assertEqual(
                    resp.args[0],
                    {"ok": False,
                     "detail": f"pattern {pattern!r} cannot be a standing rule: "
                               f"{cp.policy._rule_error(pattern, 'allow')}"})
                self.assertEqual(_rules(), set())
                self.assertEqual(
                    [r["id"] for r in cp.holds._list_pending()], [approval])

    def test_a_host_ending_in_digits_persists_what_each_action_accepts(self):
        for action, chosen, rule in (
                ("allow_persist", None, ("foo.3.4", "allow")),
                ("allow_persist", "foo.3.4", ("foo.3.4", "allow")),
                ("deny_persist", ".3.4", (".3.4", "block"))):
            with self.subTest(action=action, chosen=chosen):
                _clear_all()
                resp = _resolve(_hold("foo.3.4"), action, pattern=chosen)
                self.assertTrue(resp.args[0]["persisted"])
                self.assertEqual(_rules(), {rule})

    def test_a_held_host_with_a_scope_id_is_refused_and_stays_pending(self):
        # The first host's candidate also keeps a trailing space; the second is
        # well-formed but for its scope id.
        for host in ("fe80::1%A .", "2606:4700::1111%zz"):
            for action in ("allow_persist", "deny_persist"):
                with self.subTest(host=host, action=action):
                    _clear_all()
                    approval = _hold(host)
                    resp = _resolve(approval, action)
                    self.assertEqual(resp.kwargs.get("status_code"), 400)
                    self.assertEqual(_rules(), set())
                    self.assertEqual(
                        [r["id"] for r in cp.holds._list_pending()], [approval])

    def test_the_refusal_names_the_pattern_and_the_reason(self):
        # Spelled out whole, so a reason the validator stops giving shows here.
        resp = _resolve(_hold(LONG_LABEL), "allow_persist")
        self.assertEqual(
            resp.args[0]["detail"],
            f"pattern '{LONG_LABEL}' cannot be a standing rule: a label is 64 "
            "characters; the DNS ceiling is 63 per label")

    def test_a_malformed_host_can_still_persist_a_candidate_that_validates(self):
        # The check refuses patterns, not hosts.
        for action, stored in (("allow_persist", "allow"), ("deny_persist", "block")):
            with self.subTest(action=action):
                _clear_all()
                resp = _resolve(_hold("a b.example.com"), action,
                                pattern=".example.com")
                self.assertTrue(resp.args[0]["persisted"])
                self.assertEqual(_rules(), {(".example.com", stored)})

    def test_the_stored_pattern_is_normalized_not_taken_verbatim(self):
        # A host the agent spelled with a leading dot must not become a wildcard rule.
        _resolve(_hold(".sneaky.example.com"), "allow_persist")
        self.assertEqual(_rules(), {("sneaky.example.com", "allow")})
        # Which is a strictly narrower grant: the subtree still holds.
        self.assertEqual(cp.policy._decide("x.sneaky.example.com", CLASS)[0], "hold")


class ProvenanceTests(_CPTestCase):
    """Resolving a hold is the one privileged action here — it grants egress — so
    "who approved this" must reach the durable record and the audit trail. It reached
    NEITHER before: an operator's click and a scripted POST were indistinguishable
    once written. Detection, not prevention (the self-reported fields are forgeable
    by a host-local caller), so what is asserted is that the trace exists and keeps
    observed and asserted values apart."""

    def test_actor_separates_observed_peer_from_self_reported_fields(self):
        actor = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
            cp.provenance.ACTOR_HEADER: "127.0.0.1",
            "origin": "http://127.0.0.1:28090",
            "user-agent": "Mozilla/5.0 (X11)"}))
        self.assertIn("peer=172.31.0.3", actor)      # observed by us
        self.assertIn("via-ui=127.0.0.1", actor)     # asserted by the relay
        self.assertIn('origin="http://127.0.0.1:28090"', actor)
        self.assertIn('ua="Mozilla/5.0 (X11)"', actor)

    def test_actor_writes_the_trusted_fields_ahead_of_the_self_reported_ones(self):
        """``shortActor`` (control-plane-ui/provenance.js) reads the actor cell by
        position, since a caller can type ``via-ui=`` or ``peer=`` into its Origin or
        User-Agent: this pins the order that parse relies on."""
        forged = {"origin": "http://x via-ui=10.9.9.9 peer=10.9.9.8",
                  "user-agent": "curl via-ui=10.9.9.7 peer=10.9.9.6"}
        relayed = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
            cp.provenance.ACTOR_HEADER: "172.18.0.1", **forged}))
        self.assertTrue(relayed.startswith("peer=172.31.0.3 via-ui=172.18.0.1 "),
                        relayed)
        direct = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers=forged))
        self.assertTrue(direct.startswith("peer=172.31.0.3 origin="), direct)

    def test_a_self_reported_value_cannot_read_as_a_field(self):
        """Read as ``shlex.split`` reads it, the actor is exactly its fields with the
        values sent, an empty one writing none: a quote or backslash in Origin or
        User-Agent cannot close the quoting, so no second ``via-ui=`` exists."""
        for origin in HOSTILE_ACTOR_VALUES:
            for ua in HOSTILE_ACTOR_VALUES:
                with self.subTest(origin=origin, ua=ua):
                    actor = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
                        cp.provenance.ACTOR_HEADER: "172.18.0.1",
                        "origin": origin, "user-agent": ua}))
                    self.assertEqual(shlex.split(actor), [
                        "peer=172.31.0.3", "via-ui=172.18.0.1",
                        *([f"origin={origin}"] if origin else []),
                        *([f"ua={ua}"] if ua else [])])

    def test_an_empty_header_writes_no_field(self):
        actor = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
            cp.provenance.ACTOR_HEADER: "", "origin": "", "user-agent": ""}))
        self.assertEqual(actor, "peer=172.31.0.3")

    def test_a_long_hostile_value_is_cut_before_it_is_escaped(self):
        """Escaping first and cutting after can end the value on half an escape, a
        lone backslash that swallows the closing quote: ``a`` then quotes puts the
        cut there."""
        cap = cp.provenance._ACTOR_UA_MAX
        for value in ('"' * 5000, "\\" * 5000, "a" + '"' * 5000):
            with self.subTest(value=value[:3]):
                actor = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
                    "origin": value, "user-agent": value}))
                self.assertEqual(shlex.split(actor), [
                    "peer=172.31.0.3", f"origin={value[:cap]}", f"ua={value[:cap]}"])
                # Each quoted value is bounded at twice the cap and its quotes.
                self.assertLessEqual(len(actor), len("peer=172.31.0.3 origin= ua=")
                                     + 2 * (2 * cap + 2))

    def test_actor_tolerates_a_bare_request(self):
        self.assertIn("peer=?", cp.provenance._actor(_FakeRequest(peer=None)))
        self.assertIn("unrecorded", cp.provenance._actor(None))

    def test_what_the_caller_sent_is_cut_short(self):
        long = "A" * 5000
        actor = cp.provenance._actor(_FakeRequest(peer="172.31.0.3", headers={
            cp.provenance.ACTOR_HEADER: long, "origin": long, "user-agent": long}))
        cut = "A" * cp.provenance._ACTOR_UA_MAX
        self.assertEqual(
            actor, f'peer=172.31.0.3 via-ui={cut} origin="{cut}" ua="{cut}"')

    def test_resolution_records_provenance_on_the_approval_row(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, _result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "provenance.com")
            _resolve(approval_id, "allow_once",
                     _FakeRequest(peer="172.31.0.3",
                                  headers={cp.provenance.ACTOR_HEADER: "10.1.2.3",
                                           "user-agent": "curl/8.5.0"}))
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        with cp.store._connect() as conn:
            row = conn.execute(
                "SELECT status, resolved_by FROM approvals WHERE host=?",
                ("provenance.com",)).fetchone()
        self.assertEqual(row["status"], "allowed")
        self.assertIn("via-ui=10.1.2.3", row["resolved_by"])
        # A non-browser caller is exactly what the UA field is for.
        self.assertIn("curl/8.5.0", row["resolved_by"])

    def test_the_released_waiters_row_carries_the_actor(self):
        # _audit is mocked by _CPTestCase, so assert on what the waiter passed it —
        # that is the record an operator actually reads back.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "audited.com")
            _resolve(approval_id, "allow_once", _FakeRequest(peer="172.31.0.9"))
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(result["resp"].decision, "allow")
        [decided] = [c.kwargs for c in cp.store._audit.call_args_list
                     if "human approval" in (c.kwargs.get("reason") or "")]
        self.assertIn("peer=172.31.0.9", decided["actor"])

    def test_audit_reason_says_whether_standing_policy_was_written(self):
        # A one-off and a persist are the same allow for THIS request and very
        # different afterwards, and the audit line used to say nothing about which had
        # happened — so reading the log could not tell you that a click had changed
        # policy. Read from the durable `mode` column, i.e. what was recorded.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "persisted.example.com")
            _resolve(approval_id, "allow_persist")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(result["resp"].decision, "allow")
        reasons = [c.kwargs.get("reason", "") for c in cp.store._audit.call_args_list]
        self.assertTrue(any("standing rule written" in r for r in reasons),
                        f"persist not distinguishable in audit reasons: {reasons}")

    def test_audit_reason_says_a_rule_already_in_place_was_not_written(self):
        # A persist that found its rule already in force wrote nothing, and the
        # released waiter's row used to say "standing rule written" all the same. The
        # rule is created while the hold is pending, the only way it can precede the
        # click.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "present.example.com")
            _set_rules([("present.example.com", "allow")])
            _resolve(approval_id, "allow_persist")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(result["resp"].decision, "allow")
        reasons = [c.kwargs.get("reason", "") for c in cp.store._audit.call_args_list]
        self.assertTrue(
            any("standing rule already in place: present.example.com" in r
                for r in reasons), reasons)
        self.assertFalse(any("standing rule written" in r for r in reasons), reasons)

    def test_decision_scope_reads_present_as_already_in_place(self):
        self.assertEqual(
            cp.api_authorize._decision_scope({"mode": "present",
                                              "pattern": ".example.com"}),
            "standing rule already in place: .example.com")
        self.assertEqual(
            cp.api_authorize._decision_scope({"mode": "persist",
                                              "pattern": ".example.com"}),
            "standing rule written: .example.com")

    def test_audit_reason_names_the_pattern_a_persist_wrote(self):
        # "allow api.example.co.uk" and "allow .co.uk" are the same click and very
        # different policy. The released waiter's row carried the HOST and the words
        # "standing rule written", so a broad wildcard found in the rules view months
        # later had no row saying which card, click or breadth choice produced it.
        # The pattern is stored on the approval and read back into the reason.
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "api.persisted.example.com")
            _resolve(approval_id, "allow_persist", pattern=".example.com")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(result["resp"].decision, "allow")
        reasons = [c.kwargs.get("reason", "") for c in cp.store._audit.call_args_list]
        self.assertTrue(
            any("standing rule written: .example.com" in r for r in reasons),
            f"pattern missing from audit reasons: {reasons}")
        with cp.store._connect() as conn:
            row = conn.execute("SELECT mode, pattern FROM approvals WHERE id=?",
                               (approval_id,)).fetchone()
        self.assertEqual((row["mode"], row["pattern"]),
                         ("persist", ".example.com"))

    def test_a_once_or_lease_decision_stores_no_pattern(self):
        _hold("once.example.com", approval_id="once-1")
        _resolve("once-1", "allow_once")
        with cp.store._connect() as conn:
            self.assertIsNone(conn.execute(
                "SELECT pattern FROM approvals WHERE id='once-1'").fetchone()["pattern"])

    def test_audit_reason_marks_a_one_off_as_one_off(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, _result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "oneoff.example.com")
            _resolve(approval_id, "deny_once")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        reasons = [c.kwargs.get("reason", "") for c in cp.store._audit.call_args_list]
        self.assertTrue(any("this request only" in r for r in reasons), reasons)
        self.assertFalse(any("standing rule" in r for r in reasons), reasons)

    def test_timeout_path_reports_no_actor_rather_than_a_wrong_one(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 0.05
        try:
            resp = cp.api_authorize.authorize(_auth_req("nobody.com", client="a"))
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertEqual(resp.decision, "deny")
        self.assertIn("timeout", resp.reason)
        self.assertNotIn("peer=", resp.reason)


class PersistClassScopeTests(_CPTestCase):
    """What a `*_persist` writes, now that a rule is scoped.

    The persist path is where the class dimension stops being descriptive: the rule an
    approval writes decides for one client population and no other, so it has to be
    the population the card was raised for, and not "everyone"."""

    def _stored(self):
        with cp.store._connect() as conn:
            return {(r["pattern"], r["action"], r["client_class"]) for r in
                    conn.execute("SELECT pattern, action, client_class FROM rules")}

    def test_a_persist_writes_the_rule_for_the_approvals_class(self):
        _resolve(_hold("api.github.com", client_class="mcp"), "allow_persist")
        self.assertEqual(self._stored(), {("api.github.com", "allow", "mcp")})
        # ...and it decides for that class alone.
        self.assertEqual(cp.policy._decide("api.github.com", "mcp")[0], "allow")
        self.assertEqual(cp.policy._decide("api.github.com", CLASS)[0], "hold")

    def test_the_class_comes_from_the_durable_row_not_from_the_address(self):
        # `resolve` must not re-derive the class from the client address: the durable
        # row is the only thing that knows which population the card was raised for,
        # and a second implementation of the classification — for the one caller whose
        # answer becomes standing policy — is exactly the drift worth refusing. The
        # address here maps to `sandbox`; the rule must still be written for `mcp`.
        approval = _hold("x.example", client="172.30.0.137", client_class="mcp")
        _resolve(approval, "allow_persist")
        self.assertEqual(self._stored(), {("x.example", "allow", "mcp")})

    def test_an_unclassified_client_cannot_write_a_standing_rule(self):
        # "Whoever we could not identify" is not a client population: a rule scoped to
        # it would grant to every future unidentified caller, which is exactly the
        # union-of-needs erosion the class dimension exists to stop.
        for value in (None, cp.policy.UNCLASSIFIED):
            with self.subTest(client_class=value):
                _clear_all()
                resp = _resolve(_hold("x.example", client_class=value),
                                "allow_persist")
                self.assertEqual(resp.kwargs.get("status_code"), 400)
                self.assertFalse(resp.args[0]["ok"])
                self.assertIn("unclassified", resp.args[0]["detail"])
                self.assertEqual(self._stored(), set())

    def test_the_refused_persist_leaves_the_approval_decidable(self):
        # Refused BEFORE the UPDATE, like every other persist refusal here: the
        # operator is never stuck, because `*_once` still decides the request.
        approval = _hold("x.example", client_class=None)
        _resolve(approval, "allow_persist")
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM approvals WHERE id=?",
                             (approval,)).fetchone()[0], "pending")
        self.assertTrue(_resolve(approval, "allow_once").args[0]["ok"])

    def test_the_same_pattern_in_another_class_is_not_a_conflict(self):
        # Under the old UNIQUE(pattern) this could not be stored at all, and the
        # conflict check would have refused it. One host the agent may reach and an
        # MCP server may not is ordinary policy, not a contradiction.
        _set_rules([("pypi.org", "allow", CLASS)])
        resp = _resolve(_hold("pypi.org", client_class="mcp"), "deny_persist")
        self.assertTrue(resp.args[0]["ok"])
        self.assertTrue(resp.args[0]["persisted"])
        self.assertEqual(self._stored(),
                         {("pypi.org", "allow", CLASS), ("pypi.org", "block", "mcp")})

    def test_the_conflict_check_still_fires_within_one_class(self):
        _set_rules([("pypi.org", "allow", "mcp")])
        resp = _resolve(_hold("pypi.org", client_class="mcp"), "deny_persist")
        self.assertEqual(resp.kwargs.get("status_code"), 409)
        self.assertEqual(resp.args[0]["conflict"]["client_class"], "mcp")

    def test_the_response_names_the_class_the_rule_was_written_for(self):
        # The pattern alone does not identify the rule any more: the same pattern
        # persisted from two cards is two rules, and a confirmation naming only the
        # pattern reads identically for both.
        resp = _resolve(_hold("x.example", client_class="mcp"), "allow_persist")
        self.assertEqual(resp.args[0]["client_class"], "mcp")
        # A `*_once` writes no rule, so it names no class.
        _clear_all()
        resp = _resolve(_hold("y.example", client_class="mcp"), "allow_once")
        self.assertIsNone(resp.args[0]["client_class"])


class PendingCardClassTests(_CPTestCase):
    """What the operator's card says about the class, from ``holds._list_pending``."""

    def test_the_card_carries_the_class_the_request_was_decided_under(self):
        _hold("x.example", client="172.28.0.4", client_class="mcp")
        self.assertEqual(cp.holds._list_pending()[0]["client_class"], "mcp")

    def test_existing_is_reported_per_class_not_per_pattern(self):
        # Keyed by pattern alone, a rule in ANOTHER class would be reported as already
        # present — so the card would describe a rule as existing while the request
        # that raised it stayed held, which is the most confusing thing it could say.
        _set_rules([("x.example", "allow", CLASS)])
        _hold("x.example", client_class="mcp")
        options = {o["pattern"]: o["existing"]
                   for o in cp.holds._list_pending()[0]["persist_options"]}
        self.assertIsNone(options["x.example"])
        # The same card for the class that DOES hold the rule reports it.
        _clear_all()
        _set_rules([("x.example", "allow", CLASS)])
        _hold("x.example", client_class=CLASS)
        options = {o["pattern"]: o["existing"]
                   for o in cp.holds._list_pending()[0]["persist_options"]}
        self.assertEqual(options["x.example"], "allow")

    def test_a_card_says_whether_a_rule_can_be_written_at_all(self):
        # So the UI can disable the persist buttons rather than walk the operator
        # through a confirm panel to reach a 400.
        _hold("x.example", "classified", client_class="mcp")
        _hold("y.example", "unplaceable", client_class=cp.policy.UNCLASSIFIED)
        persistable = {h["host"]: h["persistable"] for h in cp.holds._list_pending()}
        self.assertEqual(persistable, {"x.example": True, "y.example": False})


class RulesViewTests(_CPTestCase):
    """``/api/egress/rules`` exists so standing policy is not invisible from the UI that
    governs it. It is the complete policy, in precedence order, with the wildcard
    semantics spelled out."""

    def test_every_rule_says_which_client_class_it_decides_for(self):
        # Without it the listing can show two rows with the same pattern and opposite
        # actions, which reads as a contradiction rather than as two scoped rules.
        _set_rules([("pypi.org", "allow", CLASS), ("pypi.org", "block", "mcp")])
        classes = {(r["pattern"], r["action"]): r["client_class"]
                   for r in cp.api_egress.api_rules()}
        self.assertEqual(classes, {("pypi.org", "allow"): CLASS,
                                   ("pypi.org", "block"): "mcp"})

    def test_rules_are_grouped_by_class_before_precedence(self):
        # `_decide` filters to the asking class FIRST and only then lets a block win,
        # so the listing reads in that order: one class's rules together, blocks first
        # within each.
        _set_rules([("a.example", "allow", "mcp"), ("b.example", "block", "mcp"),
                    ("c.example", "allow", CLASS), ("d.example", "block", CLASS)])
        listed = [(r["client_class"], r["action"]) for r in cp.api_egress.api_rules()]
        self.assertEqual(listed, [("mcp", "block"), ("mcp", "allow"),
                                  (CLASS, "block"), (CLASS, "allow")])

    def test_lists_every_rule_with_source_and_scope(self):
        _set_rules([("example.com", "allow"), ("bad.com", "block"),
                    (".github.com", "allow")])
        rows = cp.api_egress.api_rules()
        self.assertEqual(len(rows), 3)
        by_pattern = {r["pattern"]: r for r in rows}
        self.assertEqual(by_pattern["example.com"]["action"], "allow")
        self.assertEqual(by_pattern["bad.com"]["action"], "block")
        # Every row carries where it came from, so seed and operator rules are
        # distinguishable in the listing.
        self.assertEqual(by_pattern["example.com"]["source"], "test")

    def test_blocks_are_listed_first_because_block_wins(self):
        _set_rules([("aaa-allow.com", "allow"), ("zzz-block.com", "block")])
        actions = [r["action"] for r in cp.api_egress.api_rules()]
        # Alphabetically 'allow' < 'block' and aaa- < zzz-, so a naive ordering would
        # invert this. The listing must read in DECISION precedence order.
        self.assertEqual(actions, ["block", "allow"])

    def test_wildcard_scope_is_named_not_left_to_the_reader(self):
        # A leading dot is a subdomain wildcard that LOOKS like a hostname — the
        # thing that makes an over-broad persisted rule easy to miss.
        _set_rules([(".example.com", "allow"), ("example.com", "allow")])
        scope = {r["pattern"]: r["scope"] for r in cp.api_egress.api_rules()}
        self.assertEqual(scope[".example.com"], "host + subdomains")
        self.assertEqual(scope["example.com"], "exact host")

    def test_scope_agrees_with_the_matcher_that_implements_it(self):
        # Guard against the label drifting from _match's real behaviour.
        self.assertTrue(cp.policy._match("sub.example.com", ".example.com"))
        self.assertFalse(cp.policy._match("sub.example.com", "example.com"))
        self.assertEqual(cp.policy._pattern_scope(".example.com"), "host + subdomains")
        self.assertEqual(cp.policy._pattern_scope("example.com"), "exact host")

    def test_empty_policy_is_an_empty_list_not_an_error(self):
        _set_rules([])
        self.assertEqual(cp.api_egress.api_rules(), [])


class UndecodableBlockRuleTests(_CPTestCase):
    """An undecodable TEXT block alongside a wider allow fails closed rather than
    letting the wider allow answer (control-plane/DESIGN.md, "The store, and the
    URLs")."""

    def test_undecodable_egress_block_raises_rather_than_allows(self):
        _set_rules([(".example.com", "allow", CLASS)])
        for col, sql, params in (
            ("pattern",
             "INSERT INTO rules(pattern, action, source, created_at, client_class) "
             "VALUES (CAST(x'ff' AS TEXT), 'block', 'test', 0, ?)",
             (CLASS,)),
            ("action",
             "INSERT INTO rules(pattern, action, source, created_at, client_class) "
             "VALUES ('sub.example.com', CAST(x'ff' AS TEXT), 'test', 0, ?)",
             (CLASS,)),
            ("client_class",
             "INSERT INTO rules(pattern, action, source, created_at, client_class) "
             "VALUES ('sub.example.com', 'block', 'test', 0, CAST(x'ff' AS TEXT))",
             ()),
        ):
            with self.subTest(column=col):
                with cp.store._connect() as conn:
                    rid = conn.execute(sql, params).lastrowid
                    conn.commit()
                try:
                    with self.assertRaises(sqlite3.OperationalError):
                        cp.policy._decide("sub.example.com", CLASS)
                finally:
                    with cp.store._connect() as conn:
                        conn.execute("DELETE FROM rules WHERE id=?", (rid,))
                        conn.commit()

    def test_undecodable_repo_block_raises_rather_than_allows(self):
        _create_repo_rule("github.com/acme/*", "allow", CLASS)
        for col, sql, params in (
            ("pattern",
             "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
             "VALUES (CAST(x'ff' AS TEXT), 'block', 'test', 0, ?)",
             (CLASS,)),
            ("action",
             "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
             "VALUES ('github.com/acme/widgets', CAST(x'ff' AS TEXT), 'test', 0, ?)",
             (CLASS,)),
            ("client_class",
             "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
             "VALUES ('github.com/acme/widgets', 'block', 'test', 0, "
             "CAST(x'ff' AS TEXT))",
             ()),
        ):
            with self.subTest(column=col):
                with cp.store._connect() as conn:
                    rid = conn.execute(sql, params).lastrowid
                    conn.commit()
                try:
                    with self.assertRaises(sqlite3.OperationalError):
                        cp.policy._repo_ruling("github.com/acme/widgets", CLASS)
                finally:
                    with cp.store._connect() as conn:
                        conn.execute("DELETE FROM repo_rules WHERE id=?", (rid,))
                        conn.commit()


class LeaseGrantTests(_CPTestCase):
    """``allow_lease`` — the middle rung of the resolve ladder, from the click side.

    ``LeaseDecisionTests`` in ``test_control_plane.py`` covers what a lease MEANS once
    it is in the table; these cover the write that puts one there, and the two ways it
    must refuse."""

    @staticmethod
    def _leases():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT host, client_class, approval_id, expires_at, granted_by "
                "FROM leases ORDER BY id")]

    def test_a_lease_is_written_and_decides_the_next_request(self):
        _hold("api.example.com")
        resp = _resolve("hold-1", "allow_lease")
        self.assertTrue(resp.args[0]["ok"])
        self.assertTrue(resp.args[0]["leased"])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")

    def test_a_lease_writes_no_standing_rule(self):
        # The distinction the whole feature rests on. A lease that quietly wrote a rule
        # would be `allow_persist` with a confusing name and no expiry anyone could see.
        _hold("api.example.com")
        resp = _resolve("hold-1", "allow_lease")
        self.assertFalse(resp.args[0]["persisted"])
        self.assertFalse(resp.args[0]["already_present"])
        self.assertIsNone(resp.args[0]["pattern"])
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 0)

    def test_the_lease_row_carries_the_card_it_was_granted_from(self):
        # Provenance a rule has no equivalent of, and what makes the trail joinable:
        # the approvals row says what was asked, this says what the answer granted.
        _hold("api.example.com", approval_id="card-7")
        _resolve("card-7", "allow_lease")
        row = self._leases()[0]
        self.assertEqual(row["approval_id"], "card-7")
        self.assertEqual(row["host"], "api.example.com")
        self.assertEqual(row["client_class"], CLASS)

    def test_the_lease_expires_after_the_configured_duration(self):
        saved = cp.policy.LEASE_SECONDS
        cp.policy.LEASE_SECONDS = 300.0
        try:
            before = time.time()
            _hold("api.example.com")
            resp = _resolve("hold-1", "allow_lease")
        finally:
            cp.policy.LEASE_SECONDS = saved
        expires = resp.args[0]["lease_expires_at"]
        self.assertGreaterEqual(expires, before + 300.0)
        self.assertLess(expires, before + 310.0)
        # The returned deadline IS the stored one — the card reports what was written
        # rather than adding the duration to its own clock.
        self.assertEqual(self._leases()[0]["expires_at"], expires)

    def test_the_stored_host_is_normalized_so_it_can_ever_match(self):
        # A lease is matched by EQUALITY, so this is the difference between a grant and
        # a row that decides nothing: `_decide` normalizes the requested host, and a
        # lease stored in any other shape could never equal it.
        _hold("API.Example.COM.")
        _resolve("hold-1", "allow_lease")
        self.assertEqual(self._leases()[0]["host"], "api.example.com")
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")

    def test_a_lease_records_who_granted_it(self):
        # Same provenance discipline as the approvals row and a persisted rule: a grant
        # that decides future requests has to say who made it.
        _hold("api.example.com")
        _resolve("hold-1", "allow_lease", request=_FakeRequest(peer="172.31.0.9"))
        self.assertIn("peer=172.31.0.9", self._leases()[0]["granted_by"])

    def test_the_durable_row_records_the_lease_mode(self):
        # Read by the released waiter to write its audit line (`_decision_scope`), so a
        # mode of 'once' here would report a lease as a one-off in the trail.
        _hold("api.example.com")
        _resolve("hold-1", "allow_lease")
        with cp.store._connect() as conn:
            row = conn.execute(
                "SELECT status, mode FROM approvals WHERE id='hold-1'").fetchone()
        self.assertEqual((row["status"], row["mode"]), ("allowed", "lease"))

    def test_an_unclassified_client_cannot_be_leased_to(self):
        # Expiry bounds how LONG a grant lasts; it does nothing about WHO it covers, so
        # a lease needs a class to be scoped to exactly as a rule does.
        _hold("api.example.com", client_class=None)
        resp = _resolve("hold-1", "allow_lease")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(resp.args[0]["ok"])
        self.assertIn("lease", resp.args[0]["detail"])
        self.assertEqual(self._leases(), [])

    def test_the_refused_lease_leaves_the_card_decidable(self):
        # Refused BEFORE the UPDATE, so the operator can still answer with
        # `allow_once` rather than being stuck with a card that consumed itself.
        _hold("api.example.com", client_class=None)
        _resolve("hold-1", "allow_lease")
        self.assertEqual([a["id"] for a in cp.holds._list_pending()], ["hold-1"])
        self.assertTrue(_resolve("hold-1", "allow_once").args[0]["ok"])

    def test_there_is_no_deny_lease(self):
        # An unmatched host is HELD, not denied, so a timed deny would mean "suppress
        # the card for a while" — a different feature wearing this one's name.
        self.assertNotIn("deny_lease", cp.api_approvals.EGRESS_ACTIONS)
        _hold("api.example.com")
        self.assertEqual(_resolve("hold-1", "deny_lease").status_code, 400)

    def test_a_lease_takes_no_pattern(self):
        # A lease answers the breadth question by expiring, so there is no candidate
        # ladder on this path — a pattern in the body is simply not read, and the host
        # is the exact one from the durable row.
        _hold("api.example.com")
        _resolve("hold-1", "allow_lease", pattern=".example.com")
        self.assertEqual(self._leases()[0]["host"], "api.example.com")
        self.assertEqual(cp.policy._decide("other.example.com", CLASS)[0], "hold")

    def test_granting_a_lease_sweeps_the_expired_ones(self):
        # The only place the table grows, so the only place it needs to shrink. Not
        # what ENDS a lease — `_live_lease` filters on the deadline — just what keeps
        # the table from accumulating a row per grant forever.
        now = time.time()
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('old.example.com', ?, 'x', ?, ?, 'y')",
                (CLASS, now - 7200, now - 3600))
            conn.commit()
        _hold("api.example.com")
        _resolve("hold-1", "allow_lease")
        self.assertEqual([r["host"] for r in self._leases()], ["api.example.com"])

    def test_a_swept_leases_id_is_not_handed_to_the_next(self):
        # A revoke from a page still showing the swept lease must miss, not end the
        # lease that took its place.
        now = time.time()
        with cp.store._connect() as conn:
            swept = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('old.example.com', ?, 'x', ?, ?, 'y')",
                (CLASS, now - 7200, now - 3600)).lastrowid
            conn.commit()
        _hold("api.example.com")
        _resolve("hold-1", "allow_lease")
        resp = cp.api_egress.revoke_lease(swept, _FakeRequest())
        self.assertEqual(resp.status_code, 404)
        self.assertEqual([r["host"] for r in self._leases()], ["api.example.com"])

    def test_an_expired_card_does_not_leave_a_live_lease_behind(self):
        # The race the `updated` guard closes. The waiter's timeout and this call race
        # for one conditional UPDATE; if the lease were written outside that guard —
        # where the persist path does its VALIDATION — a card that expired and
        # default-denied would still have granted half an hour of egress.
        _hold("api.example.com")
        with cp.store._connect() as conn:
            conn.execute(
                "UPDATE approvals SET status='expired' WHERE id='hold-1'")
            conn.commit()
        resp = _resolve("hold-1", "allow_lease")
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(self._leases(), [])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")

    def test_a_lease_wakes_the_blocked_waiter(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            result = {}

            def worker():
                result["resp"] = cp.api_authorize.authorize(_auth_req("leased.com",
                                                                      client=CLASS_IP))

            t = threading.Thread(target=worker)
            t.start()
            deadline = time.monotonic() + 5
            approval_id = None
            while time.monotonic() < deadline and approval_id is None:
                pending = cp.holds._list_pending()
                approval_id = pending[0]["id"] if pending else None
                time.sleep(0.01)
            self.assertIsNotNone(approval_id, "approval never became pending")
            _resolve(approval_id, "allow_lease")
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        self.assertFalse(t.is_alive())
        self.assertEqual(result["resp"].decision, "allow")
        # And the NEXT request needs no card at all, which is the point of the rung.
        self.assertEqual(
            cp.api_authorize.authorize(_auth_req("leased.com")).decision, "allow")


class LeaseCardTests(_CPTestCase):
    """What a pending card says about the lease button before it is clicked."""

    def test_a_classified_card_offers_both_grants(self):
        _hold("api.example.com")
        card = cp.holds._list_pending()[0]
        self.assertTrue(card["leasable"])
        self.assertTrue(card["persistable"])

    def test_an_unclassified_card_offers_neither(self):
        # One condition, two fields (`holds._classified`): the card must not end up
        # offering one button the backend will refuse while disabling the other.
        _hold("api.example.com", client_class=None)
        card = cp.holds._list_pending()[0]
        self.assertFalse(card["leasable"])
        self.assertFalse(card["persistable"])

    def test_a_card_carries_no_lease_options(self):
        # Nothing per-approval for the operator to choose — the host is the requested
        # one and the duration is the same for every card — which is why the lease
        # button is one click where a persist is two.
        _hold("api.example.com")
        card = cp.holds._list_pending()[0]
        self.assertNotIn("lease_options", card)
        self.assertIn("persist_options", card)


class LeaseViewTests(_CPTestCase):
    """``/api/egress/leases`` — "what am I allowing right now", which is a different
    question from the one the rules view answers and is why it is a different endpoint.
    """

    def _insert(self, host, offset, client_class=CLASS):
        now = time.time()
        with cp.store._connect() as conn:
            cur = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?, 'card', ?, ?, 'someone')",
                (host, client_class, now, now + offset))
            conn.commit()
            return cur.lastrowid

    def test_a_live_lease_is_listed(self):
        self._insert("api.example.com", 300)
        rows = cp.api_egress.api_leases()
        self.assertEqual([r["host"] for r in rows], ["api.example.com"])
        self.assertEqual(rows[0]["client_class"], CLASS)
        self.assertEqual(rows[0]["granted_by"], "someone")

    def test_an_expired_lease_is_not_listed(self):
        # An expired lease is not policy, so listing it would put something in the
        # operator's "what is granted" view that grants nothing.
        self._insert("gone.example.com", -3600)
        self.assertEqual(cp.api_egress.api_leases(), [])

    def test_the_deadline_is_absolute_not_a_remaining_count(self):
        # A remaining-seconds field would change on every tick, which is what makes the
        # page's four-second poll a firehose and its countdown unable to run between
        # polls. The client does the arithmetic.
        self._insert("api.example.com", 300)
        row = cp.api_egress.api_leases()[0]
        self.assertIn("expires_at", row)
        self.assertNotIn("remaining", row)
        self.assertGreater(row["expires_at"], time.time())

    def test_the_soonest_to_expire_comes_first(self):
        self._insert("later.example.com", 900)
        self._insert("sooner.example.com", 60)
        self.assertEqual([r["host"] for r in cp.api_egress.api_leases()],
                         ["sooner.example.com", "later.example.com"])


class LeaseRevokeTests(_CPTestCase):
    """Revocation is what makes the configured duration an ergonomics number rather
    than a safety floor — without it a lease can only be waited out, and the default
    could not have been half an hour."""

    audits = True

    def _insert(self, host, offset, client_class=CLASS):
        now = time.time()
        with cp.store._connect() as conn:
            cur = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?, 'card', ?, ?, 'someone')",
                (host, client_class, now, now + offset))
            conn.commit()
            return cur.lastrowid

    def test_revoking_stops_the_lease_deciding_requests(self):
        lease_id = self._insert("api.example.com", 900)
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")
        resp = cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        self.assertTrue(resp.args[0]["ok"])
        self.assertTrue(resp.args[0]["was_live"])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")

    def test_the_row_is_deleted_rather_than_tombstoned(self):
        # This table is transient by construction, so a dead row would be the only
        # long-lived thing in it and every reader would have to filter for it.
        lease_id = self._insert("api.example.com", 900)
        cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0], 0)

    def test_revocation_is_audited_with_provenance_and_what_it_reverts_to(self):
        lease_id = self._insert("api.example.com", 900)
        with mock.patch.object(cp.store, "_audit") as audit:
            cp.api_egress.revoke_lease(lease_id, _FakeRequest(peer="172.31.0.9"))
        self.assertEqual(audit.call_args.args[0], "revoke")
        kwargs = audit.call_args.kwargs
        self.assertEqual(kwargs["host"], "api.example.com")
        self.assertIn("peer=172.31.0.9", kwargs["actor"])
        self.assertIn(f"client class {CLASS}", kwargs["reason"])
        self.assertIsNone(kwargs.get("client_class"))
        # With no other rule, held, not denied — the same distinction a rule
        # revocation records, and only the reason line carries it. And how much time
        # was cut short, which is the part a rule revocation has no equivalent of.
        self.assertIn("held for approval", kwargs["reason"])
        self.assertRegex(kwargs["reason"], r"\d+m\d\ds left")

    def test_the_reason_says_where_the_host_lands_when_a_rule_still_decides_it(self):
        # A rule written after the lease decides the host once the lease is gone: an
        # allow allows and a block denies, and the reason says so rather than "held".
        for action, decision in (("allow", "allow"), ("block", "deny")):
            with self.subTest(action=action):
                lease_id = self._insert("api.example.com", 900)
                _set_rules([(".example.com", action)])
                with mock.patch.object(cp.store, "_audit") as audit:
                    cp.api_egress.revoke_lease(lease_id, _FakeRequest())
                reason = audit.call_args.kwargs["reason"]
                after = cp.policy._decide("api.example.com", CLASS)
                self.assertEqual(after[0], decision)
                self.assertIn(after[1], reason)
                self.assertNotIn("held for approval", reason)
                self.assertRegex(reason, r"\d+m\d\ds left")

    def test_revoking_an_already_expired_lease_says_so_rather_than_refusing(self):
        # A refusal would look like a bug. The honest answer — it had already ended,
        # and now the row is gone too — is both true and what was being asked for.
        lease_id = self._insert("gone.example.com", -5)
        with mock.patch.object(cp.store, "_audit") as audit:
            resp = cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        self.assertTrue(resp.args[0]["ok"])
        self.assertFalse(resp.args[0]["was_live"])
        self.assertIn("already stopped deciding",
                      audit.call_args.kwargs["reason"])
        # The only place this row names the class, now that `client_class` is empty.
        self.assertIn(f"client class {CLASS}", audit.call_args.kwargs["reason"])

    def test_an_unknown_id_is_a_404_not_a_silent_success(self):
        resp = cp.api_egress.revoke_lease(999999, _FakeRequest())
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(resp.args[0]["ok"])

    def test_an_id_sqlite_cannot_hold_is_a_404_and_changes_nothing(self):
        self._insert("api.example.com", 900)
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(lease_id=bad):
                resp = cp.api_egress.revoke_lease(bad, _FakeRequest())
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown lease"})
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")

    def test_revoking_one_lease_leaves_the_others(self):
        keep = self._insert("keep.example.com", 900)
        drop = self._insert("drop.example.com", 900)
        cp.api_egress.revoke_lease(drop, _FakeRequest())
        self.assertEqual(
            [r["host"] for r in cp.api_egress.api_leases()], ["keep.example.com"])
        self.assertTrue(keep)

    def _revoke_with_a_delete_after_the_read(self, lease_id, interloper, params):
        """Revoke, with another writer's ``interloper`` DELETE tried right after the
        revoke's own SELECT. Returns the response and whether the delete landed, or
        None if the hook never fired. The wrapper is McpToolRuleRevokeTests's."""
        landed = []

        class _DeletesAfterTheRead:
            def __init__(self, conn):
                object.__setattr__(self, "_conn", conn)

            def execute(self, sql, *a):
                cur = self._conn.execute(sql, *a)
                if not landed and sql.startswith("SELECT host, client_class, "
                                                 "expires_at, approval_id FROM leases"):
                    other = sqlite3.connect(cp.store.DB_PATH, timeout=0)
                    try:
                        other.execute(interloper, params)
                        other.commit()
                        landed.append(True)
                    except sqlite3.OperationalError as e:
                        if e.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY:
                            raise
                        landed.append(False)
                    finally:
                        other.close()
                return cur

            def __getattr__(self, name):
                return getattr(self._conn, name)

            def __setattr__(self, name, value):
                setattr(self._conn, name, value)

            def __enter__(self):
                self._conn.__enter__()
                return self

            def __exit__(self, *exc):
                return self._conn.__exit__(*exc)

        real_connect = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _DeletesAfterTheRead(real_connect())):
            resp = cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        return resp, (landed[0] if landed else None)

    def _revokes_audited(self, host):
        with cp.store._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM audit WHERE kind='revoke' "
                                "AND host=?", (host,)).fetchone()[0]

    def test_a_delete_between_the_read_and_the_delete_cannot_land(self):
        # The two other writers that delete leases: a second tab's revoke, and the
        # grant path's sweep of expired ones, which only an expired lease meets.
        for name, host, offset, interloper in (
                ("revoke", "race.example.com", 900, "DELETE FROM leases WHERE id=?"),
                ("sweep", "swept.example.com", -5,
                 "DELETE FROM leases WHERE expires_at <= ?")):
            with self.subTest(interloper=name):
                lease_id = self._insert(host, offset)
                params = (lease_id,) if name == "revoke" else (time.time(),)
                resp, landed = self._revoke_with_a_delete_after_the_read(
                    lease_id, interloper, params)
                self.assertIsNotNone(landed, "the hook never saw the revoke's SELECT")
                self.assertFalse(landed,
                                 "the delete landed between the read and the delete")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(self._revokes_audited(host), 1)

    def test_the_second_revoke_of_a_lease_is_a_404_and_audits_nothing(self):
        lease_id = self._insert("twice.example.com", 900)
        self.assertEqual(
            cp.api_egress.revoke_lease(lease_id, _FakeRequest()).status_code, 200)
        resp = cp.api_egress.revoke_lease(lease_id, _FakeRequest())
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(self._revokes_audited("twice.example.com"), 1)


class ConfigViewTests(_CPTestCase):
    """``/api/config`` exists so a pending card can show a COUNTDOWN. Without it the
    UI would have to hardcode the hold window, and a card that cannot say how long is
    left cannot distinguish hold-for-approval from a slow deny. It carries the client
    classes for the same shape of reason: ``create_rule`` refuses a class it does not
    know, so a page that guessed the list would offer rules that cannot be written."""

    def test_config_reports_the_hold_window(self):
        self.assertEqual(
            cp.api_views.api_config()["hold_timeout"], cp.holds.HOLD_TIMEOUT)

    def test_config_follows_the_operator_setting_rather_than_a_constant(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 45.0
        try:
            self.assertEqual(cp.api_views.api_config()["hold_timeout"], 45.0)
        finally:
            cp.holds.HOLD_TIMEOUT = saved

    def test_config_reports_the_lease_duration(self):
        # Served so the lease BUTTON can label itself. A page that spelled the number
        # into its own markup would keep saying it on a store configured differently,
        # which is why the action is `allow_lease` and not `allow_30m`.
        self.assertEqual(
            cp.api_views.api_config()["lease_seconds"], cp.policy.LEASE_SECONDS)

    def test_config_follows_the_operator_lease_setting_too(self):
        saved = cp.policy.LEASE_SECONDS
        cp.policy.LEASE_SECONDS = 300.0
        try:
            self.assertEqual(cp.api_views.api_config()["lease_seconds"], 300.0)
        finally:
            cp.policy.LEASE_SECONDS = saved

    def test_config_serves_the_pin_lease_duration_for_the_pin_panel(self):
        saved = cp.policy.PIN_LEASE_SECONDS
        cp.policy.PIN_LEASE_SECONDS = 300.0
        self.addCleanup(setattr, cp.policy, "PIN_LEASE_SECONDS", saved)
        self.assertEqual(cp.api_views.api_config()["pin_lease_seconds"], 300.0)

    def test_config_reports_the_classes_a_rule_can_be_scoped_to(self):
        self.assertEqual(cp.api_views.api_config()["client_classes"],
                         list(cp.policy._class_names()))
        self.assertIn(CLASS, cp.api_views.api_config()["client_classes"])

    def test_config_never_offers_the_unclassified_pseudo_class(self):
        # It is not a rule scope — `create_rule` and `resolve` both refuse it — so a
        # page that offered it would present a choice that can only ever 400.
        self.assertNotIn(
            cp.policy.UNCLASSIFIED, cp.api_views.api_config()["client_classes"])

    def test_config_exposes_nothing_but_that(self):
        # A read-only view of NON-SECRET config on the one interface that can grant
        # egress: whatever gets added here has to stay harmless to publish. The class
        # names pass that test — they are network LABELS, and the CIDRs behind them
        # stay here.
        self.assertEqual(set(cp.api_views.api_config()),
                         {"hold_timeout", "lease_seconds", "pin_lease_seconds",
                          "tool_outcome_wait", "client_classes"})


class SaturationTests(_CPTestCase):
    """Over the hold cap ``/authorize`` fails closed WITHOUT creating an approval, so
    the refusal never becomes a card and the approvals page shows the same empty list
    as a quiet afternoon. These assert the record that makes it visible."""

    def _over_cap(self, host="pypi.org", client=CLASS_IP, cap="MAX_WAITERS"):
        """Drive one rejection by zeroing ``cap``. Zero on a GLOBAL cap refuses
        everything (see the cap block in holds.py), which is what makes it the cheap
        way to exercise the refusal path — and the cap is named rather than assumed,
        because with four of them "over cap" no longer identifies one."""
        saved = getattr(cp.holds, cap)
        setattr(cp.holds, cap, 0)
        try:
            return cp.api_authorize.authorize(_auth_req(host, client=client))
        finally:
            setattr(cp.holds, cap, saved)

    def test_a_rejection_is_recorded_with_what_was_refused(self):
        self._over_cap(host="pypi.org")
        sat = cp.holds._saturation()
        self.assertEqual(sat["rejections"], 1)
        self.assertEqual(sat["last_host"], "pypi.org")
        self.assertEqual(sat["last_scope"], "global waiters")
        self.assertIsNotNone(sat["last_ts"])

    def test_the_scope_names_which_of_the_four_caps_refused(self):
        """Four caps can refuse, and they suggest different responses: cards versus
        blocked workers is attention versus capacity, global versus per-client is "the
        whole plane is loaded" versus "one agent is hammering". A scope that named only
        one axis would collapse two of those four into each other."""
        self._over_cap(cap="MAX_PENDING")
        self.assertEqual(cp.holds._saturation()["last_scope"], "global cards")

    def test_rejections_accumulate_rather_than_overwrite(self):
        # The count is the point: a burst of twenty is a different event from one,
        # and only the count survives the holds draining.
        for _ in range(3):
            self._over_cap()
        self.assertEqual(cp.holds._saturation()["rejections"], 3)

    def test_the_per_client_cap_is_recorded_as_its_own_scope(self):
        saved = cp.holds.MAX_PENDING_PER_CLIENT
        cp.holds.MAX_PENDING_PER_CLIENT = 1
        try:
            _hold("a.example", "held-1")
            cp.holds._PENDING_CLIENT["held-1"] = "172.30.0.137"
            cp.api_authorize.authorize(_auth_req("b.example", client="172.30.0.137"))
        finally:
            cp.holds.MAX_PENDING_PER_CLIENT = saved
        # Distinguishable from a global exhaustion: "one agent is hammering" and
        # "the whole control plane is loaded" want different responses.
        self.assertEqual(cp.holds._saturation()["last_scope"],
                         "client 172.30.0.137 cards")

    def test_the_per_client_waiter_cap_is_recorded_as_its_own_scope(self):
        """The fourth scope, and the one whose absence was the finding. A client that
        fills the pool through ONE card hits nothing the other three caps can see."""
        saved = cp.holds.MAX_WAITERS_PER_CLIENT
        cp.holds.MAX_WAITERS_PER_CLIENT = 1
        try:
            _hold("a.example", "held-1", client="172.30.0.137")
            cp.api_authorize.authorize(_auth_req("a.example", client="172.30.0.137"))
        finally:
            cp.holds.MAX_WAITERS_PER_CLIENT = saved
        self.assertEqual(cp.holds._saturation()["last_scope"],
                         "client 172.30.0.137 waiters")

    def test_nothing_is_recorded_when_the_hold_is_accepted(self):
        _hold("quiet.example", "held-1")
        self.assertEqual(cp.holds._saturation()["rejections"], 0)
        self.assertIsNone(cp.holds._saturation()["last_ts"])

    def test_in_flight_counts_live_holds_not_pending_rows(self):
        # The divergence this exists for: after a restart the table can carry
        # `pending` rows with no live hold behind them. The cap is measured against
        # the in-memory set, so a count taken from the visible cards would be
        # confidently wrong in exactly the situation the banner reports.
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO approvals(id, ts, host, status) "
                "VALUES ('orphan', 0, 'stale.example', 'pending')")
            conn.commit()
        self.assertEqual(len(cp.holds._list_pending()), 1)
        self.assertEqual(cp.holds._saturation()["in_flight"], 0)
        self.assertEqual(cp.holds._saturation()["cards"], 0)

    def test_in_flight_counts_waiters_and_cards_counts_cards(self):
        # The second divergence, and the reason both numbers are in the payload:
        # duplicates share a card, so "12/16 in flight" beside three cards is not a
        # contradiction. Each number is measured against its OWN cap.
        _hold("a.example", "held-1", client="172.30.0.130")
        for _ in range(4):
            slot = cp.holds._reserve_hold("ignored", threading.Event(), "172.30.0.130",
                                    "a.example")
            self.assertTrue(slot.joined)
        sat = cp.holds._saturation()
        self.assertEqual(sat["in_flight"], 5)
        self.assertEqual(sat["cards"], 1)

    def test_the_payload_carries_the_holds_and_the_pressure_together(self):
        _hold("a.example", "held-1")
        payload = cp.api_approvals.approvals()
        self.assertEqual(set(payload),
                         {"holds", "saturation", "withdrawn", "granted", "granted_cut"})
        self.assertEqual([h["id"] for h in payload["holds"]], ["held-1"])
        self.assertEqual(payload["saturation"]["in_flight"], 1)
        # Both global caps travel, because either can be the one about to fire and the
        # banner shows whichever gauge is fuller. Sending one would hide the other.
        self.assertEqual(payload["saturation"]["max_pending"], cp.holds.MAX_PENDING)
        self.assertEqual(payload["saturation"]["max_waiters"], cp.holds.MAX_WAITERS)

    def test_every_time_in_the_payload_is_absolute(self):
        # Load-bearing for the SSE stream, which emits on payload CHANGE: an
        # elapsed-seconds field would differ on every 1s tick, so the change
        # detection would fire forever, the heartbeat would never be sent, and an
        # idle page would receive a 1 Hz firehose. Named fields, so adding a
        # "seconds_ago" convenience trips this rather than the stream.
        self._over_cap()
        sat = cp.holds._saturation()
        self.assertEqual(
            set(sat),
            {"in_flight", "cards", "max_waiters", "max_pending", "rejections",
             "acknowledged", "last_ts", "last_scope", "last_host", "since"})
        # Both stamps are epoch seconds — comfortably past 2001 — not durations.
        self.assertGreater(sat["last_ts"], 1_000_000_000)
        self.assertGreater(sat["since"], 1_000_000_000)

    def test_an_idle_payload_is_byte_identical_across_ticks(self):
        # The property the test above protects, asserted directly against the
        # comparison the stream actually makes.
        _hold("a.example", "held-1")
        self.assertEqual(json.dumps(cp.holds._pending_payload()),
                         json.dumps(cp.holds._pending_payload()))

    def test_the_counter_says_since_when(self):
        # In-memory, so a restart resets it. The UI can only be honest about that if
        # the payload says which window the count covers.
        self.assertEqual(cp.holds._saturation()["since"], cp.holds._STARTED_TS)

    # ── acknowledgement ──────────────────────────────────────────────────────

    def test_acknowledgement_lives_in_the_control_plane_not_the_page(self):
        # The bug this fixes: dismissal was page state, so a reload brought the
        # banner back. An operator who believes they cleared something and a page
        # that disagrees on refresh is worse than offering no button.
        self._over_cap()
        self._over_cap()
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=2))
        sat = cp.holds._saturation()
        self.assertEqual(sat["rejections"], 2)
        self.assertEqual(sat["acknowledged"], 2)

    def test_a_rejection_racing_the_click_is_not_swallowed(self):
        # The reason this is a high-water mark rather than a reset. The operator read
        # 2 and clicked; a third landed in the gap. Zeroing the counter would lose it,
        # and rejections come in bursts — exactly when the gap is open.
        self._over_cap()
        self._over_cap()
        self._over_cap()                       # arrives while the click is in flight
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=2))
        sat = cp.holds._saturation()
        self.assertEqual(sat["rejections"] - sat["acknowledged"], 1)

    def test_acknowledgement_never_goes_backwards(self):
        for _ in range(3):
            self._over_cap()
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=3))
        # a stale tab, or a replay
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=1))
        self.assertEqual(cp.holds._saturation()["acknowledged"], 3)

    def test_acknowledging_more_than_happened_is_clamped(self):
        # Otherwise a client number silences FUTURE rejections until they catch up —
        # a governance signal suppressed by an unvalidated input. Same reasoning as
        # validating `pattern` in resolve, and the same answer.
        self._over_cap()
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=10_000))
        self.assertEqual(cp.holds._saturation()["acknowledged"], 1)
        self._over_cap()
        sat = cp.holds._saturation()
        self.assertEqual(sat["rejections"] - sat["acknowledged"], 1)

    def test_negative_acknowledgements_are_floored(self):
        self._over_cap()
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=-5))
        self.assertEqual(cp.holds._saturation()["acknowledged"], 0)

    def test_the_window_moves_to_the_dismissal(self):
        # The count and the stamp beside it must describe the SAME span, or the
        # banner reads "1 request since 14:02" for something that happened at 15:30.
        self._over_cap()
        before = cp.holds._saturation()["since"]
        self.assertEqual(before, cp.holds._STARTED_TS)
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=1))
        after = cp.holds._saturation()["since"]
        self.assertNotEqual(after, cp.holds._STARTED_TS)
        self.assertGreaterEqual(after, before)

    def test_an_acknowledgement_that_changes_nothing_leaves_the_window_alone(self):
        self._over_cap()
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=1))
        stamped = cp.holds._saturation()["since"]
        # idempotent replay
        cp.api_views.api_saturation_ack(cp.api_views.AckRequest(count=1))
        self.assertEqual(cp.holds._saturation()["since"], stamped)


class MergedQueueTests(_CPTestCase):
    """One queue over every surface's builder. Everything else about the tool surface
    splits — its own tables, caps and endpoints — and this is the deliberate exception,
    because
    a partly connected merged view is indistinguishable from an empty one: two streams
    merged in the browser render a silent subset when one drops, and a subset of a
    queue looks exactly like a queue with nothing in it."""

    def test_every_kind_arrives_in_one_list(self):
        _hold("example.com", "hold-1")
        ask = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        _repo_hold()
        cards = cp.holds._pending_payload()["holds"]
        self.assertEqual({c["kind"] for c in cards}, {"egress", "tool", "repo"})
        self.assertIn(ask.approval_id, [c["id"] for c in cards])

    def test_every_card_states_its_kind(self):
        # Stated on every builder rather than defaulted on one, so no surface is the
        # implicit case a reader has to infer from the absence of the others.
        _hold("example.com", "hold-1")
        cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        _repo_hold()
        self.assertTrue(all(c.get("kind") for c in
                            cp.holds._pending_payload()["holds"]))

    def test_the_queue_is_ordered_by_age_across_the_egress_and_tool_surfaces(self):
        # The operator's question is which decision has waited longest, and that does
        # not respect which subsystem raised it. Sorting per surface and concatenating
        # would float a seconds-old ask above a minutes-old hold.
        ask = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts=? WHERE id=?",
                         (time.time() - 300, ask.approval_id))
            conn.commit()
        _hold("example.com", "hold-1")
        cards = cp.holds._pending_payload()["holds"]
        self.assertEqual([c["id"] for c in cards], [ask.approval_id, "hold-1"])

    def test_a_tool_card_carries_what_a_human_needs_and_no_egress_rim(self):
        # No `requests` count — nothing is blocked, so a joiner adds no waiter to
        # report. No `persist_options` — the argument-shaped ladder that would derive
        # them does not exist, so there is nothing an ask could be persisted AS.
        cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        card = cp.holds._pending_payload()["holds"][0]
        for field in ("server", "tool", "args_json", "deadline"):
            self.assertIn(field, card)
        for field in ("requests", "persist_options", "persistable"):
            self.assertNotIn(field, card)

    def test_saturation_is_reported_once_for_every_surface(self):
        # Unsplit: over a cap nothing raises a card on any surface, so a refusal is
        # invisible in the queue, and an operator should not have to read a banner
        # per surface.
        self.assertIn("saturation", cp.holds._pending_payload())


class ApprovalStreamTests(_CPTestCase):
    """Where the SSE tick does its work, which is the part of it that is not about
    the operator at all: one event loop serves every listener in this process, so a
    synchronous payload build here is time not spent answering ``/authorize``."""

    def test_the_payload_is_built_off_the_event_loop(self):
        # Asserted on the THREAD rather than on the presence of `run_in_executor`, because
        # what matters is where the work lands: the build takes `holds._LOCK`, which
        # `_register_tool_ask` holds across a SQLite write that waits out the 5 s busy
        # timeout when another writer has the store. On the loop, that wait is every
        # sandbox's egress decision waiting with it.
        built_on = []

        def record():
            built_on.append(threading.get_ident())
            return {"holds": [], "saturation": {}}

        async def first_tick():
            response = await cp.api_approvals.approvals_stream(_FakeRequest())
            with mock.patch.object(cp.holds, "_pending_payload", record):
                await response.body.__anext__()
            await response.body.aclose()
            return threading.get_ident()

        loop_thread = asyncio.run(first_tick())
        self.assertEqual(len(built_on), 1)
        self.assertNotEqual(built_on[0], loop_thread,
                            "the pending payload was built on the event loop thread")

    def test_a_disconnected_client_ends_the_stream(self):
        # The other half of reading the connection: the generator must stop rather
        # than tick forever for a browser that has gone.
        async def drain():
            response = await cp.api_approvals.approvals_stream(
                _FakeRequest(disconnected=True))
            return [chunk async for chunk in response.body]

        self.assertEqual(asyncio.run(drain()), [])

    def _stuck_ticks(self, n, body, default_threads=None):
        """Await `body(ticks, entered, release)` with `n` stream first-ticks open as
        tasks, every payload build blocked on `release`, and `entered` listing the
        builds begun. `default_threads` shrinks the loop's default executor.

        The builds are released in a `finally` INSIDE the coroutine: released after
        `asyncio.run` instead, a failing run would wait out the executor shutdown, and
        the stream executor's thread would outlive the test."""
        release = threading.Event()
        entered = []

        def stuck():
            entered.append(threading.get_ident())
            release.wait(30)
            return {"holds": [], "saturation": {}}

        async def run():
            if default_threads is not None:
                from concurrent.futures import ThreadPoolExecutor
                asyncio.get_running_loop().set_default_executor(
                    ThreadPoolExecutor(max_workers=default_threads))
            ticks = []
            try:
                for _ in range(n):
                    response = await cp.api_approvals.approvals_stream(_FakeRequest())
                    ticks.append(asyncio.ensure_future(response.body.__anext__()))
                for _ in range(200):
                    if entered:
                        break
                    await asyncio.sleep(0.01)
                await asyncio.sleep(0.05)          # every tick reaches its await
                return await body(ticks, entered, release)
            finally:
                release.set()
                for tick in ticks:
                    tick.cancel()
                await asyncio.gather(*ticks, return_exceptions=True)

        with mock.patch.object(cp.holds, "_pending_payload", stuck):
            return asyncio.run(run())

    def test_ingest_still_runs_while_stream_builds_are_stuck(self):
        # Why ingest could starve: `_STREAM_EXECUTOR`'s comment in api_approvals.py.
        # The default executor is shrunk to 2, which 4 stuck ticks would fill if they
        # still built there.
        audit = os.path.join(_TMP, "stream-executor-egress.jsonl")
        open(audit, "w").close()

        async def drain():
            await asyncio.wait_for(
                cp.ingest._drain_stream(cp.ingest.EGRESS_STREAM), 2)

        async def ingest_runs(ticks, entered, release):
            await drain()
            self.assertFalse(any(t.done() for t in ticks), "a stuck tick finished")
            self.assertEqual(len(entered), 1, "builds began beside the stuck one")
            for tick in ticks:                     # as a disconnect does
                tick.cancel()
            await asyncio.gather(*ticks, return_exceptions=True)
            await drain()

        with mock.patch.object(cp.ingest.EGRESS_STREAM, "path", audit):
            self._stuck_ticks(4, ingest_runs, default_threads=2)
        self.assertNotIn("egress", cp.ingest._drain_failing)

    def test_a_cancelled_tick_never_builds(self):
        # Behind a stuck build, each reconnect's tick waits in the stream executor's
        # queue. Cancelled by the disconnect, it must never run: otherwise every
        # reconnect is a build owed for when the stuck one returns.
        async def cancel_then_release(ticks, entered, release):
            for tick in ticks:
                tick.cancel()
            await asyncio.gather(*ticks, return_exceptions=True)
            release.set()
            # One worker, so the cancelled items are discarded before this runs.
            await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(
                cp.api_approvals._STREAM_EXECUTOR, lambda: None), 5)
            return len(entered)

        self.assertEqual(self._stuck_ticks(5, cancel_then_release), 1)


class ApprovalStreamHeartbeatTests(_CPTestCase):
    """What the stream sends while nothing changes: the page's watchdog turns the lamp
    red on silence, so a quiet tick has to reach the page as an event it can see."""

    def _ticks(self, n, tick_s=None):
        """The first `n` chunks over an unchanging payload, and what each sleep was
        asked for, with no real wait."""
        slept = []

        async def no_wait(seconds):
            slept.append(seconds)

        async def take():
            response = await cp.api_approvals.approvals_stream(_FakeRequest())
            chunks = [await response.body.__anext__() for _ in range(n)]
            await response.body.aclose()
            return chunks

        tick = cp.api_approvals.STREAM_TICK_S if tick_s is None else tick_s
        with mock.patch.object(cp.holds, "_pending_payload",
                               lambda: {"holds": [], "saturation": {}}), \
                mock.patch.object(cp.api_approvals.asyncio, "sleep", no_wait), \
                mock.patch.object(cp.api_approvals, "STREAM_TICK_S", tick):
            return asyncio.run(take()), slept

    def test_the_first_tick_sends_the_payload(self):
        chunks, _ = self._ticks(1)
        self.assertTrue(chunks[0].startswith("event: pending\ndata: {"), chunks[0])

    def test_an_unchanged_tick_sends_a_heartbeat_event_with_a_data_line(self):
        # A comment (`: heartbeat`) never reaches the page, and an event with no data
        # line is not dispatched either: either way the watchdog would hear nothing.
        chunks, _ = self._ticks(3)
        self.assertEqual(chunks[1:], ["event: heartbeat\ndata:\n\n"] * 2)

    def test_the_tick_waits_the_named_interval(self):
        # The page's watchdog threshold is a multiple of this constant (a test in
        # test_control_plane_ui_js.py holds the two equal), so the loop must use it.
        _, slept = self._ticks(3, tick_s=0.25)
        self.assertEqual(slept, [0.25, 0.25])


class ResolveToolAskTests(_CPTestCase):
    """``resolve``, tool side. Dispatched on which table holds the id — the queue is
    merged, so the client sends back only that, and an approval id belongs to exactly
    one table."""

    def _ask(self, **kw):
        return cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                           **kw).approval_id

    def test_an_ask_is_decided_by_its_own_action_set(self):
        ask = self._ask()
        resp = _resolve(ask, "allow")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["kind"], "tool")
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "allowed")

    def test_the_egress_vocabulary_is_refused_on_a_tool_card(self):
        # Per-surface action sets, not a union. `allow_persist` on a tool ask would
        # have to mean "allow this tool forever", which is promoting the rule in the
        # Tools tab and never a rung reached by clicking the same button twice.
        ask = self._ask()
        for action in ("allow_once", "allow_persist", "deny_once", "deny_persist"):
            resp = _resolve(ask, action)
            self.assertEqual(resp.status_code, 400, action)
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "pending")

    def test_the_tool_vocabulary_is_refused_on_an_egress_card(self):
        # All of it, `allow_pinned_lease` included: it ends in the suffix the egress
        # half reads as a lease.
        _hold("example.com", "hold-1")
        for action in cp.api_approvals.TOOL_ACTIONS:
            self.assertEqual(_resolve("hold-1", action).status_code, 400, action)

    def test_a_pattern_on_a_tool_ask_is_refused_not_ignored(self):
        # Nothing on this surface persists, so a pattern is a caller that thinks it is
        # writing standing policy — better told than quietly humoured.
        ask = self._ask()
        resp = _resolve(ask, "allow", pattern="example.com")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "pending")

    def test_deciding_twice_reports_the_current_status(self):
        # Expired and already-decided call for different things from an operator, so
        # the conflict names which it was rather than saying only "not pending".
        ask = self._ask()
        _resolve(ask, "allow")
        resp = _resolve(ask, "deny")
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "allowed")

    def test_resolving_an_ask_wakes_nothing_and_touches_no_egress_state(self):
        # There is no event to set, no group to close and no waiter to release,
        # because nothing is blocked: the agent already holds a pending result and an
        # id to come back with.
        ask = self._ask()
        _resolve(ask, "allow")
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(cp.holds._GROUPS, {})

    def test_a_decision_writes_its_own_audit_row(self):
        # The asymmetry worth asserting: on the egress path the released waiter writes
        # the answer's audit line as it returns, so `resolve` does not. Here there is no
        # waiter, so without this a human would grant capability with nothing in
        # the trail.
        with mock.patch.object(cp.store, "_audit") as audited:
            _resolve(self._ask(), "allow")
        self.assertEqual(audited.call_args[0][0], "allow")
        self.assertEqual(audited.call_args[1]["stage"], "tool-ask")

    def test_an_approval_is_not_executed_by_the_click(self):
        # The gateway runs the call when the agent RESUMES and claims it, which is what
        # keeps an approved side effect from happening with nobody left to receive it.
        ask = self._ask()
        _resolve(ask, "allow")
        self.assertIsNone(cp.holds._get_tool_ask(ask)["claimed_at"])
        self.assertIsNotNone(cp.holds._claim_tool_ask(ask))


def _register(server="mcp-github", request=None, **kw):
    return cp.api_mcp.create_mcp_server(
        cp.api_mcp.ServerCreateRequest(server=server, **kw),
        request if request is not None else _FakeRequest())


def _server_seen(server="mcp-github"):
    """``server`` as an edit says it last saw it: its row as it stands, or nothing for
    a server that is not registered."""
    row = next((s for s in cp.api_mcp.api_mcp_servers() if s["server"] == server), None)
    if row is None:
        return {}
    return {"expected_enabled": row["enabled"],
            "expected_auth_type": row["auth"]["type"],
            "expected_auth_header": row["auth"]["header"],
            "expected_auth_template": row["auth"]["template"],
            "expected_port": row["endpoint"]["port"],
            "expected_path": row["endpoint"]["path"]}


def _edit_request(port=8082, path="/mcp", server="mcp-github", **kw):
    """An edit body from a page showing ``server`` as it stands, the endpoint filled in:
    both are required on an edit."""
    return cp.api_mcp.ServerEditRequest(
        port=port, path=path, **{**_server_seen(server), **kw})


def _enable(server="mcp-github", request=None, **kw):
    """Flip a registered server on, through the endpoint that owns the switch.

    Separate from ``_register`` because a registration cannot arrive pre-enabled, and
    needed by every test whose subject is what a rule DECIDES: a rule on a disabled
    server decides nothing (``policy._decide_tool``), which is the switch working."""
    return cp.api_mcp.edit_mcp_server(
        server, _edit_request(enabled=True, server=server, **kw),
        request if request is not None else _FakeRequest())


def _tool_rule(tool, action="allow", server="mcp-github", request=None):
    return cp.api_mcp.create_mcp_rule(
        cp.api_mcp.ToolRuleCreateRequest(server=server, tool=tool, action=action),
        request if request is not None else _FakeRequest())


def _edit_tool_rule(rule_id, action, request=None, seen=None):
    """An edit from a page showing the rule as it stands, as ``_edit_rule``."""
    with cp.store._connect() as conn:
        row = conn.execute("SELECT server, tool, action FROM tool_rules WHERE id=?",
                           (rule_id,)).fetchone()
    shown = {**(dict(row) if row else {}), **(seen or {})}
    return cp.api_mcp.edit_mcp_rule(
        rule_id, cp.api_mcp.ToolRuleEditRequest(
            action=action, expected_server=shown.get("server"),
            expected_tool=shown.get("tool"), expected_action=shown.get("action")),
        request if request is not None else _FakeRequest())


# Invented token-shaped fixtures: a 24-character run of letters and digits, a
# 40-hex key, and a `ghp_`-shaped token of GitHub's length.
_RUN = "Zq7Wm2Kd9Rt4Lp8Vs3Nb6Hc5"
_ALNUM = "acme0widgets1acme2widget"
_HEX40 = "0123456789abcdef0123456789abcdef01234567"
_GHP = "ghp_" + "acme" * 9


class McpServerRegistrationTests(_CPTestCase):
    """``/api/mcp/servers`` — the half of server configuration the control plane owns.

    The other half is compose, and the split is not negotiable: enumerating or
    starting containers would mean a docker socket on the crown-jewel container. So a
    registration here is a NAME the operator asserts, and everything downstream keys
    on it — the gateway dials it, the secret path is derived from it, and a tool rule
    points at it."""

    def _row(self, server="mcp-github"):
        with cp.store._connect() as conn:
            return conn.execute("SELECT * FROM mcp_servers WHERE server=?",
                                (server,)).fetchone()

    def test_a_registration_is_disabled_and_grants_nothing(self):
        # Both defaults point the same way, and neither is covering for the other: the
        # server is not dialled, and every tool it might expose is denied for want of
        # a rule. A registration that arrived enabled would be one call that both
        # introduces a server and opens it.
        self.assertEqual(_register().status_code, 201)
        row = self._row()
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["auth_type"], "none")
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")

    def test_enabled_cannot_be_set_at_registration(self):
        # Asserts the MODEL stays without the field, the way the egress suite asserts
        # `source` cannot be caller-supplied.
        cp.api_mcp.create_mcp_server(
            cp.api_mcp.ServerCreateRequest(server="mcp-sneaky", enabled=True),
            _FakeRequest())
        self.assertEqual(self._row("mcp-sneaky")["enabled"], 0)

    def test_a_name_that_is_not_dialable_is_refused(self):
        # The name IS the address here — there is no second field to fall back on — so
        # a name no resolver could answer for is a tool surface that never replies.
        for bad in ("mcp github", "-mcp", "mcp-", "mcp/github", "", "x" * 64):
            resp = _register(server=bad)
            self.assertEqual(resp.status_code, 400, bad)

    def test_the_validators_refuse_a_trailing_newline_themselves(self):
        # Asserted on the validators, not through the route, because the route strips
        # first. `inventory.record` does not: it checks the gateway push's keys as
        # sent, so the guarantee has to live here rather than in each caller.
        self.assertIsNotNone(cp.policy._server_name_error("mcp-github\n"))
        self.assertIsNotNone(
            cp.policy._auth_descriptor_error("header", "Authorization\n",
                                             "Bearer {secret}"))

    def test_a_name_is_normalized_rather_than_refused_for_its_case(self):
        # Lowercased on the way in, like an egress pattern, because DNS does not
        # distinguish the two spellings and the charset above only admits one of them.
        # Refusing instead would reject a name that is genuinely dialable.
        self.assertEqual(_register(server=" MCP-GitHub ").status_code, 201)
        self.assertIsNotNone(self._row("mcp-github"))

    def test_a_duplicate_registration_is_a_conflict_not_a_replace(self):
        # A silent replace would overwrite an auth descriptor — a credential swap
        # reported as a registration, with no before in the record.
        _register(auth_type="header", auth_header="Authorization",
                  auth_template="Bearer {secret}")
        resp = _register(auth_type="none")
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(self._row()["auth_type"], "header")

    def test_a_header_descriptor_needs_exactly_one_secret_placeholder(self):
        # None of them is a stored credential; all of them are a request the gateway
        # cannot build. The zero case is the dangerous one, because the upstream
        # answer is a 401 that reads exactly like a policy refusal or a dead token.
        for template in ("Bearer ", "Bearer {secret} {secret}", ""):
            resp = _register(server="mcp-x", auth_type="header",
                             auth_header="Authorization", auth_template=template)
            self.assertEqual(resp.status_code, 400, template)
            self.assertIn("{secret}", json.dumps(resp.body))

    def test_a_header_descriptor_needs_a_header_name(self):
        resp = _register(auth_type="header", auth_template="Bearer {secret}")
        self.assertEqual(resp.status_code, 400)

    def test_an_injectionless_descriptor_takes_no_header_fields(self):
        # Config that says two things at once, so neither is the source of truth: the
        # gateway injects nothing under 'none', and a header sitting in the row would
        # describe behaviour that does not happen.
        resp = _register(auth_type="none", auth_header="Authorization",
                         auth_template="Bearer {secret}")
        self.assertEqual(resp.status_code, 400)

    def test_an_unknown_auth_type_is_refused(self):
        self.assertEqual(_register(auth_type="oauth").status_code, 400)

    def test_the_endpoint_defaults_to_where_servers_were_always_dialled(self):
        self.assertEqual(_register().body["endpoint"], {"port": 8082, "path": "/mcp"})
        self.assertEqual(cp.api_mcp.api_mcp_servers()[0]["endpoint"],
                         {"port": 8082, "path": "/mcp"})

    def test_a_registration_records_its_own_endpoint(self):
        _register(port=3000, path=" /v1/mcp ")
        row = self._row()
        self.assertEqual((row["port"], row["path"]), (3000, "/v1/mcp"))

    def test_an_endpoint_that_could_move_the_host_is_refused(self):
        # The gateway appends the path straight after the checked address, and the
        # credential goes wherever the URL then points. `@` ends the authority there.
        for port, path in ((8082, "@evil.example/mcp"), (8082, "//evil.example"),
                           (8082, "/mcp?x=1"), (8082, "/mcp#x"), (8082, "/%40x"),
                           (8082, "/a\\b"), (8082, "/../mcp"), (8082, "/./mcp"),
                           (8082, "mcp"), (8082, ""), (8082, "/" + "a" * 128),
                           (0, "/mcp"), (65536, "/mcp"), (True, "/mcp"),
                           (None, "/mcp")):
            with self.subTest(port=port, path=path):
                self.assertEqual(
                    _register(server="mcp-x", port=port, path=path).status_code, 400)
        self.assertIsNone(self._row("mcp-x"))

    def test_a_long_bad_path_is_refused_at_once(self):
        # This runs in the one process that also answers /authorize, so a pattern that
        # backtracks on a pasted path stalls every decision. The first one did. The
        # inputs take it seconds, not forever, so a regression fails here rather than
        # hanging the run.
        started = time.monotonic()
        self.assertIsNotNone(
            cp.policy._endpoint_error(8082, "/mcp/streamable-http-transport?" + "a" * 90))
        self.assertIsNotNone(cp.policy._endpoint_error(8082, "/" + "a" * 28 + "!"))
        self.assertLess(time.monotonic() - started, 0.5)

    def test_the_paths_a_server_actually_uses_are_accepted(self):
        for path in ("/", "/mcp", "/mcp/", "/v1/mcp", "/.well-known/mcp", "/a_b~c-d"):
            with self.subTest(path=path):
                self.assertIsNone(cp.policy._endpoint_error(8082, path))

    # A character no header value may hold. A bare CR or LF, or anything past
    # latin-1, makes http.client raise with the built value, secret included, in its
    # message; NUL it sends. Tab and C1 are refused for one rule the message can
    # state; NBSP and the soft hyphen because they pass for a space or nothing.
    _UNSENDABLE = ("\r", "\n", "\x00", "\t", "\x7f", "\x85", "\xa0", "\xad",
                   "\u2028", "\U0001f511", "\ud800")

    def test_a_template_with_an_unsendable_character_is_refused_quoting_nothing(self):
        # MARKER stands for a token pasted beside the placeholder: the refusal must
        # not echo it back. The position counts from 1, so it lands on the character.
        prefix = "Bearer MARKER"
        for ch in self._UNSENDABLE:
            with self.subTest(char=f"U+{ord(ch):04X}"):
                resp = _register(server="mcp-x", auth_type="header",
                                 auth_header="Authorization",
                                 auth_template=f"{prefix}{ch}{{secret}}")
                self.assertEqual(resp.status_code, 400)
                detail = resp.body["detail"]
                self.assertIn("template", detail)
                self.assertIn(f"U+{ord(ch):04X} at character {len(prefix) + 1}",
                              detail)
                self.assertNotIn("MARKER", detail)
                self.assertIsNone(self._row("mcp-x"))

    def test_no_refusal_quotes_the_header_name_or_the_template(self):
        # MARKER stands for a token pasted into the wrong field: one value per refusal
        # that sees the header name or the template, and none of them may echo it
        # back. The template over its ceiling matters most: a pasted JWT meets that
        # check first.
        cases = (("oauth", "X-MARKER", "Bearer MARKER {secret}"),
                 ("none", "X-MARKER", ""),
                 ("none", "", "Bearer MARKER {secret}"),
                 ("header", "X-MARKER_Key", "Bearer {secret}"),
                 ("header", "MARKER-" + "a-" * 29, "Bearer {secret}"),
                 ("header", "X-MARKER" + "0" * 18, "Bearer {secret}"),
                 ("header", "X-MARKER", ""),
                 ("header", "Authorization", "Bearer MARKER " + "x " * 100 + "{secret}"),
                 ("header", "Authorization", "Bearer MARKER\nx"),
                 ("header", "Authorization", f"Bearer MARKER {_RUN} {{secret}}"),
                 ("header", "Authorization", "Bearer MARKER"),
                 ("header", "Authorization", "{secret} MARKER {secret}"))
        for auth_type, header, template in cases:
            with self.subTest(auth_type=auth_type, header=header, template=template):
                resp = _register(server="mcp-x", auth_type=auth_type,
                                 auth_header=header, auth_template=template)
                self.assertEqual(resp.status_code, 400)
                self.assertNotIn("MARKER", resp.body["detail"])

    def test_a_template_holding_a_token_run_is_refused_naming_only_its_place(self):
        # Before the placeholder, after it, and with none: that one proves this
        # refusal fired, not the placeholder count's. Of two runs, the first is named.
        for template, position in ((f"Bearer {_RUN} {{secret}}", 8),
                                   (f"{{secret}} {_RUN}", 10),
                                   (f"Bearer {_RUN}", 8),
                                   (f"Bearer {_RUN} {'b' * 30} {{secret}}", 8)):
            with self.subTest(template=template):
                resp = _register(server="mcp-x", auth_type="header",
                                 auth_header="Authorization", auth_template=template)
                self.assertEqual(resp.status_code, 400)
                detail = resp.body["detail"]
                self.assertIn(f"a run of 24 credential characters at character "
                              f"{position} of the trimmed template", detail)
                self.assertIn("MCP_SECRETS", detail)
                self.assertNotIn(_RUN, detail)
                self.assertIsNone(self._row("mcp-x"))

    def test_each_credential_punctuation_character_continues_a_run(self):
        # The run reaches 24 only if the character in its middle counts.
        for ch in "+/=_-.~":
            with self.subTest(char=ch):
                self.assertEqual(
                    cp.policy._auth_descriptor_error(
                        "header", "Authorization",
                        "a" * 12 + ch + "b" * 11 + " {secret}"),
                    "the template has a run of 24 credential characters at character "
                    "1 of the trimmed template, a credential's shape and not a "
                    "scheme's; the secret goes in the server's file under MCP_SECRETS, "
                    "and the template takes {secret} where it goes")

    def test_a_template_short_of_a_token_run_saves(self):
        # 23 is under the bound; the braces end a run, so 20 either side of the
        # placeholder are two runs; and the alphabet is ASCII, so a latin-1 letter
        # ends a run where `\w` would continue it.
        for template in ("a" * 23 + " {secret}", "Bearer {secret}", "Basic {secret}",
                         "token {secret}", "SharedAccessSignature {secret}",
                         "{secret}", "a" * 20 + "{secret}" + "b" * 20,
                         "a" * 12 + "\u00e9" + "b" * 11 + " {secret}"):
            with self.subTest(template=template):
                self.assertIsNone(cp.policy._auth_descriptor_error(
                    "header", "Authorization", template))

    def test_a_header_name_holding_a_token_run_is_refused_naming_only_its_place(self):
        # At its start, between hyphens, at its end, and the whole name.
        for header, position, length in (("0123456789abcdef" * 2 + "-Key", 1, 32),
                                         (f"X-{_ALNUM}-Key", 3, 24),
                                         (f"X-{_ALNUM}", 3, 24),
                                         (_HEX40, 1, 40)):
            with self.subTest(header=header):
                detail = cp.policy._auth_descriptor_error("header", header,
                                                          "Bearer {secret}")
                self.assertEqual(
                    detail,
                    f"the header name has a run of {length} letters and digits at "
                    f"character {position} of the trimmed name, a credential's shape "
                    f"and not a header name's; the secret goes in the server's file "
                    f"under MCP_SECRETS")

    def test_a_header_name_short_of_a_token_run_saves(self):
        # `-` ends a run in a name: under the template's alphabet
        # Ocp-Apim-Subscription-Key is one run of 25.
        for header in ("a" * 23, "Authorization", "X-Api-Key", "X-Shopify-Access-Token",
                       "Ocp-Apim-Subscription-Key", "a" * 23 + "-" + "b" * 23):
            with self.subTest(header=header):
                self.assertIsNone(cp.policy._auth_descriptor_error(
                    "header", header, "Bearer {secret}"))

    def test_a_header_name_of_the_wrong_shape_is_refused_quoting_nothing(self):
        for ch in ("_", " ", ".", "+", "/", "=", "\r"):
            with self.subTest(char=f"U+{ord(ch):04X}"):
                self.assertEqual(
                    cp.policy._auth_descriptor_error(
                        "header", f"X-MARKER{ch}Key", "Bearer {secret}"),
                    f"the header name has U+{ord(ch):04X} at character 9 of the "
                    f"trimmed name; a header name takes ASCII letters, digits and "
                    f"'-', at most 64 characters")
        # 64 is the bound, so 64 saves and 65 is refused by its length.
        self.assertIsNone(cp.policy._auth_descriptor_error(
            "header", "MARKER" + "-a" * 29, "Bearer {secret}"))
        self.assertEqual(
            cp.policy._auth_descriptor_error("header", "MARKER-" + "a-" * 29,
                                             "Bearer {secret}"),
            "the header name is 65 characters; a header name takes ASCII letters, "
            "digits and '-', at most 64 characters")
        # Both faults: the character is the one reported.
        self.assertIn("U+005F at character 7", cp.policy._auth_descriptor_error(
            "header", "MARKER_" + "a-" * 30, "Bearer {secret}"))

    def test_a_token_pasted_into_either_field_is_neither_stored_nor_audited(self):
        # The `ghp_` name meets the format refusal, by its `_`, before the run check
        # sees it; the hex name meets the run refusal.
        cases = ((_GHP, "Bearer {secret}", "U+005F at character 4"),
                 (_HEX40, "Bearer {secret}", "a run of 40 letters and digits"),
                 ("Authorization", f"Bearer {_GHP} {{secret}}",
                  "a run of 40 credential characters"))
        for header, template, said in cases:
            with self.subTest(header=header, template=template), \
                    mock.patch.object(cp.store, "_audit") as audited:
                resp = _register(auth_type="header", auth_header=header,
                                 auth_template=template)
                self.assertEqual(resp.status_code, 400)
                self.assertIn(said, resp.body["detail"])
                self.assertNotIn(_GHP, resp.body["detail"])
                self.assertNotIn(_HEX40, resp.body["detail"])
                self.assertIsNone(self._row())
                audited.assert_not_called()

    def test_a_printable_latin1_template_still_saves(self):
        # The ceiling is latin-1, not ASCII: http.client encodes a value as latin-1.
        for i, template in enumerate(("Bearer {secret}", "token {secret}",
                                      "Clé {secret}")):
            with self.subTest(template=template):
                resp = _register(server=f"mcp-{i}", auth_type="header",
                                 auth_header="Authorization", auth_template=template)
                self.assertEqual(resp.status_code, 201)
                self.assertEqual(self._row(f"mcp-{i}")["auth_template"], template)

    def test_a_header_name_with_an_unsendable_character_is_refused(self):
        # No new code holds this: _HEADER_CHARS admits only ASCII letters, digits
        # and '-'. Pinned so a widening of it cannot reopen the hole.
        resp = _register(auth_type="header", auth_header="Author\rization",
                         auth_template="Bearer {secret}")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("header name", resp.body["detail"])
        self.assertIsNone(self._row())
        for ch in ("\r", "\n", "\x00", "Ł"):
            with self.subTest(char=f"U+{ord(ch):04X}"):
                self.assertIsNotNone(cp.policy._auth_descriptor_error(
                    "header", f"X-To{ch}ken", "Bearer {secret}"))

    def test_the_validator_refuses_a_template_ending_in_a_newline_itself(self):
        # The route strips the ends; the validator holds the guarantee without that.
        self.assertIsNotNone(cp.policy._auth_descriptor_error(
            "header", "Authorization", "Bearer {secret}\n"))


class McpServerEditTests(_CPTestCase):
    def setUp(self):
        super().setUp()
        _register()

    def test_enabling_and_disabling_reports_both_states(self):
        resp = cp.api_mcp.edit_mcp_server("mcp-github",
                                          _edit_request(enabled=True),
                                          _FakeRequest())
        self.assertTrue(resp.body["changed"])
        self.assertTrue(resp.body["enabled"])
        self.assertFalse(resp.body["previous"]["enabled"])

    def test_asking_for_what_is_already_configured_writes_nothing(self):
        resp = cp.api_mcp.edit_mcp_server("mcp-github",
                                          _edit_request(enabled=False),
                                          _FakeRequest())
        self.assertFalse(resp.body["changed"])

    def test_the_descriptor_travels_with_the_switch(self):
        # One operation for both, because they are one configuration: a server enabled
        # with a descriptor that cannot build a request fails as though policy refused
        # it, and splitting them puts a window either side of the ordering.
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github",
            _edit_request(enabled=True, auth_type="header",
                          auth_header="Authorization",
                          auth_template="Bearer {secret}"),
            _FakeRequest())
        self.assertEqual(resp.body["auth"]["type"], "header")
        self.assertTrue(resp.body["enabled"])

    def test_a_bad_descriptor_is_refused_before_anything_is_enabled(self):
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github",
            _edit_request(enabled=True, auth_type="header",
                          auth_header="Authorization",
                          auth_template="Bearer nothing"),
            _FakeRequest())
        self.assertEqual(resp.status_code, 400)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT enabled FROM mcp_servers WHERE server=?",
                             ("mcp-github",)).fetchone()[0], 0)

    def test_an_unknown_server_is_a_404(self):
        resp = cp.api_mcp.edit_mcp_server("mcp-nope",
                                          _edit_request(enabled=True, server="mcp-nope"),
                                          _FakeRequest())
        self.assertEqual(resp.status_code, 404)

    def test_the_endpoint_moves_and_the_audit_row_has_both(self):
        with mock.patch.object(cp.store, "_audit") as audited:
            resp = cp.api_mcp.edit_mcp_server(
                "mcp-github", _edit_request(enabled=False, port=3000, path="/v1/mcp"),
                _FakeRequest())
        self.assertTrue(resp.body["changed"])
        self.assertEqual(resp.body["endpoint"], {"port": 3000, "path": "/v1/mcp"})
        self.assertEqual(resp.body["previous"]["endpoint"],
                         {"port": 8082, "path": "/mcp"})
        self.assertIn(":8082/mcp -> :3000/v1/mcp", audited.call_args[1]["reason"])

    def test_either_half_of_the_endpoint_alone_is_a_change(self):
        # Everything else as stored, so only that half tells the edit from a no-op.
        for half, stored, said in (
                ({"port": 3000}, (3000, "/mcp"), ":8082/mcp -> :3000/mcp"),
                ({"port": 3000, "path": "/v1/mcp"}, (3000, "/v1/mcp"),
                 ":3000/mcp -> :3000/v1/mcp")):
            with self.subTest(said=said), \
                    mock.patch.object(cp.store, "_audit") as audited:
                resp = cp.api_mcp.edit_mcp_server(
                    "mcp-github", _edit_request(enabled=False, **half), _FakeRequest())
                self.assertTrue(resp.body["changed"])
                row = self._row()
                self.assertEqual((row["port"], row["path"]), stored)
                audited.assert_called_once()
                self.assertEqual(audited.call_args[0], ("edit",))
                self.assertIn(said, audited.call_args[1]["reason"])

    def test_an_edit_without_an_endpoint_is_refused_not_reset(self):
        # The endpoint is required on an edit where auth defaults, so a caller that
        # leaves it out cannot move a server back to 8082 and /mcp without noticing.
        cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=False, port=3000, path="/v1/mcp"),
            _FakeRequest())
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github", cp.api_mcp.ServerEditRequest(enabled=True, **_server_seen()),
            _FakeRequest())
        self.assertEqual(resp.status_code, 400)
        server = cp.api_mcp.api_mcp_servers()[0]
        self.assertEqual(server["endpoint"], {"port": 3000, "path": "/v1/mcp"})
        self.assertFalse(server["enabled"])

    def test_a_bad_endpoint_is_refused_before_anything_is_enabled(self):
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=True, path="@evil.example/mcp"),
            _FakeRequest())
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(cp.api_mcp.api_mcp_servers()[0]["enabled"])

    _HEADER: ClassVar[dict] = {"auth_type": "header", "auth_header": "Authorization"}

    def _row(self):
        with cp.store._connect() as conn:
            return dict(conn.execute("SELECT * FROM mcp_servers WHERE server=?",
                                     ("mcp-github",)).fetchone())

    def _store_bad_template(self, enabled):
        # A row stored before the character check existed: written past the route.
        with cp.store._connect() as conn:
            conn.execute(
                "UPDATE mcp_servers SET enabled=?, auth_type='header', "
                "auth_header='Authorization', auth_template=? WHERE server=?",
                (1 if enabled else 0, "Bearer\t{secret}", "mcp-github"))
            conn.commit()

    def test_a_changed_template_with_a_bad_character_is_refused_even_disabling(self):
        # The edit form's ordinary save on a disabled server sends enabled=false, so
        # the echo exception must not let a CHANGED descriptor through.
        cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=False, auth_template="Bearer {secret}",
                                        **self._HEADER), _FakeRequest())
        before = self._row()
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                resp = cp.api_mcp.edit_mcp_server(
                    "mcp-github",
                    _edit_request(enabled=enabled, auth_template="Bearer\x00{secret}",
                                  **self._HEADER), _FakeRequest())
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(self._row(), before)

    def test_disabling_with_a_stored_bad_template_echoed_still_works(self):
        # The UI's toggle echoes the stored descriptor; refusing it would take away
        # the blunt way back from exactly the server that needs it.
        self._store_bad_template(enabled=True)
        echoed = dict(self._HEADER, auth_template="Bearer\t{secret}")
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=False, **echoed), _FakeRequest())
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.body["changed"])
        self.assertEqual(self._row()["enabled"], 0)
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=True, **echoed), _FakeRequest())
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self._row()["enabled"], 0)

    def test_the_echo_exception_compares_the_whole_descriptor(self):
        # The stored template unchanged but its type or header changed is an edit, not
        # an echo, so it is validated: a comparison of the template alone fails here.
        self._store_bad_template(enabled=False)
        before = self._row()
        for changed in ({"auth_type": "header", "auth_header": "X-Token"},
                        {"auth_type": "none", "auth_header": "Authorization"}):
            with self.subTest(**changed):
                resp = cp.api_mcp.edit_mcp_server(
                    "mcp-github",
                    _edit_request(enabled=False, auth_template="Bearer\t{secret}",
                                  **changed), _FakeRequest())
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(self._row(), before)

    def test_a_token_in_either_field_is_refused_even_disabling(self):
        for enabled in (False, True):
            for header, template in ((_GHP, "Bearer {secret}"),
                                     (_HEX40, "Bearer {secret}"),
                                     ("Authorization", f"Bearer {_GHP} {{secret}}")):
                with self.subTest(enabled=enabled, header=header, template=template), \
                        mock.patch.object(cp.store, "_audit") as audited:
                    before = self._row()
                    resp = cp.api_mcp.edit_mcp_server(
                        "mcp-github",
                        _edit_request(enabled=enabled, auth_type="header",
                                      auth_header=header, auth_template=template),
                        _FakeRequest())
                    self.assertEqual(resp.status_code, 400)
                    self.assertNotIn(_GHP, resp.body["detail"])
                    self.assertNotIn(_HEX40, resp.body["detail"])
                    self.assertEqual(self._row(), before)
                    audited.assert_not_called()

    def test_a_stored_token_can_still_be_disabled_and_is_not_audited(self):
        # Rows stored before the run check: the echo still switches them off, and the
        # audit row records that the fields stayed, not what they hold.
        for header, template in ((_HEX40, "Bearer {secret}"),
                                 ("Authorization", f"Bearer {_GHP} {{secret}}")):
            with self.subTest(header=header, template=template):
                with cp.store._connect() as conn:
                    conn.execute(
                        "UPDATE mcp_servers SET enabled=1, auth_type='header', "
                        "auth_header=?, auth_template=? WHERE server=?",
                        (header, template, "mcp-github"))
                    conn.commit()
                with mock.patch.object(cp.store, "_audit") as audited:
                    resp = cp.api_mcp.edit_mcp_server(
                        "mcp-github",
                        _edit_request(enabled=False, auth_type="header",
                                      auth_header=header, auth_template=template),
                        _FakeRequest())
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(self._row()["enabled"], 0)
                reason = audited.call_args[1]["reason"]
                self.assertIn("(header unchanged, template unchanged)", reason)
                self.assertNotIn(_HEX40, reason)
                self.assertNotIn(_GHP, reason)

    def test_the_audit_says_which_descriptor_field_changed(self):
        # A `none` server stores NULL for both fields and the request sends "", which
        # is no change.
        with mock.patch.object(cp.store, "_audit") as audited:
            resp = cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=True),
                                              _FakeRequest())
        self.assertTrue(resp.body["changed"])
        self.assertIn("(header unchanged, template unchanged)",
                      audited.call_args[1]["reason"])
        cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=False, auth_template="Bearer {secret}",
                                        **self._HEADER), _FakeRequest())
        for edit, said in (
                ({"auth_template": "token {secret}", **self._HEADER},
                 "(header unchanged, template changed)"),
                ({"auth_type": "header", "auth_header": "X-Token",
                  "auth_template": "token {secret}"},
                 "(header changed, template unchanged)"),
                ({"auth_type": "header", "auth_header": "X-Token",
                  "auth_template": "token {secret}", "enabled": True},
                 "(header unchanged, template unchanged)")):
            with self.subTest(said=said), \
                    mock.patch.object(cp.store, "_audit") as audited:
                resp = cp.api_mcp.edit_mcp_server(
                    "mcp-github", _edit_request(**{"enabled": False, **edit}),
                    _FakeRequest())
                self.assertTrue(resp.body["changed"])
                self.assertIn(said, audited.call_args[1]["reason"])

    def test_an_invalid_edit_of_an_unknown_server_is_a_404(self):
        resp = cp.api_mcp.edit_mcp_server(
            "mcp-nope", _edit_request(enabled=True, server="mcp-nope",
                                      auth_template="Bearer\n{secret}",
                                      **self._HEADER), _FakeRequest())
        self.assertEqual(resp.status_code, 404)


class McpServerEnableCapTests(_CPTestCase):
    """No more servers can be enabled than ``inventory.record`` accepts in one push:
    past that it refuses every push, and nothing where the server was enabled says so.
    The bound is rebound to ``CAP`` where the inventory defines it, so these fail if
    the handler keeps a number of its own."""

    CAP = 3

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(cp.inventory, "MAX_SERVERS", self.CAP)
        patch.start()
        self.addCleanup(patch.stop)

    def _servers(self, enabled, disabled=1):
        """Registers ``mcp-0`` and on, the first ``enabled`` of them enabled straight
        in the store, so a test can start past the cap. Returns the names."""
        names = [f"mcp-{n}" for n in range(enabled + disabled)]
        for name in names:
            _register(server=name)
        with cp.store._connect() as conn:
            conn.executemany("UPDATE mcp_servers SET enabled=1 WHERE server=?",
                             [(name,) for name in names[:enabled]])
            conn.commit()
        return names

    def _rows(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT * FROM mcp_servers ORDER BY server")]

    def _enabled(self):
        return [r["server"] for r in self._rows() if r["enabled"]]

    def _edit(self, server, **kw):
        return cp.api_mcp.edit_mcp_server(
            server, _edit_request(server=server, **kw), _FakeRequest())

    def _refused(self, server, count, cap):
        before = self._rows()
        with mock.patch.object(cp.store, "_audit") as audited:
            resp = _enable(server)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body, {
            "ok": False,
            "detail": f"server {server!r} was not enabled: {count} servers are "
                      f"enabled already, and the gateway's inventory holds at most "
                      f"{cap}. Disable another server first."})
        self.assertEqual(self._rows(), before)
        audited.assert_not_called()

    def test_the_server_past_the_cap_is_refused(self):
        self._servers(self.CAP)
        self._refused("mcp-3", 3, 3)

    def test_the_server_that_reaches_the_cap_is_enabled(self):
        names = self._servers(self.CAP - 1)
        self.assertEqual(_enable("mcp-2").status_code, 200)
        self.assertEqual(self._enabled(), names)

    def test_the_65th_server_is_refused(self):
        # The number that ships, where the tests around this one rebind it.
        with mock.patch.object(cp.inventory, "MAX_SERVERS", 64):
            self._servers(63, disabled=2)
            self.assertEqual(_enable("mcp-63").status_code, 200)
            self._refused("mcp-64", 64, 64)

    def test_disabling_one_makes_room_for_the_refused_one(self):
        self._servers(self.CAP)
        self._refused("mcp-3", 3, 3)
        self.assertEqual(self._edit("mcp-0", enabled=False).status_code, 200)
        self.assertEqual(_enable("mcp-3").status_code, 200)
        self.assertEqual(self._enabled(), ["mcp-1", "mcp-2", "mcp-3"])

    def test_at_the_cap_an_edit_that_enables_nothing_is_untouched(self):
        self._servers(self.CAP)
        header = {"auth_type": "header", "auth_header": "Authorization",
                  "auth_template": "Bearer {secret}"}
        for server, edit, changed in (
                ("mcp-0", {"enabled": True, "port": 3000}, True),
                ("mcp-1", {"enabled": True, **header}, True),
                ("mcp-2", {"enabled": True}, False),
                ("mcp-3", {"enabled": False, **header}, True)):
            with self.subTest(server=server):
                resp = self._edit(server, **edit)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.body["changed"], changed)
        self.assertEqual(self._enabled(), ["mcp-0", "mcp-1", "mcp-2"])

    def test_at_the_cap_a_bad_or_stale_enable_keeps_its_own_answer(self):
        self._servers(self.CAP)
        self.assertEqual(_enable("mcp-3", port=0).status_code, 400)
        stale = _enable("mcp-3", expected_port=3000)
        self.assertEqual(stale.status_code, 409)
        self.assertIn("changed since", stale.body["detail"])

    def test_a_store_past_the_cap_can_be_brought_back_under_it(self):
        # A restored backup can hold more than the cap.
        self._servers(self.CAP + 2)
        self._refused("mcp-5", 5, 3)
        self.assertEqual(self._edit("mcp-0", enabled=False).status_code, 200)
        self._refused("mcp-5", 4, 3)

    def test_no_other_enable_lands_between_the_count_and_the_write(self):
        self._servers(self.CAP - 1, disabled=2)
        # Built before the hook opens, so the only count it sees is the handler's.
        req = _edit_request(enabled=True, server="mcp-2")
        with _write_after_the_read(
                "SELECT COUNT(*) FROM mcp_servers",
                "UPDATE mcp_servers SET enabled=1 WHERE server=?",
                ("mcp-3",)) as landed:
            resp = cp.api_mcp.edit_mcp_server("mcp-2", req, _FakeRequest())
        self.assertEqual(landed, [False])
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._enabled(), ["mcp-0", "mcp-1", "mcp-2"])

    def test_a_roster_at_the_cap_fits_the_inventory(self):
        # Why registrations need no cap: a disabled server never reaches the push.
        names = self._servers(0, disabled=self.CAP + 2)
        for name in names[:self.CAP]:
            self.assertEqual(_enable(name).status_code, 200)
        roster = [s["server"] for s in cp.api_tool.tool_roster()]
        self.assertEqual(roster, names[:self.CAP])
        stored, _ = cp.inventory.record(
            {"servers": {name: {"status": "ok", "tools": []} for name in roster}})
        self.assertEqual(sorted(stored), roster)


class McpServerStaleEditTests(_CPTestCase):
    """An edit writes every field of a server, so one made against a state that has
    since moved would put the move back. It carries the state it was made against and is
    refused on a mismatch, and nothing lands between that check and its write."""

    audits = True

    def setUp(self):
        super().setUp()
        _register(auth_type="header", auth_header="Authorization",
                  auth_template="Bearer {secret}")
        _enable(auth_type="header", auth_header="Authorization",
                auth_template="Bearer {secret}")

    #: Another tab's change to each field, as a column and its new value.
    _MOVES: ClassVar[dict] = {
        "enabled": 0, "auth_type": "none", "auth_header": "X-Token",
        "auth_template": "token {secret}", "port": 3000, "path": "/v1/mcp"}

    def _row(self):
        with cp.store._connect() as conn:
            return dict(conn.execute("SELECT * FROM mcp_servers WHERE server=?",
                                     ("mcp-github",)).fetchone())

    def _edits(self):
        with cp.store._connect() as conn:
            return [r["reason"] for r in conn.execute(
                "SELECT reason FROM audit WHERE kind='edit' ORDER BY id")]

    def _set(self, column, value):
        with cp.store._connect() as conn:
            conn.execute(f"UPDATE mcp_servers SET {column}=?",  # noqa: S608
                         (value,))
            conn.commit()

    def _request(self, **kw):
        """The save of a page showing the server as it stands, moving its path."""
        return _edit_request(**{
            "enabled": True, "path": "/new", "auth_type": "header",
            "auth_header": "Authorization", "auth_template": "Bearer {secret}", **kw})

    def _refused(self, req):
        row, edits = self._row(), self._edits()
        resp = cp.api_mcp.edit_mcp_server("mcp-github", req, _FakeRequest())
        self.assertEqual(resp.status_code, 409)
        self.assertFalse(resp.body["ok"])
        self.assertIn("'mcp-github' changed since", resp.body["detail"])
        self.assertEqual(resp.body["current"], cp.api_mcp._server_view(row))
        self.assertEqual(self._row(), row)
        self.assertEqual(self._edits(), edits)

    def test_an_edit_made_before_any_one_field_moved_is_refused(self):
        for column, value in self._MOVES.items():
            with self.subTest(moved=column):
                req, was = self._request(), self._row()[column]
                self._set(column, value)
                self._refused(req)
                self._set(column, was)

    def test_an_edit_that_does_not_say_what_it_saw_is_refused(self):
        self._refused(cp.api_mcp.ServerEditRequest(enabled=True, port=8082, path="/new"))
        # Disabled, so an absent `expected_enabled` read as false would match.
        self._set("enabled", 0)
        for field in ("enabled", "auth_type", "auth_header", "auth_template", "port",
                      "path"):
            with self.subTest(absent=field):
                req = self._request()
                delattr(req, f"expected_{field}")
                self._refused(req)

    def test_every_expected_field_is_required(self):
        # pydantic answers an absent one with a 422 only while it has no default.
        model = cp.api_mcp.ServerEditRequest
        for column in self._MOVES:
            with self.subTest(field=column):
                self.assertIn(f"expected_{column}", model.__annotations__)
                self.assertFalse(hasattr(model, f"expected_{column}"))

    def test_a_target_equal_to_the_other_tabs_change_is_still_stale(self):
        req = self._request(path="/mcp", port=3000)
        self._set("port", 3000)
        self._refused(req)

    def test_null_and_empty_descriptor_fields_are_one_value(self):
        # A `none` server stores NULL for both; a caller may say either.
        for stored, sent in ((None, ""), ("", None)):
            with self.subTest(stored=stored, sent=sent):
                self._set("auth_type", "none")
                self._set("auth_header", stored)
                self._set("auth_template", stored)
                self._set("path", "/mcp")
                resp = cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(
                    enabled=True, path="/new", expected_auth_header=sent,
                    expected_auth_template=sent), _FakeRequest())
                self.assertEqual(resp.status_code, 200)

    def test_nothing_lands_between_the_check_and_the_write(self):
        for name, statement in (
                ("disable", "UPDATE mcp_servers SET enabled=0"),
                ("port", "UPDATE mcp_servers SET port=3000"),
                ("revoke", "DELETE FROM mcp_servers")):
            with self.subTest(other=name):
                self._set("path", "/mcp")
                # Built before the hook opens: its read starts as the handler's does.
                req, before = self._request(), self._row()
                with _write_after_the_read("SELECT server, enabled",
                                           statement) as landed:
                    resp = cp.api_mcp.edit_mcp_server("mcp-github", req, _FakeRequest())
                self.assertEqual(landed, [False])
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(self._row(), {**before, "path": "/new"})
                self.assertIn("enabled True -> True", self._edits()[-1])
                self.assertIn("endpoint :8082/mcp -> :8082/new", self._edits()[-1])

    def test_a_revoke_right_after_the_commit_leaves_the_answer_whole(self):
        # The state the edit answers and audits is read before its commit: read after,
        # this revoke would leave no row to describe.
        real_connect, opened, revoked = cp.store._connect, [], []

        class RevokedAtTheCommit(_WritesAfterTheRead):
            def commit(self):
                self._conn.commit()
                with real_connect() as other:
                    revoked.append(other.execute("DELETE FROM mcp_servers").rowcount)

        def connect():
            # The handler's own connection alone, which its audit row shares.
            opened.append(real_connect())
            return (RevokedAtTheCommit(opened[0], "no statement", "", (), [])
                    if len(opened) == 1 else opened[-1])

        req = self._request()
        with mock.patch.object(cp.store, "_connect", connect):
            resp = cp.api_mcp.edit_mcp_server("mcp-github", req, _FakeRequest())
        self.assertEqual(revoked, [1])
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["endpoint"], {"port": 8082, "path": "/new"})
        self.assertIn("endpoint :8082/mcp -> :8082/new", self._edits()[-1])


class McpServerRevokeTests(_CPTestCase):
    audits = True

    def setUp(self):
        super().setUp()
        _register()

    def _revokes(self):
        with cp.store._connect() as conn:
            return [r["reason"] for r in conn.execute(
                "SELECT reason FROM audit WHERE kind='revoke' ORDER BY id")]

    def test_a_registration_with_no_rules_is_removed(self):
        self.assertEqual(cp.api_mcp.revoke_mcp_server("mcp-github",
                                                      _FakeRequest()).status_code, 200)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM mcp_servers").fetchone()[0], 0)

    def test_standing_policy_is_never_deleted_as_a_side_effect(self):
        # A cascade behind one POST would remove decisions the operator cannot see
        # from the button they pressed, and nothing here has an undo. Removal is the
        # safe DIRECTION — an unconfigured tool is denied — but safe is not visible,
        # and visibility is this surface's entire job.
        _tool_rule("get_me")
        resp = cp.api_mcp.revoke_mcp_server("mcp-github", _FakeRequest())
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["tool_rules"], 1)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM tool_rules").fetchone()[0], 1)

    def test_an_unknown_server_is_a_404(self):
        self.assertEqual(cp.api_mcp.revoke_mcp_server("mcp-nope",
                                                      _FakeRequest()).status_code, 404)

    def test_a_rule_cannot_land_between_the_count_and_the_delete(self):
        with _write_after_the_read(
                "SELECT COUNT(*) FROM tool_rules WHERE server=?",
                "INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES (?, 'get_me', 'allow', 'operator', 0)",
                ("mcp-github",)) as landed:
            resp = cp.api_mcp.revoke_mcp_server("mcp-github", _FakeRequest())
        self.assertEqual(resp.status_code, 200)
        with cp.store._connect() as conn:
            stray = conn.execute(
                "SELECT COUNT(*) FROM tool_rules WHERE server NOT IN "
                "(SELECT server FROM mcp_servers)").fetchone()[0]
        self.assertEqual(stray, 0)
        self.assertEqual(landed, [False])

    def test_a_second_revoke_cannot_land_between_the_read_and_the_delete(self):
        with _write_after_the_read(
                "SELECT server, enabled FROM mcp_servers WHERE server=?",
                "DELETE FROM mcp_servers WHERE server=?",
                ("mcp-github",)) as landed:
            resp = cp.api_mcp.revoke_mcp_server("mcp-github", _FakeRequest())
        # The injected delete writes no audit row, so `landed` is what proves the lock
        # was held before the first read rather than taken after it.
        self.assertEqual(landed, [False])
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(self._revokes()), 1)

    def test_a_second_revoke_after_the_first_is_a_404_with_no_second_audit(self):
        self.assertEqual(cp.api_mcp.revoke_mcp_server("mcp-github",
                                                      _FakeRequest()).status_code, 200)
        self.assertEqual(cp.api_mcp.revoke_mcp_server("mcp-github",
                                                      _FakeRequest()).status_code, 404)
        self.assertEqual(len(self._revokes()), 1)


class McpToolRuleTests(_CPTestCase):
    """``/api/mcp/rules`` — stating what a server's tools may do, before anything asks.

    Configuration first, which is the mirror image of the egress surface: there, rules
    accumulate from approvals and direct creation was the retrofit. Here there is
    nothing to accumulate from — an unconfigured tool is denied outright — so this
    endpoint is the primary path rather than the missing verb."""

    def setUp(self):
        super().setUp()
        _register()
        # Enabled, because what a rule DECIDES is what most of these tests assert and
        # a disabled server's rules decide nothing. Registration is the other half and
        # is deliberately not enough on its own.
        _enable()

    def test_a_rule_decides_immediately(self):
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")
        self.assertEqual(_tool_rule("get_me", "allow").status_code, 201)
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")

    def test_a_rule_on_a_disabled_server_decides_nothing(self):
        # Standing policy survives the switch — the rule is still there, still listed,
        # still what the server's tools may do WHEN it is on — and it grants nothing
        # while it is off. That is the difference between disabling a server and
        # revoking its rules, and both verbs exist because both are wanted.
        _tool_rule("get_me", "allow")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")
        self.assertEqual([r["tool"] for r in cp.api_mcp.api_mcp_rules()], ["get_me"])

    def test_a_rule_for_an_unregistered_server_is_refused(self):
        # The tool-surface twin of the unknown-client-class refusal: the row would
        # insert cleanly, list cleanly and decide nothing, while reading as policy in
        # force in the one view built to show what is in force.
        resp = _tool_rule("get_me", server="mcp-nobody")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("register it", json.dumps(resp.body))

    def test_an_explicit_deny_is_worth_writing(self):
        # It changes nothing for the gateway and everything for the operator: this is
        # what distinguishes "reviewed and refused" from "never looked at", which is
        # the distinction that makes materialising discovered rows unnecessary.
        _tool_rule("delete_file", "deny")
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT action FROM tool_rules WHERE tool=?",
                             ("delete_file",)).fetchone()[0], "deny")

    def test_an_ask_rule_is_storable_before_any_registry_exists(self):
        # `ask` has no approvals table behind it yet. Storing one is still correct —
        # policy is configuration — and the gateway is what will act on it.
        self.assertEqual(_tool_rule("create_pull_request", "ask").status_code, 201)
        self.assertEqual(
            cp.policy._decide_tool("mcp-github", "create_pull_request")[0], "ask")

    def test_the_action_vocabulary_is_the_tool_one(self):
        # 'block' and 'hold' are the EGRESS words. Accepting one here would store an
        # action `_decide_tool` does not recognize, which it fails closed on — a rule
        # that reads as policy and denies whatever it says.
        for bad in ("block", "hold", "", "permit"):
            self.assertEqual(_tool_rule("get_me", bad).status_code, 400, bad)

    def test_the_action_is_normalized_but_the_tool_name_is_not(self):
        # Two different answers in one request, and both are deliberate. An action is
        # a fixed vocabulary, so case and padding are noise. A tool name is the
        # server's own identifier, compared byte-for-byte by ``_decide_tool``, so
        # folding its case here would store a rule for a tool that does not exist.
        self.assertEqual(_tool_rule("getMe", " ALLOW ").status_code, 201)
        self.assertEqual(cp.policy._decide_tool("mcp-github", "getMe")[0], "allow")
        self.assertEqual(cp.policy._decide_tool("mcp-github", "getme")[0], "deny")

    def test_a_tool_name_outside_the_charset_is_refused(self):
        for bad in ("get me", "get\nme", "x" * 129, "", "tool$"):
            self.assertEqual(_tool_rule(bad).status_code, 400, bad)

    def test_the_validator_refuses_a_trailing_newline_itself(self):
        # On the validator, because the route strips the name before it gets here.
        self.assertIsNotNone(cp.policy._tool_rule_error("getMe\n", "allow"))

    def test_a_conflicting_action_is_a_conflict_and_the_same_one_is_a_non_write(self):
        _tool_rule("get_me", "allow")
        clash = _tool_rule("get_me", "deny")
        self.assertEqual(clash.status_code, 409)
        self.assertEqual(clash.body["conflict"]["action"], "allow")
        again = _tool_rule("get_me", "allow")
        self.assertTrue(again.body["already_present"])
        self.assertFalse(again.body["created"])

    def test_the_source_is_server_set(self):
        cp.api_mcp.create_mcp_rule(
            cp.api_mcp.ToolRuleCreateRequest(server="mcp-github", tool="get_me",
                                             action="allow", source="seed"),
            _FakeRequest())
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT source FROM tool_rules").fetchone()[0],
                "operator")

    def test_promoting_a_tool_is_one_operation(self):
        # deny -> ask -> allow is the workflow this endpoint exists for, and each step
        # keeps the rule's identity, so there is no window where the tool is
        # unconfigured and no second row in the record.
        rule_id = _tool_rule("issue_write", "deny").body["id"]
        for action in ("ask", "allow"):
            resp = _edit_tool_rule(rule_id, action)
            self.assertTrue(resp.body["changed"])
            self.assertEqual(
                cp.policy._decide_tool("mcp-github", "issue_write")[0], action)

    def test_an_edit_to_the_same_action_writes_nothing(self):
        rule_id = _tool_rule("get_me", "allow").body["id"]
        resp = _edit_tool_rule(rule_id, "allow")
        self.assertFalse(resp.body["changed"])

    def test_an_edit_validates_the_action_and_the_rule_id(self):
        rule_id = _tool_rule("get_me", "allow").body["id"]
        self.assertEqual(_edit_tool_rule(rule_id, "block").status_code, 400)
        self.assertEqual(_edit_tool_rule(9999, "allow").status_code, 404)

    def test_an_edit_to_an_id_sqlite_cannot_hold_is_a_404(self):
        _tool_rule("get_me", "deny")
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(rule_id=bad):
                resp = cp.api_mcp.edit_mcp_rule(
                    bad, cp.api_mcp.ToolRuleEditRequest(
                        action="allow", expected_server=None, expected_tool=None,
                        expected_action=None),
                    _FakeRequest())
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown rule"})
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")

    def test_an_edit_from_a_stale_table_is_refused(self):
        # Another tab moved the tool to deny; this one, still showing allow, asks.
        # Without the expectation the ask would undo the deny unseen.
        rule_id = _tool_rule("get_me", "allow").body["id"]
        _edit_tool_rule(rule_id, "deny")
        resp = _edit_tool_rule(rule_id, "ask", seen={"action": "allow"})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["current"]["action"], "deny")
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")

    def test_a_write_landing_after_the_check_is_not_overwritten(self):
        # Another tab's write commits between the check and this one; injected at the
        # validation call that runs between them. No route changes a rule's server
        # or tool, so those two are backstops.
        real = cp.api_mcp.policy._tool_rule_error

        def stored():
            with cp.store._connect() as conn:
                return [dict(r) for r in conn.execute("SELECT * FROM tool_rules")]

        for change in (("action", "deny"), ("server", "mcp-other"),
                       ("tool", "delete_repo"), None):
            with self.subTest(other=change or "revoked"):
                with cp.store._connect() as conn:
                    conn.execute("DELETE FROM tool_rules")
                rule_id = _tool_rule("get_me", "ask").body["id"]
                left = []

                def other_tab(tool, action, change=change, rid=rule_id, left=left):
                    with cp.store._connect() as conn:
                        if change is None:
                            conn.execute("DELETE FROM tool_rules WHERE id=?", (rid,))
                        else:
                            conn.execute(
                                f"UPDATE tool_rules SET {change[0]}=? WHERE id=?",  # noqa: S608 (fixed names)
                                (change[1], rid))
                    left.extend(stored())
                    return real(tool, action)

                with mock.patch.object(cp.api_mcp.policy, "_tool_rule_error",
                                       side_effect=other_tab):
                    resp = _edit_tool_rule(rule_id, "allow")
                if change is None:
                    self.assertEqual(resp.status_code, 404)
                    self.assertEqual(resp.body,
                                     {"ok": False, "detail": "unknown rule"})
                else:
                    self.assertEqual(resp.status_code, 409)
                    self.assertEqual(resp.body["current"], {
                        "id": rule_id, "server": "mcp-github", "tool": "get_me",
                        "action": "ask", change[0]: change[1]})
                self.assertEqual(stored(), left)

    def test_the_server_is_part_of_what_the_edit_expects(self):
        # The same tool and action on another server, under the id the page showed:
        # only the server tells the two rules apart.
        _register(server="mcp-other")
        _enable(server="mcp-other")
        rule_id = _tool_rule("get_me", "ask", server="mcp-other").body["id"]
        resp = _edit_tool_rule(rule_id, "allow", seen={"server": "mcp-github"})
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(cp.policy._decide_tool("mcp-other", "get_me")[0], "ask")

    def test_an_edit_landing_on_a_different_tool_under_the_same_id_is_refused(self):
        # The finding's case with the id reused by hand, as on the egress side: the
        # page shows get_me, the id now holds delete_repo, and "allow" would allow it.
        # Both ask, so only the tool name tells them apart.
        rule_id = _tool_rule("get_me", "ask").body["id"]
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM tool_rules WHERE id=?", (rule_id,))
            conn.execute("INSERT INTO tool_rules(id, server, tool, action, source, "
                         "created_at) VALUES (?, 'mcp-github', 'delete_repo', 'ask', "
                         "'operator', 0)", (rule_id,))
        resp = _edit_tool_rule(rule_id, "allow", seen={"tool": "get_me"})
        self.assertEqual(resp.status_code, 409)
        self.assertIn("delete_repo", resp.body["detail"])
        self.assertEqual(cp.policy._decide_tool("mcp-github", "delete_repo")[0],
                         "ask")

    def test_a_stale_edit_does_not_land_on_the_rule_created_after_a_revoke(self):
        # Tab A shows get_me; tab B revokes it and denies delete_repo. Had the new rule
        # taken get_me's freed id, tab A's "allow" would have allowed delete_repo.
        stale = _tool_rule("get_me", "ask").body["id"]
        cp.api_mcp.revoke_mcp_rule(stale, _FakeRequest())
        fresh = _tool_rule("delete_repo", "deny").body["id"]
        self.assertNotEqual(fresh, stale)
        resp = _edit_tool_rule(stale, "allow", seen={
            "server": "mcp-github", "tool": "get_me", "action": "ask"})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(cp.policy._decide_tool("mcp-github", "delete_repo")[0],
                         "deny")

    def test_revoking_returns_the_tool_to_denied_not_to_held(self):
        # The one place this differs from revoking an egress rule, where the host
        # reverts to being HELD for approval. Here it reverts to the default deny, so
        # a revoke can only ever narrow.
        rule_id = _tool_rule("get_me", "allow").body["id"]
        self.assertEqual(
            cp.api_mcp.revoke_mcp_rule(rule_id, _FakeRequest()).status_code, 200)
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "deny")

    def test_the_view_groups_by_server_then_widest_first(self):
        _register(server="mcp-other")
        _tool_rule("b_deny", "deny", server="mcp-other")
        _tool_rule("a_ask", "ask", server="mcp-other")
        _tool_rule("z_allow", "allow")
        _tool_rule("a_deny", "deny")
        served = [(r["server"], r["action"]) for r in cp.api_mcp.api_mcp_rules()]
        self.assertEqual(served, [("mcp-github", "allow"), ("mcp-github", "deny"),
                                  ("mcp-other", "ask"), ("mcp-other", "deny")])

    def test_the_server_view_counts_the_rules(self):
        # What makes the list actionable: a server with no rules has a fully denied
        # surface rather than a broken one, and only the count says which.
        _tool_rule("get_me", "allow")
        _tool_rule("get_teams", "ask")
        served = {s["server"]: s["tool_rules"] for s in cp.api_mcp.api_mcp_servers()}
        self.assertEqual(served, {"mcp-github": 2})

    def test_a_revoke_cannot_land_between_the_existence_check_and_the_insert(self):
        with _write_after_the_read(
                "SELECT 1 FROM mcp_servers WHERE server=?",
                "DELETE FROM mcp_servers WHERE server=?",
                ("mcp-github",)) as landed:
            resp = _tool_rule("get_me", "allow")
        self.assertEqual(resp.status_code, 201)
        with cp.store._connect() as conn:
            registered = conn.execute(
                "SELECT COUNT(*) FROM mcp_servers WHERE server=?",
                ("mcp-github",)).fetchone()[0]
        self.assertEqual(registered, 1)
        self.assertEqual(landed, [False])

    def test_a_concurrent_create_cannot_land_between_the_check_and_the_insert(self):
        with _write_after_the_read(
                "SELECT id, action, run_first FROM tool_rules WHERE server=? AND tool=?",
                "INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES (?, ?, 'allow', 'operator', 0)",
                ("mcp-github", "get_me")) as landed:
            resp = _tool_rule("get_me", "allow")
        self.assertEqual(resp.status_code, 201)
        with cp.store._connect() as conn:
            rows = conn.execute(
                "SELECT COUNT(*) FROM tool_rules WHERE server=? AND tool=?",
                ("mcp-github", "get_me")).fetchone()[0]
        self.assertEqual(rows, 1)
        self.assertEqual(landed, [False])


class McpToolRuleRevokeTests(_CPTestCase):
    """Revoking a tool rule names, in its audit and its answer, the row it deleted."""

    audits = True

    def setUp(self):
        super().setUp()
        _register()
        _enable()
        self.rule_id = _tool_rule("get_me", "allow").body["id"]

    def _revoke_with_an_edit_after_the_read(self):
        """Revoke, with another writer's allow-to-deny edit tried right after the
        revoke's own SELECT. Returns the response and whether the edit landed, or
        None if the hook never fired."""
        with _write_after_the_read(
                "SELECT server, tool, action FROM tool_rules",
                "UPDATE tool_rules SET action='deny' WHERE id=?",
                (self.rule_id,)) as landed:
            resp = cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest())
        return resp, (landed[0] if landed else None)

    def test_the_audit_names_the_action_of_the_row_deleted(self):
        resp, landed = self._revoke_with_an_edit_after_the_read()
        deleted = "deny" if landed else "allow"
        self.assertEqual(resp.status_code, 200)
        with cp.store._connect() as conn:
            reason = conn.execute("SELECT reason FROM audit WHERE kind='revoke' "
                                  "ORDER BY id DESC LIMIT 1").fetchone()["reason"]
        self.assertIn(f"was {deleted},", reason)
        self.assertEqual(resp.body["action"], deleted)
        # And it was the lock that kept them in step, not the hook missing its moment.
        self.assertIsNotNone(landed, "the hook never saw the revoke's SELECT")
        self.assertFalse(landed, "the edit landed between the read and the delete")

    def test_revoking_an_unknown_rule_is_a_404(self):
        resp = cp.api_mcp.revoke_mcp_rule(self.rule_id + 1, _FakeRequest())
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")

    def test_revoking_an_id_sqlite_cannot_hold_is_a_404(self):
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(rule_id=bad):
                resp = cp.api_mcp.revoke_mcp_rule(bad, _FakeRequest())
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown rule"})
                self.assertEqual(
                    cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")


#: Invented keys in the shapes a credential takes: 40 hex, a UUID, 24 letters and
#: digits. The export must never carry one, whichever field it was pasted into.
_HEX_KEY = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
_UUID_KEY = "5a1f3c2e-9b7d-4e0f-8a6c-1d2b3e4f5a6b"
_ALNUM_KEY = "Q7xK2mP9vR4tL8nW3hJ6cB1z"
_TOKEN_KEY = "ghp_" + "f" * 36
_PIN_DIGEST = "5c" * 32
_BAD_DIGEST = "bad-" + _HEX_KEY
_PIN_APPROVAL = "appr-export-secret-id"
_PIN_GRANTER = "operator-export-granter-agent"
_PIN_SBX = "fedcba9876543210fedcba9876543210"


class PolicyExportShapeTests(unittest.TestCase):
    """What the export withholds, field by field: each pattern alone, at its bounds,
    and against the keys a token-shaped value takes."""

    def _check(self, pattern, kept, withheld):
        for value in kept:
            with self.subTest(kept=value):
                self.assertEqual(cp.api_export._withheld(value, pattern), (value, False))
        for value in withheld:
            with self.subTest(withheld=value):
                self.assertEqual(cp.api_export._withheld(value, pattern), (None, True))

    def test_a_null_is_exported_as_null_and_not_flagged(self):
        for pattern in (cp.api_export._EXPORT_TEMPLATE_RE,
                        cp.api_export._EXPORT_HEADER_RE,
                        cp.api_export._EXPORT_PATH_RE, cp.inventory._DIGEST_RE):
            self.assertEqual(cp.api_export._withheld(None, pattern), (None, False))

    def test_template(self):
        self._check(
            cp.api_export._EXPORT_TEMPLATE_RE,
            kept=["{secret}", "Bearer {secret}", "Basic {secret}",
                  "SharedAccessSignature {secret}", "Zoho-oauthtoken {secret}",
                  "Klaviyo-API-Key {secret}",
                  # The bound, 23, with a '-' in it, so a scheme word of letters
                  # alone fails here as well as at the named schemes.
                  "Shared-AccessSignatures {secret}"],
            withheld=["{secret}" + _ALNUM_KEY, "Bearer {secret}" + _ALNUM_KEY,
                      "{secret} " + _ALNUM_KEY, "Bearer {secret}x",
                      _ALNUM_KEY + " {secret}", _HEX_KEY + " {secret}",
                      "Bearer Token {secret}", "Bearer2 {secret}", "Bear_er {secret}",
                      # 24, one past the bound.
                      "Shared-AccessSignaturesX {secret}",
                      "Bearer  {secret}", " {secret}", "Bearer", "", "{SECRET}"])

    def test_header_name(self):
        self._check(
            cp.api_export._EXPORT_HEADER_RE,
            kept=["Authorization", "X-API-Key", "PRIVATE-TOKEN", "X-Goog-Api-Key",
                  "Ocp-Apim-Subscription-Key",
                  # A word of 16, alone and joined.
                  "Abcdefghijklmnop", "X-Abcdefghijklmnop"],
            withheld=[_HEX_KEY, _UUID_KEY, _ALNUM_KEY,
                      # 17 letters in a row, alone and as a later word.
                      "Abcdefghijklmnopq", "X-Abcdefghijklmnopq",
                      "X-Api-Key-2", "-X-Key", "X-Key-", "X--Key", "X Key", "X_Key",
                      ""])

    def test_path(self):
        self._check(
            cp.api_export._EXPORT_PATH_RE,
            kept=["/", "/mcp", "/v1/mcp", "/api/mcp/", "/v999/mcp", "/mcp/v1",
                  "/a_b.c-d/mcp", "/Abcdefghijklmnop", "/x-Abcdefghijklmnop/mcp"],
            withheld=["/" + _HEX_KEY + "/mcp", "/mcp/" + _UUID_KEY,
                      "/" + _ALNUM_KEY, "/v1000/mcp", "/Abcdefghijklmnopq",
                      # A number is a version only after `v`.
                      "/1/mcp", "/x1/mcp",
                      "/x-Abcdefghijklmnopq", "/2025-06-18/mcp", "/mcp2",
                      "mcp", "", "//mcp", "/mcp//", "/a--b", "/a-_b", "/-a", "/a-",
                      "/a~b"])

    def test_pin_value(self):
        kept = [
            True, False, 0, 42, -7, 10**23 - 1, -(10**23 - 1), "",
            "a" * 23, "9" * 23, "a" * 23 + "://x",
            "acme/widgets", "/workspace/src/app.py", "https://acme.dev/x",
            "https://acme.dev:8443/x", "acme/widgets#42", "my_branch",
            "getUserPreferences", "2025-06-18", "#general", "ops@acme.dev",
            ".github/workflows/ci.yml", "../lib", "~/x", "src/", "/", "./x",
            "@acme", "v1.2.3", "v999",
        ]
        withheld = [
            10**23, -(10**23), "a" * 24, "9" * 24, "a" * 24 + "://x",
            "v1000", _HEX_KEY, _UUID_KEY, _TOKEN_KEY, _ALNUM_KEY,
            "user123", "has space", "a--b", "a//b", "a-", "a:", "café",
            "../../lib", "-1", "https://", None, 1.5, b"acme",
        ]
        for value in kept:
            with self.subTest(kept=value):
                self.assertEqual(cp.api_export._export_pin_value(value), (value, False))
        for value in withheld:
            with self.subTest(withheld=value):
                self.assertEqual(cp.api_export._export_pin_value(value), (None, True))

    def test_pin_field_name(self):
        def row_for(field):
            return {"server": "mcp-github", "tool": "get_me",
                    "pins_json": json.dumps({field: "acme/widgets"}),
                    "schema_digest": _PIN_DIGEST, "created_at": 1767225710.0}
        for field in ("a" * 23, "very_long_snake_case_field_name_over_24", "sha256", "repo"):
            with self.subTest(kept=field):
                out = cp.api_export._export_pin(row_for(field))
                self.assertFalse(out["pins_withheld"])
                self.assertEqual(out["pins"], [{"field": field, "value": "acme/widgets",
                                                "withheld": False}])
        for field in ("a" * 24, _TOKEN_KEY, _ALNUM_KEY):
            with self.subTest(withheld=field):
                out = cp.api_export._export_pin(row_for(field))
                self.assertTrue(out["pins_withheld"])
                self.assertIsNone(out["pins"])
        # Multi-field pin with one normal key and one token-shaped key: whole pin withheld.
        multi = {"server": "mcp-github", "tool": "get_me",
                 "pins_json": json.dumps({"repo": "acme/widgets", _TOKEN_KEY: "x"}),
                 "schema_digest": _PIN_DIGEST, "created_at": 1767225710.0}
        out = cp.api_export._export_pin(multi)
        self.assertTrue(out["pins_withheld"])
        self.assertIsNone(out["pins"])

    def test_invalid_pins_json_rejected_by_parse_pins_is_withheld(self):
        for raw in ('{"bad-field": "x"}', '{"repo": null}', '{"repo": 1.5}',
                    "[1]", "{}", "not-json"):
            with self.subTest(raw=raw):
                out = cp.api_export._export_pin({
                    "server": "mcp-github", "tool": "get_me",
                    "pins_json": raw, "schema_digest": _PIN_DIGEST,
                    "created_at": 1767225710.0,
                })
                self.assertTrue(out["pins_withheld"])
                self.assertIsNone(out["pins"])

    def test_deeply_nested_pins_json_is_withheld(self):
        for raw in ("[" * 200000, b"[" * 200000):
            with self.subTest(kind=type(raw).__name__):
                out = cp.api_export._export_pin({
                    "server": "mcp-github", "tool": "get_me",
                    "pins_json": raw, "schema_digest": _PIN_DIGEST,
                    "created_at": 1767225710.0,
                })
                self.assertTrue(out["pins_withheld"])
                self.assertIsNone(out["pins"])

    def test_as_stored(self):
        for value in (None, "", "mcp-github", "café", 0, 2**63 - 1, -(2**63),
                      1.5, 0.0):
            with self.subTest(kept=value):
                self.assertEqual(cp.api_export._as_stored(value), (value, False))
        for value in (b"bytes", b"", float("inf"), float("-inf")):
            with self.subTest(withheld=value):
                self.assertEqual(cp.api_export._as_stored(value), (None, True))

    def test_export_bytes_refuses_non_finite_float(self):
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cp.api_export._export_bytes({"created_at": value})


class PolicyExportTests(_CPTestCase):
    """``GET /api/policy/export``: the file, byte for byte, from rows written by SQL
    as a store could hold them (registrations, tool rules, permanent pins, and
    standing egress and repo rules)."""

    #: (server, enabled, auth_type, auth_header, auth_template, port, path,
    #: created_at), inserted and created out of name order, so neither the insert nor
    #: the creation time sorts them. Three each carry one token-shaped field.
    SERVERS: ClassVar[list] = [
        ("mcp-tailtoken", 1, "header", "Authorization", "{secret}" + _ALNUM_KEY,
         8082, "/api/mcp/", 1767225600.0),
        ("mcp-github", 0, "none", None, None, 8082, "/mcp", 1767225601.5),
        ("mcp-hexpath", 0, "header", "X-API-Key", "{secret}", 3000,
         "/" + _HEX_KEY + "/mcp", 1767225603.0),
        ("mcp-azure", 1, "header", "Authorization", "SharedAccessSignature {secret}",
         8082, "/mcp", 1767225604.0),
        ("mcp-hexheader", 1, "header", _HEX_KEY, "{secret}", 8082, "/v1/mcp",
         1767225602.0),
    ]
    #: (server, tool, action, source, created_at, run_first), inserted out of order.
    #: By tool, not allow-ask-deny as `/api/mcp/rules` sorts them. A `run_first` of 2,
    #: which no write makes, is exported as false, as policy reads it.
    RULES: ClassVar[list] = [
        ("mcp-github", "list_commits", "deny", "operator", 1767225700.0, 0),
        ("mcp-azure", "query", "ask", "operator", 1767225701.0, 1),
        ("mcp-github", "get_me", "allow", "operator", 1767225702.25, 0),
        ("mcp-github", "create_pull_request", "ask", "operator", 1767225703.0, 2),
    ]
    #: (server, tool, pins_json, approval_id, created_at, granted_by, expires_at,
    #: schema_digest, sandbox), inserted out of (server, tool, pins_json) order. The
    #: timed pin on get_me must stay out of the export.
    PINS: ClassVar[list] = [
        ("mcp-github", "get_me", '{"repo":"acme/widgets","owner":"acme"}',
         _PIN_APPROVAL, 1767225710.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
        ("mcp-github", "get_me", '{"repo":"acme/timed"}',
         _PIN_APPROVAL, 1767225709.0, _PIN_GRANTER, 1767229999.0, _PIN_DIGEST,
         _PIN_SBX),
        ("mcp-github", "create_pull_request", f'{{"{_TOKEN_KEY}":"acme/widgets"}}',
         _PIN_APPROVAL, 1767225713.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
        ("mcp-github", "create_pull_request", '{"title":"acme"}',
         _PIN_APPROVAL, 1767225715.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
        ("mcp-azure", "query", f'{{"env":"prod","secret":"{_ALNUM_KEY}"}}',
         _PIN_APPROVAL, 1767225712.0, _PIN_GRANTER, None, _BAD_DIGEST, ""),
        ("mcp-github", "get_me", '{"repo":"acme/other"}',
         _PIN_APPROVAL, 1767225711.0, _PIN_GRANTER, None, None, ""),
        ("mcp-azure", "list", "not-json",
         _PIN_APPROVAL, 1767225714.0, _PIN_GRANTER, None, None, ""),
    ]
    #: (pattern, action, source, created_at, client_class), inserted out of order:
    #: one pattern under two classes, a seed and an operator rule, `created_at`
    #: descending within each class and interleaved across them (`created_at` and
    #: `client_class, created_at` fail), `allow` before `block` in `agent` and
    #: `block` before `allow` in `mcp-server` (`action DESC` and `action` fail), and
    #: `mcp-server`'s `a-host.example` before `agent`'s `alpha.example`
    #: (pattern-first fails).
    EGRESS_RULES: ClassVar[list] = [
        ("z-host.example", "block", "operator", 1767225500.0, "agent"),
        (".example.org", "block", "operator", 1767225503.0, "mcp-server"),
        ("a-host.example", "allow", "operator", 1767225501.0, "mcp-server"),
        ("alpha.example", "allow", "operator", 1767225502.0, "agent"),
        (".example.org", "allow", "seed", 1767225504.0, "agent"),
    ]
    #: (pattern, action, source, created_at, client_class), inserted out of order,
    #: with the same class-first, `created_at`, `action`, and `action DESC` ordering
    #: checks.
    REPO_RULES: ClassVar[list] = [
        ("github.com/zeta/*", "block", "operator", 1767225650.0, "agent"),
        ("github.com/acme/widgets", "allow", "operator", 1767225651.0, "mcp-server"),
        ("github.com/acme/repo", "block", "operator", 1767225653.0, "mcp-server"),
        ("github.com/acme/widgets", "allow", "operator", 1767225652.0, "agent"),
        ("github.com/acme/alpha", "allow", "operator", 1767225654.0, "agent"),
    ]
    PUSH_RULES: ClassVar[list] = [
        ("github.com/zeta/gadgets", "agent", 1767225660.0),
        ("github.com/acme/widgets", "agent", 1767225661.0),
        ("github.com/acme/widgets", "mcp-server", 1767225662.0),
    ]

    EXPECTED = f"""\
{{
  "format": "dockade-policy",
  "format_version": 6,
  "mcp_servers": [
    {{
      "server": "mcp-azure",
      "enabled": true,
      "auth": {{
        "type": "header",
        "header": "Authorization",
        "header_withheld": false,
        "template": "SharedAccessSignature {{secret}}",
        "template_withheld": false
      }},
      "endpoint": {{
        "port": 8082,
        "path": "/mcp",
        "path_withheld": false
      }},
      "created_at": 1767225604.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "enabled": false,
      "auth": {{
        "type": "none",
        "header": null,
        "header_withheld": false,
        "template": null,
        "template_withheld": false
      }},
      "endpoint": {{
        "port": 8082,
        "path": "/mcp",
        "path_withheld": false
      }},
      "created_at": 1767225601.5,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-hexheader",
      "enabled": true,
      "auth": {{
        "type": "header",
        "header": null,
        "header_withheld": true,
        "template": "{{secret}}",
        "template_withheld": false
      }},
      "endpoint": {{
        "port": 8082,
        "path": "/v1/mcp",
        "path_withheld": false
      }},
      "created_at": 1767225602.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-hexpath",
      "enabled": false,
      "auth": {{
        "type": "header",
        "header": "X-API-Key",
        "header_withheld": false,
        "template": "{{secret}}",
        "template_withheld": false
      }},
      "endpoint": {{
        "port": 3000,
        "path": null,
        "path_withheld": true
      }},
      "created_at": 1767225603.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-tailtoken",
      "enabled": true,
      "auth": {{
        "type": "header",
        "header": "Authorization",
        "header_withheld": false,
        "template": null,
        "template_withheld": true
      }},
      "endpoint": {{
        "port": 8082,
        "path": "/api/mcp/",
        "path_withheld": false
      }},
      "created_at": 1767225600.0,
      "fields_withheld": []
    }}
  ],
  "tool_rules": [
    {{
      "server": "mcp-azure",
      "tool": "query",
      "action": "ask",
      "run_first": true,
      "source": "operator",
      "created_at": 1767225701.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "create_pull_request",
      "action": "ask",
      "run_first": false,
      "source": "operator",
      "created_at": 1767225703.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "get_me",
      "action": "allow",
      "run_first": false,
      "source": "operator",
      "created_at": 1767225702.25,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "list_commits",
      "action": "deny",
      "run_first": false,
      "source": "operator",
      "created_at": 1767225700.0,
      "fields_withheld": []
    }}
  ],
  "tool_pins": [
    {{
      "server": "mcp-azure",
      "tool": "list",
      "pins": null,
      "pins_withheld": true,
      "schema_digest": null,
      "schema_digest_withheld": false,
      "created_at": 1767225714.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-azure",
      "tool": "query",
      "pins": [
        {{
          "field": "env",
          "value": "prod",
          "withheld": false
        }},
        {{
          "field": "secret",
          "value": null,
          "withheld": true
        }}
      ],
      "pins_withheld": false,
      "schema_digest": null,
      "schema_digest_withheld": true,
      "created_at": 1767225712.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "create_pull_request",
      "pins": null,
      "pins_withheld": true,
      "schema_digest": "{_PIN_DIGEST}",
      "schema_digest_withheld": false,
      "created_at": 1767225713.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "create_pull_request",
      "pins": [
        {{
          "field": "title",
          "value": "acme",
          "withheld": false
        }}
      ],
      "pins_withheld": false,
      "schema_digest": "{_PIN_DIGEST}",
      "schema_digest_withheld": false,
      "created_at": 1767225715.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "get_me",
      "pins": [
        {{
          "field": "repo",
          "value": "acme/other",
          "withheld": false
        }}
      ],
      "pins_withheld": false,
      "schema_digest": null,
      "schema_digest_withheld": false,
      "created_at": 1767225711.0,
      "fields_withheld": []
    }},
    {{
      "server": "mcp-github",
      "tool": "get_me",
      "pins": [
        {{
          "field": "owner",
          "value": "acme",
          "withheld": false
        }},
        {{
          "field": "repo",
          "value": "acme/widgets",
          "withheld": false
        }}
      ],
      "pins_withheld": false,
      "schema_digest": "{_PIN_DIGEST}",
      "schema_digest_withheld": false,
      "created_at": 1767225710.0,
      "fields_withheld": []
    }}
  ],
  "egress_rules": [
    {{
      "pattern": ".example.org",
      "client_class": "agent",
      "action": "allow",
      "source": "seed",
      "created_at": 1767225504.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "alpha.example",
      "client_class": "agent",
      "action": "allow",
      "source": "operator",
      "created_at": 1767225502.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "z-host.example",
      "client_class": "agent",
      "action": "block",
      "source": "operator",
      "created_at": 1767225500.0,
      "fields_withheld": []
    }},
    {{
      "pattern": ".example.org",
      "client_class": "mcp-server",
      "action": "block",
      "source": "operator",
      "created_at": 1767225503.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "a-host.example",
      "client_class": "mcp-server",
      "action": "allow",
      "source": "operator",
      "created_at": 1767225501.0,
      "fields_withheld": []
    }}
  ],
  "repo_rules": [
    {{
      "pattern": "github.com/acme/alpha",
      "client_class": "agent",
      "action": "allow",
      "source": "operator",
      "created_at": 1767225654.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "github.com/acme/widgets",
      "client_class": "agent",
      "action": "allow",
      "source": "operator",
      "created_at": 1767225652.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "github.com/zeta/*",
      "client_class": "agent",
      "action": "block",
      "source": "operator",
      "created_at": 1767225650.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "github.com/acme/repo",
      "client_class": "mcp-server",
      "action": "block",
      "source": "operator",
      "created_at": 1767225653.0,
      "fields_withheld": []
    }},
    {{
      "pattern": "github.com/acme/widgets",
      "client_class": "mcp-server",
      "action": "allow",
      "source": "operator",
      "created_at": 1767225651.0,
      "fields_withheld": []
    }}
  ],
  "push_rules": [
    {{
      "repo": "github.com/acme/widgets",
      "client_class": "agent",
      "created_at": 1767225661.0,
      "fields_withheld": []
    }},
    {{
      "repo": "github.com/zeta/gadgets",
      "client_class": "agent",
      "created_at": 1767225660.0,
      "fields_withheld": []
    }},
    {{
      "repo": "github.com/acme/widgets",
      "client_class": "mcp-server",
      "created_at": 1767225662.0,
      "fields_withheld": []
    }}
  ]
}}
"""

    #: Every key the file may hold, level by level. A field added to a registration,
    #: a rule or a pin fails here until it is declared, so a secret, or a reference
    #: to where one is kept, cannot reach the file unreviewed.
    KEYS: ClassVar[dict] = {
        "top": {"format", "format_version", "mcp_servers", "tool_rules", "tool_pins",
                "egress_rules", "repo_rules", "push_rules"},
        "server": {"server", "enabled", "auth", "endpoint", "created_at",
                   "fields_withheld"},
        "auth": {"type", "header", "header_withheld", "template", "template_withheld"},
        "endpoint": {"port", "path", "path_withheld"},
        "rule": {"server", "tool", "action", "run_first", "source", "created_at",
                 "fields_withheld"},
        "pin": {"server", "tool", "pins", "pins_withheld", "schema_digest",
                "schema_digest_withheld", "created_at", "fields_withheld"},
        "pin_entry": {"field", "value", "withheld"},
        "class_rule": {"pattern", "client_class", "action", "source", "created_at",
                       "fields_withheld"},
        "push_rule": {"repo", "client_class", "created_at", "fields_withheld"},
    }

    def _store(self):
        with cp.store._connect() as conn:
            conn.executemany(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                self.SERVERS)
            conn.executemany(
                "INSERT INTO tool_rules(server, tool, action, source, created_at, "
                "run_first) VALUES (?,?,?,?,?,?)", self.RULES)
            conn.executemany(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (?,?,?,?,?,?,?,?,?)", self.PINS)
            conn.executemany(
                "INSERT INTO rules(pattern, action, source, created_at, client_class) "
                "VALUES (?,?,?,?,?)", self.EGRESS_RULES)
            conn.executemany(
                "INSERT INTO repo_rules(pattern, action, source, created_at, "
                "client_class) VALUES (?,?,?,?,?)", self.REPO_RULES)
            conn.executemany(
                "INSERT INTO push_rules(repo, client_class, created_at) VALUES (?,?,?)",
                self.PUSH_RULES)
            conn.commit()

    def _export(self) -> bytes:
        resp = cp.api_export.api_policy_export()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.kwargs["media_type"], "application/json")
        return resp.body

    def test_the_file_is_the_store_in_natural_key_order_with_tokens_withheld(self):
        self._store()
        self.assertEqual(self._export().decode("ascii"), self.EXPECTED)

    def test_each_token_shaped_server_has_exactly_its_own_field_withheld(self):
        self._store()
        doc = json.loads(self._export())
        flags = {s["server"]: {name for name, on in
                               (("header", s["auth"]["header_withheld"]),
                                ("template", s["auth"]["template_withheld"]),
                                ("path", s["endpoint"]["path_withheld"])) if on}
                 for s in doc["mcp_servers"]}
        self.assertEqual(flags, {"mcp-azure": set(), "mcp-github": set(),
                                 "mcp-hexheader": {"header"},
                                 "mcp-hexpath": {"path"},
                                 "mcp-tailtoken": {"template"}})

    def test_no_secret_or_credential_field_reaches_the_file(self):
        self._store()
        body = self._export()
        for key in (_HEX_KEY, _ALNUM_KEY, _TOKEN_KEY, _BAD_DIGEST,
                    _PIN_APPROVAL, _PIN_GRANTER, _PIN_SBX):
            self.assertNotIn(key.encode(), body)
        doc = json.loads(body)
        self.assertEqual(set(doc), self.KEYS["top"])
        for server in doc["mcp_servers"]:
            self.assertEqual(set(server), self.KEYS["server"], server["server"])
            self.assertEqual(set(server["auth"]), self.KEYS["auth"], server["server"])
            self.assertEqual(set(server["endpoint"]), self.KEYS["endpoint"],
                             server["server"])
        for rule in doc["tool_rules"]:
            self.assertEqual(set(rule), self.KEYS["rule"], rule["tool"])
        for pin in doc["tool_pins"]:
            self.assertEqual(set(pin), self.KEYS["pin"], pin["tool"])
            if pin["pins"] is not None:
                for entry in pin["pins"]:
                    self.assertEqual(set(entry), self.KEYS["pin_entry"], pin["tool"])
        for rule in doc["egress_rules"]:
            self.assertEqual(set(rule), self.KEYS["class_rule"], rule["pattern"])
        for rule in doc["repo_rules"]:
            self.assertEqual(set(rule), self.KEYS["class_rule"], rule["pattern"])
        for rule in doc["push_rules"]:
            self.assertEqual(set(rule), self.KEYS["push_rule"], rule["repo"])

    def test_leases_and_repo_leases_are_not_exported(self):
        self._store()
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?,?,?,?,?)",
                ("lease.example", "agent", "appr-lease", 1767225750.0,
                 1767229999.0, "operator"))
            conn.execute(
                "INSERT INTO repo_leases(repo, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?,?,?,?,?,?)",
                ("github.com/acme/leased", "agent", "repo-lease", 1767225750.0,
                 1767229999.0, "operator"))
            conn.commit()
        self.assertEqual(self._export().decode("ascii"), self.EXPECTED)

    def test_a_blob_in_pins_json_is_withheld(self):
        with cp.store._connect() as conn:
            conn.executemany(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                [("mcp-github", "blob_valid", b'{"repo":"acme/widgets"}',
                  _PIN_APPROVAL, 1767225720.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
                 ("mcp-github", "blob_utf16", '{"repo":"acme/widgets"}'.encode("utf-16"),
                  _PIN_APPROVAL, 1767225721.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
                 ("mcp-github", "blob_bad", b"not-json",
                  _PIN_APPROVAL, 1767225722.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
                 ("mcp-github", "blob_empty", b"{}",
                  _PIN_APPROVAL, 1767225723.0, _PIN_GRANTER, None, _PIN_DIGEST, "")])
            conn.commit()
        by_tool = {p["tool"]: p for p in json.loads(self._export())["tool_pins"]}
        for tool in ("blob_valid", "blob_utf16", "blob_bad", "blob_empty"):
            with self.subTest(tool=tool):
                self.assertTrue(by_tool[tool]["pins_withheld"])
                self.assertIsNone(by_tool[tool]["pins"])

    def test_a_deeply_nested_pins_json_row_is_withheld_by_export(self):
        with cp.store._connect() as conn:
            conn.executemany(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                [("mcp-github", "deep_text", "[" * 200000,
                  _PIN_APPROVAL, 1767225723.0, _PIN_GRANTER, None, _PIN_DIGEST, ""),
                 ("mcp-github", "deep_blob", b"[" * 200000,
                  _PIN_APPROVAL, 1767225724.0, _PIN_GRANTER, None, _PIN_DIGEST, "")])
            conn.commit()
        by_tool = {p["tool"]: p for p in json.loads(self._export())["tool_pins"]}
        for tool in ("deep_text", "deep_blob"):
            with self.subTest(tool=tool):
                self.assertTrue(by_tool[tool]["pins_withheld"])
                self.assertIsNone(by_tool[tool]["pins"])

    def test_a_blob_in_a_withheld_field_is_withheld_not_a_failure(self):
        # SQLite keeps a BLOB in a TEXT column as given; the export still succeeds.
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                ("mcp-blob", 0, "header", b"Authorization", b"{secret}", 8082, b"/mcp",
                 1767225600.0))
            conn.commit()
        server = json.loads(self._export())["mcp_servers"][0]
        self.assertEqual(server["auth"], {"type": "header", "header": None,
                                          "header_withheld": True, "template": None,
                                          "template_withheld": True})
        self.assertEqual(server["endpoint"], {"port": 8082, "path": None,
                                              "path_withheld": True})

    def test_the_file_is_ascii_whatever_the_store_holds(self):
        # A tool name is the server's text: escaped, the file stays ASCII and reads
        # the same under any encoding a reader assumes.
        self.assertEqual(cp.api_export._export_bytes({"tool": "café"}),
                         b'{\n  "tool": "caf\\u00e9"\n}\n')

    def test_an_empty_store_exports_every_section_empty(self):
        self.assertEqual(self._export(),
                         b'{\n  "format": "dockade-policy",\n  "format_version": 6,\n'
                         b'  "mcp_servers": [],\n  "tool_rules": [],\n'
                         b'  "tool_pins": [],\n  "egress_rules": [],\n'
                         b'  "repo_rules": [],\n  "push_rules": []\n}\n')

    def test_the_same_store_gives_the_same_bytes(self):
        self._store()
        self.assertEqual(self._export(), self._export())

    def test_an_action_edit_changes_one_line(self):
        self._store()
        before = self._export().decode("ascii").splitlines()
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_rules SET action='deny' WHERE tool='get_me'")
            conn.commit()
        after = self._export().decode("ascii").splitlines()
        self.assertEqual(len(before), len(after))
        self.assertEqual([(b, a) for b, a in zip(before, after) if b != a],
                         [('      "action": "allow",', '      "action": "deny",')])
        with cp.store._connect() as conn:
            conn.execute("UPDATE rules SET action='block' WHERE pattern='alpha.example'")
            conn.commit()
        flipped = self._export().decode("ascii").splitlines()
        self.assertEqual(len(after), len(flipped))
        self.assertEqual([(a, f) for a, f in zip(after, flipped) if a != f],
                         [('      "action": "allow",', '      "action": "block",')])
        with cp.store._connect() as conn:
            conn.execute(
                "UPDATE repo_rules SET action='block' "
                "WHERE pattern='github.com/acme/alpha'")
            conn.commit()
        repo_flipped = self._export().decode("ascii").splitlines()
        self.assertEqual(len(flipped), len(repo_flipped))
        self.assertEqual([(f, r) for f, r in zip(flipped, repo_flipped) if f != r],
                         [('      "action": "allow",', '      "action": "block",')])

    def test_a_rule_written_between_the_reads_is_not_in_the_file(self):
        # One snapshot: the servers were read before the rule landed, so the file
        # must not carry it, and the write must have landed rather than been locked
        # out, or this shows nothing.
        self._store()
        late = ("INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES ('mcp-azure', 'late', 'allow', 'operator', 1767225800.0)")
        with (_write_after_the_read("SELECT server, enabled", late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            # Ended by the builder, not left for the caller's context manager.
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the servers read")
        self.assertNotIn("late", [r["tool"] for r in doc["tool_rules"]])
        self.assertIn("late", [r["tool"] for r in json.loads(self._export())
                               ["tool_rules"]])

    def test_a_pin_written_after_the_rules_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES ('mcp-azure', 'late_pin', '{\"repo\":\"acme/late\"}', "
                "'appr-late', 1767225801.0, 'operator', NULL, NULL, '')")
        with (_write_after_the_read("SELECT server, tool, action", late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the rules read")
        self.assertNotIn("late_pin", [p["tool"] for p in doc["tool_pins"]])
        self.assertIn("late_pin", [p["tool"] for p in json.loads(self._export())
                                   ["tool_pins"]])

    def test_an_egress_rule_written_after_the_first_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO rules(pattern, action, source, created_at, client_class) "
                "VALUES ('late.example', 'allow', 'operator', 1767225802.0, 'agent')")
        with (_write_after_the_read("SELECT server, enabled", late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the servers read")
        self.assertNotIn("late.example", [r["pattern"] for r in doc["egress_rules"]])
        self.assertIn("late.example", [r["pattern"] for r in json.loads(self._export())
                                       ["egress_rules"]])

    def test_a_repo_rule_written_after_the_first_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO repo_rules(pattern, action, source, created_at, "
                "client_class) VALUES ('github.com/acme/late', 'allow', 'operator', "
                "1767225803.0, 'agent')")
        with (_write_after_the_read("SELECT server, enabled", late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the servers read")
        self.assertNotIn("github.com/acme/late",
                         [r["pattern"] for r in doc["repo_rules"]])
        self.assertIn("github.com/acme/late",
                      [r["pattern"] for r in json.loads(self._export())["repo_rules"]])

    def test_a_push_rule_written_after_the_first_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO push_rules(repo, client_class, created_at) "
                "VALUES ('github.com/acme/late', 'agent', 1767225806.0)")
        with (_write_after_the_read("SELECT server, enabled", late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the servers read")
        self.assertNotIn("github.com/acme/late", [r["repo"] for r in doc["push_rules"]])
        self.assertIn("github.com/acme/late",
                      [r["repo"] for r in json.loads(self._export())["push_rules"]])

    def test_a_tool_rule_written_after_the_egress_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES ('mcp-azure', 'after_egress', 'allow', 'operator', "
                "1767225804.0)")
        with (_write_after_the_read(
                "SELECT pattern, client_class, action, source, created_at FROM rules",
                late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the egress read")
        self.assertNotIn("after_egress", [r["tool"] for r in doc["tool_rules"]])
        self.assertIn("after_egress", [r["tool"] for r in json.loads(self._export())
                                       ["tool_rules"]])

    def test_a_tool_rule_written_after_the_repo_read_is_not_in_the_file(self):
        self._store()
        late = ("INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES ('mcp-azure', 'after_repo', 'allow', 'operator', 1767225805.0)")
        with (_write_after_the_read(
                "SELECT pattern, client_class, action, source, created_at "
                "FROM repo_rules",
                late) as landed,
              cp.store._connect() as conn):
            doc = cp.api_export._policy_export(conn)
            self.assertFalse(conn.in_transaction)
        self.assertEqual(landed, [True], "the write was locked out, or the hook never "
                                         "saw the repo read")
        self.assertNotIn("after_repo", [r["tool"] for r in doc["tool_rules"]])
        self.assertIn("after_repo", [r["tool"] for r in json.loads(self._export())
                                     ["tool_rules"]])

    def test_the_builder_refuses_a_connection_already_in_a_transaction(self):
        # Its snapshot would be the caller's, begun who knows when.
        with cp.store._connect() as conn:
            conn.execute("BEGIN")
            with self.assertRaises(sqlite3.OperationalError):
                cp.api_export._policy_export(conn)
            conn.rollback()

    def test_text_factory_is_restored_after_export_and_after_refusal(self):
        def custom(raw: bytes) -> str:
            return raw.decode("utf-8")

        with cp.store._connect() as conn:
            conn.text_factory = custom
            cp.api_export._policy_export(conn)
            self.assertIs(conn.text_factory, custom)
            # With the swap after BEGIN, the refused call never reaches it; this
            # guards against moving the swap ahead of BEGIN later.
            conn.execute("BEGIN")
            with self.assertRaises(sqlite3.OperationalError):
                cp.api_export._policy_export(conn)
            self.assertIs(conn.text_factory, custom)
            conn.rollback()

    def test_server_copied_fields_withhold_non_json_values(self):
        # One bad column per row, keyed by a distinct value so each row and its
        # flag are checked alone.
        sql = ("INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
               "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)")
        with cp.store._connect() as conn:
            conn.execute(sql, (b"blob-srv", 1, "none", None, None, 8101, "/a", 1.0))
            conn.execute(sql, ("srv-auth", 1, b"blob-auth", None, None, 8102, "/a", 2.0))
            conn.execute(sql, ("srv-port", 1, "none", None, None, b"blob-port", "/a",
                               3.0))
            conn.execute(sql, ("srv-time", 1, "none", None, None, 8104, "/a",
                               b"blob-time"))
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) "
                "VALUES (CAST(x'ff' AS TEXT),1,'none',NULL,NULL,8105,'/a',5.0)")
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) "
                "VALUES ('srv-bad-auth',1,CAST(x'fe' AS TEXT),NULL,NULL,8106,'/a',6.0)")
            conn.execute(sql, ("srv-pinf", 1, "none", None, None, 8107, "/a",
                               float("inf")))
            conn.execute(sql, ("srv-ninf", 1, "none", None, None, 8108, "/a",
                               float("-inf")))
            conn.execute(sql, ("srv-port-pinf", 1, "none", None, None, float("inf"),
                               "/a", 9.0))
            conn.execute(sql, ("srv-port-ninf", 1, "none", None, None, float("-inf"),
                               "/a", 10.0))
            conn.commit()
        rows = json.loads(self._export())["mcp_servers"]
        by_port = {r["endpoint"]["port"]: r for r in rows
                   if r["endpoint"]["port"] is not None}
        by_srv = {r["server"]: r for r in rows if r["server"] is not None}
        self.assertEqual(len(rows), 10)
        for row, key, val, expected_flag in (
            (by_port[8101], "server", None, ["server"]),
            (by_srv["srv-auth"], "auth.type", None, ["auth.type"]),
            (by_srv["srv-port"], "endpoint.port", None, ["endpoint.port"]),
            (by_srv["srv-time"], "created_at", None, ["created_at"]),
            (by_port[8105], "server", None, ["server"]),
            (by_srv["srv-bad-auth"], "auth.type", None, ["auth.type"]),
            (by_srv["srv-pinf"], "created_at", None, ["created_at"]),
            (by_srv["srv-ninf"], "created_at", None, ["created_at"]),
            (by_srv["srv-port-pinf"], "endpoint.port", None, ["endpoint.port"]),
            (by_srv["srv-port-ninf"], "endpoint.port", None, ["endpoint.port"]),
        ):
            with self.subTest(row=row):
                self.assertEqual(row["fields_withheld"], expected_flag)
                self.assertTrue(row["enabled"])
                self.assertEqual(row["endpoint"]["path"], "/a")
                self.assertFalse(row["endpoint"]["path_withheld"])
                if key == "auth.type":
                    self.assertEqual(row["auth"]["type"], val)
                elif key == "endpoint.port":
                    self.assertEqual(row["endpoint"]["port"], val)
                else:
                    self.assertEqual(row[key], val)
        self.assertEqual(by_port[8101]["created_at"], 1.0)
        self.assertEqual(by_srv["srv-auth"]["created_at"], 2.0)
        self.assertEqual(by_srv["srv-port"]["created_at"], 3.0)
        self.assertEqual(by_srv["srv-time"]["endpoint"]["port"], 8104)
        self.assertEqual(by_port[8105]["created_at"], 5.0)
        self.assertEqual(by_srv["srv-bad-auth"]["created_at"], 6.0)
        self.assertEqual(by_srv["srv-pinf"]["endpoint"]["port"], 8107)
        self.assertEqual(by_srv["srv-ninf"]["endpoint"]["port"], 8108)
        self.assertEqual(by_srv["srv-port-pinf"]["created_at"], 9.0)
        self.assertEqual(by_srv["srv-port-ninf"]["created_at"], 10.0)

    def test_tool_rule_copied_fields_withhold_non_json_values(self):
        sql = ("INSERT INTO tool_rules(server, tool, action, source, created_at, "
               "run_first) VALUES (?,?,?,?,?,?)")
        with cp.store._connect() as conn:
            conn.execute(sql, (b"blob-srv", "t1", "allow", "operator", 1.0, 0))
            conn.execute(sql, ("s2", b"blob-tool", "allow", "operator", 2.0, 0))
            conn.execute(sql, ("s3", "t3", b"blob-act", "operator", 3.0, 0))
            conn.execute(sql, ("s4", "t4", "allow", b"blob-src", 4.0, 0))
            conn.execute(sql, ("s5", "t5", "allow", "operator", b"blob-time", 0))
            conn.execute(
                "INSERT INTO tool_rules(server, tool, action, source, created_at, "
                "run_first) VALUES ('s6',CAST(x'ff' AS TEXT),'allow','operator',6.0,0)")
            conn.execute(
                "INSERT INTO tool_rules(server, tool, action, source, created_at, "
                "run_first) VALUES ('s7','t7',CAST(x'fe' AS TEXT),'operator',7.0,0)")
            conn.execute(sql, ("s8", "t8", "allow", "operator", float("inf"), 0))
            conn.execute(sql, ("s9", "t9", "allow", "operator", float("-inf"), 0))
            conn.commit()
        rows = json.loads(self._export())["tool_rules"]
        by_time = {r["created_at"]: r for r in rows if r["created_at"] is not None}
        by_tool = {r["tool"]: r for r in rows if r["tool"] is not None}
        self.assertEqual(len(rows), 9)
        for row, key, flag in (
            (by_tool["t1"], "server", "server"),
            (by_time[2.0], "tool", "tool"),
            (by_tool["t3"], "action", "action"),
            (by_tool["t4"], "source", "source"),
            (by_tool["t5"], "created_at", "created_at"),
            (by_time[6.0], "tool", "tool"),
            (by_tool["t7"], "action", "action"),
            (by_tool["t8"], "created_at", "created_at"),
            (by_tool["t9"], "created_at", "created_at"),
        ):
            with self.subTest(flag=flag, row=row):
                self.assertIsNone(row[key])
                self.assertEqual(row["fields_withheld"], [flag])
                self.assertFalse(row["run_first"])
        self.assertEqual(by_tool["t1"]["action"], "allow")
        self.assertEqual(by_time[2.0]["server"], "s2")
        self.assertEqual(by_tool["t3"]["source"], "operator")
        self.assertEqual(by_tool["t4"]["action"], "allow")
        self.assertEqual(by_tool["t5"]["server"], "s5")
        self.assertEqual(by_time[6.0]["server"], "s6")
        self.assertEqual(by_tool["t7"]["source"], "operator")
        self.assertEqual(by_tool["t8"]["server"], "s8")
        self.assertEqual(by_tool["t9"]["server"], "s9")

    def test_pin_copied_fields_and_utf16_pins_json_are_withheld(self):
        utf16_pin = '{"repo": "café"}'.encode("utf-16")
        sql = ("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
               "created_at, granted_by, expires_at, schema_digest, sandbox) "
               "VALUES (?,?,?,?,?,?,?,?,?)")
        with cp.store._connect() as conn:
            conn.execute(sql, (b"blob-srv", "t1", '{"repo":"acme/a"}', _PIN_APPROVAL,
                               1.0, _PIN_GRANTER, None, _PIN_DIGEST, ""))
            conn.execute(sql, ("s2", b"blob-tool", '{"repo":"acme/b"}', _PIN_APPROVAL,
                               2.0, _PIN_GRANTER, None, _PIN_DIGEST, ""))
            conn.execute(sql, ("s3", "t3", '{"repo":"acme/c"}', _PIN_APPROVAL,
                               b"blob-time", _PIN_GRANTER, None, _PIN_DIGEST, ""))
            conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (CAST(x'ff' AS TEXT),'t4','{\"repo\":\"acme/d\"}',?,4.0,?,"
                "NULL,?, '')", (_PIN_APPROVAL, _PIN_GRANTER, _PIN_DIGEST))
            conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES ('s5',CAST(x'fe' AS TEXT),'{\"repo\":\"acme/e\"}',?,5.0,?,"
                "NULL,?, '')", (_PIN_APPROVAL, _PIN_GRANTER, _PIN_DIGEST))
            conn.execute(sql, ("s6", "t6", '{"repo":"acme/f"}', _PIN_APPROVAL,
                               float("inf"), _PIN_GRANTER, None, _PIN_DIGEST, ""))
            conn.execute(sql, ("s7", "t7", '{"repo":"acme/g"}', _PIN_APPROVAL,
                               float("-inf"), _PIN_GRANTER, None, _PIN_DIGEST, ""))
            conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES ('s8','utf16',CAST(? AS TEXT),?,8.0,?,NULL,?,'')",
                (utf16_pin, _PIN_APPROVAL, _PIN_GRANTER, _PIN_DIGEST))
            conn.commit()
        rows = json.loads(self._export())["tool_pins"]
        by_time = {r["created_at"]: r for r in rows if r["created_at"] is not None}
        by_tool = {r["tool"]: r for r in rows if r["tool"] is not None}
        self.assertEqual(len(rows), 8)
        for row, key, flag in (
            (by_tool["t1"], "server", "server"),
            (by_time[2.0], "tool", "tool"),
            (by_tool["t3"], "created_at", "created_at"),
            (by_tool["t4"], "server", "server"),
            (by_time[5.0], "tool", "tool"),
            (by_tool["t6"], "created_at", "created_at"),
            (by_tool["t7"], "created_at", "created_at"),
        ):
            with self.subTest(flag=flag, row=row):
                self.assertIsNone(row[key])
                self.assertEqual(row["fields_withheld"], [flag])
                self.assertFalse(row["pins_withheld"])
                self.assertEqual(row["schema_digest"], _PIN_DIGEST)
                self.assertFalse(row["schema_digest_withheld"])
        utf16_row = by_tool["utf16"]
        self.assertTrue(utf16_row["pins_withheld"])
        self.assertIsNone(utf16_row["pins"])
        self.assertEqual(utf16_row["fields_withheld"], [])
        self.assertEqual(utf16_row["server"], "s8")

    def _assert_class_rule_copied_fields(self, sql: str, bad_pat_sql: str,
                                         bad_src_sql: str, section: str):
        with cp.store._connect() as conn:
            conn.execute(sql, (b"blob-pat", "allow", "operator", 1.0, "c1"))
            conn.execute(sql, ("p2", "allow", "operator", 2.0, b"blob-cls"))
            conn.execute(sql, ("p3", b"blob-act", "operator", 3.0, "c3"))
            conn.execute(sql, ("p4", "allow", b"blob-src", 4.0, "c4"))
            conn.execute(sql, ("p5", "allow", "operator", b"blob-time", "c5"))
            conn.execute(bad_pat_sql)
            conn.execute(bad_src_sql)
            conn.execute(sql, ("p8", "allow", "operator", float("inf"), "c8"))
            conn.execute(sql, ("p9", "allow", "operator", float("-inf"), "c9"))
            conn.commit()
        rows = json.loads(self._export())[section]
        by_time = {r["created_at"]: r for r in rows if r["created_at"] is not None}
        by_pat = {r["pattern"]: r for r in rows if r["pattern"] is not None}
        self.assertEqual(len(rows), 9)
        for row, key, flag in (
            (by_time[1.0], "pattern", "pattern"),
            (by_pat["p2"], "client_class", "client_class"),
            (by_pat["p3"], "action", "action"),
            (by_pat["p4"], "source", "source"),
            (by_pat["p5"], "created_at", "created_at"),
            (by_time[6.0], "pattern", "pattern"),
            (by_pat["p7"], "source", "source"),
            (by_pat["p8"], "created_at", "created_at"),
            (by_pat["p9"], "created_at", "created_at"),
        ):
            with self.subTest(section=section, flag=flag, row=row):
                self.assertIsNone(row[key])
                self.assertEqual(row["fields_withheld"], [flag])
        self.assertEqual(by_time[1.0]["client_class"], "c1")
        self.assertEqual(by_pat["p2"]["pattern"], "p2")
        self.assertEqual(by_pat["p3"]["client_class"], "c3")
        self.assertEqual(by_pat["p4"]["client_class"], "c4")
        self.assertEqual(by_pat["p5"]["client_class"], "c5")
        self.assertEqual(by_time[6.0]["client_class"], "c6")
        self.assertEqual(by_pat["p7"]["client_class"], "c7")
        self.assertEqual(by_pat["p8"]["client_class"], "c8")
        self.assertEqual(by_pat["p9"]["client_class"], "c9")

    def test_egress_rule_copied_fields_withhold_non_json_values(self):
        self._assert_class_rule_copied_fields(
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?,?,?,?)",
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES (CAST(x'ff' AS TEXT),'allow','operator',6.0,'c6')",
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES ('p7','allow',CAST(x'fe' AS TEXT),7.0,'c7')",
            "egress_rules")

    def test_repo_rule_copied_fields_withhold_non_json_values(self):
        self._assert_class_rule_copied_fields(
            "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?,?,?,?)",
            "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
            "VALUES (CAST(x'ff' AS TEXT),'allow','operator',6.0,'c6')",
            "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
            "VALUES ('p7','allow',CAST(x'fe' AS TEXT),7.0,'c7')",
            "repo_rules")

    def test_push_rule_copied_fields_withhold_non_json_values(self):
        sql = "INSERT INTO push_rules(repo, client_class, created_at) VALUES "
        with cp.store._connect() as conn:
            conn.execute(f"{sql} (?, 'c1', 1.0)", (b"r",))
            conn.execute(f"{sql} ('r2', CAST(x'ff' AS TEXT), 2.0)")
            conn.execute(f"{sql} ('r3', 'c3', ?)", (b"t",))
            conn.commit()
        rows = json.loads(self._export())["push_rules"]
        self.assertCountEqual(rows, [
            {"repo": None, "client_class": "c1", "created_at": 1.0,
             "fields_withheld": ["repo"]},
            {"repo": "r2", "client_class": None, "created_at": 2.0,
             "fields_withheld": ["client_class"]},
            {"repo": "r3", "client_class": "c3", "created_at": None,
             "fields_withheld": ["created_at"]}])

    def test_blob_in_enabled_and_run_first_follows_policy_reading(self):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                ("srv-nonempty", b"0", "none", None, None, 8082, "/mcp", 1.0))
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                ("srv-empty", b"", "none", None, None, 8082, "/mcp", 2.0))
            conn.execute(
                "INSERT INTO tool_rules(server, tool, action, source, created_at, "
                "run_first) VALUES (?,?,?,?,?,?)",
                ("mcp-github", "blob_run", "ask", "operator", 3.0, b"1"))
            conn.commit()
        doc = json.loads(self._export())
        srvs = {s["server"]: s for s in doc["mcp_servers"]}
        self.assertTrue(srvs["srv-nonempty"]["enabled"])
        self.assertEqual(srvs["srv-nonempty"]["fields_withheld"], [])
        self.assertFalse(srvs["srv-empty"]["enabled"])
        self.assertEqual(srvs["srv-empty"]["fields_withheld"], [])
        rule = doc["tool_rules"][0]
        self.assertFalse(rule["run_first"])
        self.assertEqual(rule["fields_withheld"], [])

    def test_undecodable_text_in_shape_checked_path_uses_path_withheld(self):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) "
                "VALUES ('srv-bad-path',0,'none',NULL,NULL,8082,CAST(x'ff' AS TEXT),1.0)"
            )
            conn.commit()
        server = json.loads(self._export())["mcp_servers"][0]
        self.assertIsNone(server["endpoint"]["path"])
        self.assertTrue(server["endpoint"]["path_withheld"])
        self.assertEqual(server["fields_withheld"], [])

    def test_fields_withheld_is_sorted_across_sections(self):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO mcp_servers(server, enabled, auth_type, auth_header, "
                "auth_template, port, path, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (b"s", 1, b"a", None, None, b"p", "/mcp", b"t"))
            conn.execute(
                "INSERT INTO tool_rules(server, tool, action, source, created_at, "
                "run_first) VALUES (?,?,?,?,?,?)",
                (b"s", b"t", b"a", b"r", b"c", 0))
            conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (b"s", b"t", '{"repo":"acme/a"}', _PIN_APPROVAL, b"c", _PIN_GRANTER,
                 None, _PIN_DIGEST, ""))
            conn.execute(
                "INSERT INTO rules(pattern, action, source, created_at, "
                "client_class) VALUES (?,?,?,?,?)",
                (b"p", b"a", b"s", b"c", b"k"))
            conn.commit()
        doc = json.loads(self._export())
        self.assertEqual(doc["mcp_servers"][0]["fields_withheld"],
                         ["auth.type", "created_at", "endpoint.port", "server"])
        self.assertEqual(doc["tool_rules"][0]["fields_withheld"],
                         ["action", "created_at", "server", "source", "tool"])
        self.assertEqual(doc["tool_pins"][0]["fields_withheld"],
                         ["created_at", "server", "tool"])
        self.assertEqual(doc["egress_rules"][0]["fields_withheld"],
                         ["action", "client_class", "created_at", "pattern", "source"])


#: The digest of a tool's arguments a call is made under unless a test says otherwise,
#: and the digest of the same tool's arguments after an upgrade moved them.
_SCHEMA = "5c" * 32
_MOVED = "e1" * 32
#: The sandbox a call comes from unless a test says otherwise, and a sibling. Neither
#: repeats within its first 8 characters, so a prefix cut at the wrong offset reads
#: differently.
_SBX = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
_SBX_B = "0f9e8d7c6b5a49382716f5e4d3c2b1a0"


def _tool_call(server="mcp-github", tool="get_me", args=None, client=CLASS_IP,
               schema_digest=_SCHEMA, sandbox=_SBX):
    """One tool call put to the bridge. ``client`` defaults to a real sandbox-net
    address for the reason ``_auth_req`` does: it is what the per-client cap counts
    and what an identical retry joins on. ``sandbox`` defaults to an id, as every
    sandbox since the gateway relayed one sends."""
    return cp.api_tool.tool_authorize(
        cp.api_tool.ToolCallRequest(server=server, tool=tool, args=args, client=client,
                                    schema_digest=schema_digest, sandbox=sandbox))


def _ask_id(answer):
    """The operator's id for the ask an `ask` answer raised. Read from the store by
    the answer's resume token, because the answer itself carries no id."""
    with cp.store._connect() as conn:
        row = conn.execute("SELECT id FROM tool_approvals WHERE resume_token=?",
                           (answer["resume_token"],)).fetchone()
    return row["id"]


def _token(approval_id):
    """The resume token of the ask ``approval_id`` names: the agent's handle on it.
    Raises if there is no such ask, so a test cannot pass an id where a token goes
    by accident; ``_claim_with`` and ``_withdraw_with`` take a raw value."""
    with cp.store._connect() as conn:
        row = conn.execute("SELECT resume_token FROM tool_approvals WHERE id=?",
                           (approval_id,)).fetchone()
    return row["resume_token"]


def _claim_with(handle, client=CLASS_IP):
    return cp.api_tool.tool_claim(handle,
                                  cp.api_tool.ToolAskRequest(client=client))


def _withdraw_with(handle, client=CLASS_IP):
    return cp.api_tool.tool_withdraw(handle,
                                     cp.api_tool.ToolAskRequest(client=client))


@contextlib.contextmanager
def _after_the_ask_is_read(act):
    """While open, ``act`` runs once, as soon as ``holds._ask_by_token`` has returned:
    another request landing between a route's ownership read and its write. Once,
    because ``act`` may be a route that reads the ask itself. Yields the list the hook
    appends ``act``'s answer to: empty if it never fired."""
    answers, fired = [], []
    real = cp.holds._ask_by_token

    def read_then_act(token):
        ask = real(token)
        if not fired:
            fired.append(True)
            answers.append(act())
        return ask
    with mock.patch.object(cp.holds, "_ask_by_token", read_then_act):
        yield answers


def _claim(approval_id, client=CLASS_IP):
    """Claim the ask ``approval_id`` names as its agent does: by its resume token."""
    return _claim_with(_token(approval_id), client)


def _withdraw(approval_id, client=CLASS_IP):
    """Withdraw the ask ``approval_id`` names as its agent does: by its token."""
    return _withdraw_with(_token(approval_id), client)


class _ToolBridgeTestCase(_CPTestCase):
    """A registered, enabled server, which is the state every question on this bridge
    is asked in. The two server-state refusals get their own tests."""

    def setUp(self):
        super().setUp()
        _register()
        _enable()


class ToolAuthorizeDecisionTests(_ToolBridgeTestCase):
    """``POST /tool/authorize`` — the gateway's per-call question, and the tool
    surface's counterpart to ``/authorize``.

    Its whole shape is the divergence: an egress hold is resolved INSIDE the control
    plane by blocking a worker until a human answers, while an `ask` here is
    registered and answered immediately with an id to come back with. Nothing waits,
    so nothing can be stranded."""

    def test_an_allowed_tool_is_allowed_without_registering_anything(self):
        _tool_rule("get_me", "allow")
        self.assertEqual(_tool_call()["decision"], "allow")
        self.assertEqual(cp.holds._list_tool_asks(), [])

    def test_an_unconfigured_tool_is_denied_and_raises_no_card(self):
        # The divergence from the egress surface, asserted at the endpoint and not
        # only in ``policy._decide_tool``: an unmatched HOST is held because the set
        # of hosts is unbounded, while a server's tool set is finite and enumerable,
        # so refusing the unknown costs a configuration step and keeps the exposed
        # tool list a configuration artifact.
        self.assertEqual(_tool_call(tool="merge_pull_request")["decision"], "deny")
        self.assertEqual(cp.holds._list_tool_asks(), [])

    def test_a_denied_tool_is_denied_whether_or_not_it_was_ever_presented(self):
        # Presentation and execution are two axes. Withholding a schema is
        # ergonomics; this is the boundary, and it has to hold for a tool name that
        # arrived from anywhere — a transcript, a CLAUDE.md, an earlier tool result.
        _tool_rule("delete_file", "deny")
        self.assertEqual(_tool_call(tool="delete_file")["decision"], "deny")

    def test_an_unregistered_or_disabled_server_is_denied_by_the_authority(self):
        _tool_rule("get_me", "allow")
        self.assertEqual(_tool_call(server="mcp-nobody")["decision"], "deny")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        self.assertEqual(_tool_call()["decision"], "deny")

    def test_every_outcome_is_an_answer_rather_than_an_error(self):
        # A gateway must never have to read an HTTP status to learn what governance
        # said, so a refused name, an unknown server and a granted call all come back
        # the same way: a dict with a decision in it.
        _tool_rule("get_me", "allow")
        for kw in ({}, {"server": "mcp-nobody"}, {"tool": "nope"},
                   {"server": "", "tool": ""}):
            answer = _tool_call(**kw)
            with self.subTest(**kw):
                self.assertIn(answer["decision"], ("allow", "deny", "ask"))
                self.assertTrue(answer["reason"])

    def test_an_ask_comes_back_with_an_id_and_a_deadline_and_blocks_nothing(self):
        _tool_rule("create_pull_request", "ask")
        answer = _tool_call(tool="create_pull_request", args={"title": "x"})
        self.assertEqual(answer["decision"], "ask")
        self.assertFalse(answer["joined"])
        ask = cp.holds._get_tool_ask(_ask_id(answer))
        self.assertEqual(ask["status"], "pending")
        # Absolute, not a remaining-seconds count: a ticking field is stale on
        # arrival and would turn the SSE change-detector into a 1 Hz emitter.
        self.assertGreater(answer["deadline"], time.time())
        # Nothing blocked, so none of the egress registry exists for this.
        self.assertEqual(cp.holds._PENDING_EVENTS, {})

    def test_the_payload_reaches_the_card_that_a_human_will_read(self):
        _tool_rule("create_pull_request", "ask")
        _tool_call(tool="create_pull_request", args={"b": 2, "a": 1})
        card = cp.holds._pending_payload()["holds"][0]
        # The canonical form: key order normalized, nothing dropped or truncated.
        self.assertEqual(card["args_json"], '{"a":1,"b":2}')

    def test_an_identical_retry_joins_instead_of_raising_a_second_card(self):
        # What keeps a retrying agent from filling the operator's queue with copies
        # of one question. Reformulated key order is the same question.
        _tool_rule("create_pull_request", "ask")
        first = _tool_call(tool="create_pull_request", args={"a": 1, "b": 2})
        again = _tool_call(tool="create_pull_request", args={"b": 2, "a": 1})
        self.assertEqual(again["resume_token"], first["resume_token"])
        self.assertTrue(again["joined"])
        self.assertEqual(len(cp.holds._list_tool_asks()), 1)

    def test_a_different_argument_is_a_different_ask(self):
        # The half that matters: an approval a human gave for one payload must never
        # execute another, so any difference in a VALUE has to open its own card.
        _tool_rule("create_pull_request", "ask")
        first = _tool_call(tool="create_pull_request", args={"title": "one"})
        other = _tool_call(tool="create_pull_request", args={"title": "two"})
        self.assertNotEqual(_ask_id(other), _ask_id(first))

    def test_one_sandbox_never_joins_another_sandboxs_ask(self):
        _tool_rule("create_pull_request", "ask")
        mine = _tool_call(tool="create_pull_request", args={"a": 1})
        theirs = _tool_call(tool="create_pull_request", args={"a": 1},
                            client="172.30.0.137")
        self.assertNotEqual(_ask_id(theirs), _ask_id(mine))

    def test_an_oversized_payload_is_denied_rather_than_shown_in_part(self):
        # Refused, not truncated: this payload is what a human is shown as the thing
        # they are approving, so the hidden tail would be exactly where anything
        # worth hiding went.
        _tool_rule("create_pull_request", "ask")
        answer = _tool_call(tool="create_pull_request",
                            args={"body": "x" * (cp.holds.TOOL_ARGS_MAX + 1)})
        self.assertEqual(answer["decision"], "deny")
        self.assertIn("ceiling", answer["reason"])
        self.assertNotIn("refusal", answer)
        self.assertNotIn("cap", answer)
        self.assertEqual(cp.holds._list_tool_asks(), [])

    def test_a_saturated_queue_denies_and_is_reported_in_the_one_banner(self):
        # Over a cap nothing raises a card, so the refusal is invisible in the queue
        # — which is what the saturation account exists to fix, unsplit across both
        # surfaces so an operator reads one banner rather than two.
        _tool_rule("create_pull_request", "ask")
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 1):
            self.assertEqual(
                _tool_call(tool="create_pull_request", args={"n": 1})["decision"],
                "ask")
            answer = _tool_call(tool="create_pull_request", args={"n": 2})
        self.assertEqual(answer["decision"], "deny")
        self.assertEqual(answer["refusal"], "busy")
        self.assertEqual(answer["cap"], "global")
        self.assertIn("fail-closed", answer["reason"])
        saturation = cp.holds._saturation()
        self.assertEqual(saturation["rejections"], 1)
        self.assertIn("tool asks", saturation["last_scope"])

    def test_a_per_client_flood_cannot_starve_the_other_sandbox(self):
        _tool_rule("create_pull_request", "ask")
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING_PER_CLIENT", 1):
            _tool_call(tool="create_pull_request", args={"n": 1})
            mine = _tool_call(tool="create_pull_request", args={"n": 2})
            theirs = _tool_call(tool="create_pull_request", args={"n": 3},
                                client="172.30.0.137")
        self.assertEqual(mine["decision"], "deny")
        self.assertEqual(theirs["decision"], "ask")

    def test_every_decision_is_audited_with_the_caller_and_its_class(self):
        # No governed path bypasses the log, and the record has to say WHICH
        # population called: this control plane is shared across sandboxes.
        _tool_rule("get_me", "allow")
        _tool_rule("create_pull_request", "ask")
        for kw, decision in (({}, "allow"),
                             ({"tool": "nope"}, "deny"),
                             ({"tool": "create_pull_request"}, "hold")):
            with mock.patch.object(cp.store, "_audit") as audited:
                _tool_call(**kw)
            with self.subTest(**kw):
                self.assertEqual(audited.call_args[0][0], decision)
                self.assertEqual(audited.call_args[1]["stage"], "tool-call")
                self.assertEqual(audited.call_args[1]["client"], CLASS_IP)
                self.assertEqual(audited.call_args[1]["client_class"], CLASS)

    def test_a_registered_ask_is_audited_as_a_hold_naming_its_id(self):
        # 'hold' rather than a new decision word: the vocabulary is shared with the
        # audit views, the filter facet and the page's <option> list, and "deferred to
        # a human" is what `hold` already means. The reason carries the difference.
        _tool_rule("create_pull_request", "ask")
        with mock.patch.object(cp.store, "_audit") as audited:
            answer = _tool_call(tool="create_pull_request", args={"n": 1})
        reason = audited.call_args[1]["reason"]
        self.assertIn(_ask_id(answer), reason)
        self.assertIn("nothing is blocked", reason)

    def test_the_audit_words_this_endpoint_writes_are_all_filterable(self):
        # The same coupling ``test_every_word_the_control_plane_writes_is_filterable``
        # asserts for the file as a whole, narrowed to the words added here — a new
        # decision word would be recorded, rendered, and quietly unfilterable.
        self.assertLessEqual({"allow", "deny", "hold"}, set(cp.audit.KINDS))

    def test_an_ask_answer_carries_the_grant_window_and_nothing_else_does(self):
        # The held result is where the agent plans its return, so the window an
        # approval stays redeemable travels with the ask. Allow and deny release or
        # refuse at once: there is no grant to wait on.
        _tool_rule("create_pull_request", "ask")
        answer = _tool_call(tool="create_pull_request", args={"title": "x"})
        self.assertEqual(answer["decision"], "ask")
        self.assertEqual(answer["grant_window"], cp.holds.TOOL_GRANT_TIMEOUT)
        _tool_rule("get_me", "allow")
        _tool_rule("delete_file", "deny")
        for tool in ("get_me", "delete_file"):
            with self.subTest(tool=tool):
                self.assertNotIn("grant_window", _tool_call(tool=tool))


def _pin(pins, tool="create_pull_request", server="mcp-github", expires_at=None,
         schema_digest=_SCHEMA, approval_id="a1", sandbox=_SBX):
    """Write a pin as the card would, and return its id: a row in place before the
    card under test is answered. A timed one answers ``sandbox``, a permanent one
    every sandbox."""
    with cp.store._connect() as conn:
        pin_id = conn.execute(
            "INSERT INTO tool_pins(server, tool, pins_json, approval_id, created_at, "
            "granted_by, expires_at, schema_digest, sandbox) "
            "VALUES (?,?,?,?, 0, 'peer=172.31.0.3', ?, ?, ?)",
            (server, tool, cp.policy._canonical_pins(pins), approval_id, expires_at,
             schema_digest, "" if expires_at is None else sandbox)).lastrowid
        conn.commit()
    return pin_id


_PINNED = {"owner": "acme", "repo": "dockade"}
_PR_ARGS = {**_PINNED, "title": "t", "body": "b", "head": "topic", "base": "main"}


class SandboxIdAskTests(_ToolBridgeTestCase):
    """The id a sandbox sends (claude-sandbox/tier-setup.sh mints it, the gateway
    relays it): recorded on the ask, in its join key, and shown to the operator as
    its first 8 characters only. A permanent pin's answer does not read it
    (``SandboxScopedPinFromCardTests`` has the timed pins, which do)."""

    audits = True
    # No 8 characters repeat at another offset, so a prefix cut from anywhere but the
    # start is a different string.
    A = "0123456789abcdeffedcba9876543210"
    B = "13579bdf02468aceeca86420fdb97531"

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")

    @staticmethod
    def _stored(answer):
        with cp.store._connect() as conn:
            return conn.execute("SELECT sandbox FROM tool_approvals WHERE id=?",
                                (_ask_id(answer),)).fetchone()["sandbox"]

    @staticmethod
    def _hold_reason(answer):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT reason FROM audit WHERE kind='hold' AND approval_id=? "
                "ORDER BY id DESC", (_ask_id(answer),)).fetchone()["reason"]

    def _call(self, sandbox):
        return _tool_call(tool="create_pull_request", args=_PR_ARGS, sandbox=sandbox)

    def test_two_ids_on_one_client_and_the_same_arguments_raise_two_cards(self):
        a, b = self._call(self.A), self._call(self.B)
        self.assertFalse(b["joined"])
        self.assertNotEqual(_ask_id(a), _ask_id(b))
        self.assertEqual((self._stored(a), self._stored(b)), (self.A, self.B))
        self.assertEqual([c["sandbox_prefix"] for c in cp.holds._list_tool_asks()],
                         [self.A[:8], self.B[:8]])

    def test_the_same_id_joins_and_no_id_does_not(self):
        first = self._call(self.A)
        again = self._call(self.A)
        self.assertTrue(again["joined"])
        self.assertEqual(_ask_id(again), _ask_id(first))
        self.assertFalse(self._call(None)["joined"])

    def test_an_id_not_in_the_shape_is_no_id(self):
        none = self._call(None)
        self.assertIsNone(self._stored(none))
        for bad in (self.A.upper(), self.A[:-1], self.A + "0", self.A[:-1] + "g",
                    self.A + "\n", "", 7):
            with self.subTest(bad=bad):
                answer = self._call(bad)
                # Joins the card with no id, so it was stored as none.
                self.assertEqual(_ask_id(answer), _ask_id(none))
                self.assertNotIn("from sandbox", self._hold_reason(answer))

    def test_the_hold_audit_names_the_prefix_and_never_the_whole_id(self):
        reason = self._hold_reason(self._call(self.A))
        self.assertIn(f"from sandbox {self.A[:8]}", reason)
        self.assertNotIn(self.A[:9], reason)
        self.assertNotIn("from sandbox", self._hold_reason(self._call(None)))

    def test_the_operators_queue_carries_the_prefix_and_never_the_whole_id(self):
        self._call(self.A)
        self._call(None)
        payload = json.dumps(cp.holds._pending_payload())
        self.assertNotIn(self.A[:9], payload)
        self.assertEqual([c["sandbox_prefix"] for c in cp.holds._list_tool_asks()],
                         [self.A[:8], None])

    def test_a_permanent_pin_answers_every_sandbox(self):
        _pin(_PINNED)
        for sandbox in (self.A, self.B, None):
            with self.subTest(sandbox=sandbox):
                self.assertEqual(self._call(sandbox)["decision"], "allow")


class PinnedAllowBridgeTests(_ToolBridgeTestCase):
    """``/tool/authorize`` with a pin: the call runs without a card, and the record
    says which pin answered it."""

    audits = True

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")
        self.pin_id = _pin(_PINNED)

    def test_a_pinned_call_is_allowed_and_raises_no_card(self):
        answer = _tool_call(tool="create_pull_request", args=_PR_ARGS)
        self.assertEqual(answer["decision"], "allow")
        self.assertNotIn("approval_id", answer)
        self.assertEqual(cp.holds._list_tool_asks(), [])

    def test_the_record_names_the_pin_and_carries_its_card(self):
        _tool_call(tool="create_pull_request", args=_PR_ARGS)
        with cp.store._connect() as conn:
            row = conn.execute("SELECT kind, stage, server, tool, approval_id, reason "
                               "FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual((row["kind"], row["stage"], row["server"], row["tool"]),
                         ("allow", "tool-call", "mcp-github", "create_pull_request"))
        self.assertEqual(row["approval_id"], "a1")
        self.assertIn(f"by pin {self.pin_id}", row["reason"])
        # Field names, never values: the values are agent-authored.
        self.assertNotIn("dockade", row["reason"])

    def test_a_call_that_misses_the_pin_raises_a_card_as_before(self):
        answer = _tool_call(tool="create_pull_request",
                            args={**_PR_ARGS, "repo": "widgets"})
        self.assertEqual(answer["decision"], "ask")
        self.assertEqual(len(cp.holds._list_tool_asks()), 1)

    def test_a_payload_too_large_for_a_card_is_not_offered_to_the_pins(self):
        # The card refuses it rather than show it in part, and a pin answers only what
        # a card could have.
        answer = _tool_call(tool="create_pull_request",
                            args={**_PR_ARGS, "body": "x" * cp.holds.TOOL_ARGS_MAX})
        self.assertEqual(answer["decision"], "deny")
        self.assertIn("ceiling", answer["reason"])

    def test_a_payload_at_the_ceiling_is_still_answered(self):
        args = {**_PR_ARGS, "body": ""}
        args["body"] = "x" * (cp.holds.TOOL_ARGS_MAX - len(cp.holds._canonical_args(args)))
        self.assertEqual(len(cp.holds._canonical_args(args)), cp.holds.TOOL_ARGS_MAX)
        self.assertEqual(_tool_call(tool="create_pull_request", args=args)["decision"],
                         "allow")


class PinAuditApprovalIdTests(_ToolBridgeTestCase):
    """What a pin allowed, and the pin's revoke, carry the card the pin was granted
    from, so searching that card's id finds them beside the card's own rows."""

    audits = True
    CARD = "d" * 32
    LATER = "e" * 32

    def setUp(self):
        super().setUp()
        self.rule_id = _tool_rule("create_pull_request", "ask").body["id"]

    def _found(self, card):
        """What searching ``card`` finds, as (kind, stage, approval_id)."""
        return sorted((r["kind"], r["stage"], r["approval_id"])
                      for r in cp.api_views.api_audit_events(q=card)["rows"])

    def _calls(self):
        """The tool-call rows, oldest first, as (kind, approval_id)."""
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(
                "SELECT kind, approval_id FROM audit WHERE stage='tool-call' "
                "ORDER BY id").fetchall()]

    def test_searching_a_card_id_finds_the_calls_its_pin_allowed(self):
        card = _ask_id(_tool_call(tool="create_pull_request", args=_PR_ARGS))
        _resolve(card, "allow_pinned", pins=["owner", "repo"])
        self.assertTrue(_claim(card).body["ok"])
        for title in ("another", "a third"):
            self.assertEqual(_tool_call(tool="create_pull_request",
                                        args={**_PR_ARGS, "title": title})["decision"],
                             "allow")
        self.assertEqual(self._found(card),
                         [("allow", "tool-ask", card), ("allow", "tool-call", card),
                          ("allow", "tool-call", card), ("allow", "tool-resume", card),
                          ("create", "tool-policy", card), ("hold", "tool-call", card)])

    def test_a_call_the_pin_does_not_answer_is_not_credited_to_it(self):
        _pin(_PINNED, approval_id=self.CARD)
        missed = _ask_id(_tool_call(tool="create_pull_request",
                                    args={**_PR_ARGS, "repo": "widgets"}))
        _edit_tool_rule(self.rule_id, "allow")
        _tool_call(tool="create_pull_request", args=_PR_ARGS)
        # The miss raised its own card and names it; the rule decided the last call.
        self.assertEqual(self._calls(), [("hold", missed), ("allow", None)])

    def test_revoking_a_live_pin_names_its_card(self):
        pin_id = _pin(_PINNED, approval_id=self.CARD)
        _tool_call(tool="create_pull_request", args=_PR_ARGS)
        cp.api_mcp.revoke_mcp_pin(pin_id, _FakeRequest())
        self.assertEqual(self._found(self.CARD),
                         [("allow", "tool-call", self.CARD),
                          ("revoke", "tool-policy", self.CARD)])

    def test_removing_an_expired_pin_names_its_card(self):
        pin_id = _pin(_PINNED, expires_at=time.time() - 3600, approval_id=self.CARD)
        cp.api_mcp.revoke_mcp_pin(pin_id, _FakeRequest())
        [row] = cp.api_views.api_audit_events(q=self.CARD)["rows"]
        self.assertEqual((row["kind"], row["approval_id"]), ("revoke", self.CARD))
        self.assertIn(f"expired pin {pin_id} removed", row["reason"])

    def test_the_glance_folds_one_pins_allows_and_splits_on_a_new_card(self):
        # A pin's allows are one human decision, so they fold; the pin rebound from
        # a later card is a second decision, so its allows are a line of their own.
        pin_id = _pin(_PINNED, approval_id=self.CARD)
        for _ in range(2):
            _tool_call(tool="create_pull_request", args=_PR_ARGS)

        def allow_lines():
            with cp.store._connect() as conn:
                return sorted(r["n"] for r in cp.audit.grouped(
                    conn, 50, cp.audit.parse(), 500)
                    if r["kind"] == "allow" and r["stage"] == "tool-call")

        self.assertEqual(allow_lines(), [2])
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET approval_id=? WHERE id=?",
                         (self.LATER, pin_id))
            conn.commit()
        _tool_call(tool="create_pull_request", args=_PR_ARGS)
        self.assertEqual(allow_lines(), [1, 2])


class PinCallTokenTests(_ToolBridgeTestCase):
    """A call a pin answered gets a call token, the handle the gateway writes on its
    outcome line and ingest maps back to the pin's card: so searching a card's id
    finds how its pin's calls ended as well as that they were allowed."""

    audits = True
    CARD = "d" * 32

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")

    @staticmethod
    def _tokens():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT token, approval_id, server, tool, client FROM tool_call_tokens "
                "ORDER BY created_at")]

    def test_a_pinned_allow_returns_a_fresh_call_token_per_call(self):
        _pin(_PINNED, approval_id=self.CARD)
        answers = [_tool_call(tool="create_pull_request", args=_PR_ARGS)
                   for _ in range(2)]
        tokens = [a["call_token"] for a in answers]
        for token in tokens:
            self.assertRegex(token, r"\A[0-9a-f]{32}\Z")
        self.assertNotEqual(tokens[0], tokens[1])
        self.assertEqual(self._tokens(), [
            {"token": t, "approval_id": self.CARD, "server": "mcp-github",
             "tool": "create_pull_request", "client": CLASS_IP} for t in tokens])
        # The card's id stays here: neither the answer nor the audit trail has it
        # beside the token, nor the token at all.
        self.assertNotIn(self.CARD, json.dumps(answers))
        with cp.store._connect() as conn:
            stored = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit")])
        for token in tokens:
            self.assertNotIn(token, stored)

    def test_of_two_met_pins_the_answering_ones_card_is_minted(self):
        # The permanent pin comes first but was made under another digest, so it does
        # not answer; the timed one does, and the token names its card.
        _pin({"owner": "acme"}, approval_id="e" * 32, schema_digest="6d" * 32)
        _pin(_PINNED, approval_id=self.CARD, expires_at=time.time() + 600)
        answer = _tool_call(tool="create_pull_request", args=_PR_ARGS)
        self.assertEqual(answer["decision"], "allow")
        self.assertEqual([r["approval_id"] for r in self._tokens()], [self.CARD])

    def test_nothing_but_a_pin_mints_one(self):
        _pin(_PINNED, approval_id=self.CARD)
        _tool_rule("get_me", "allow")
        _tool_rule("delete_repo", "deny")
        cases = {
            "rule allow": lambda: _tool_call(tool="get_me"),
            "rule deny": lambda: _tool_call(tool="delete_repo"),
            "ask": lambda: _tool_call(tool="create_pull_request",
                                      args={**_PR_ARGS, "repo": "widgets"}),
            "unencodable deny": lambda: _tool_call(tool="create_pull_request",
                                                   args=_PR_ARGS,
                                                   client=CLASS_IP + "\ud800"),
            "oversized deny": lambda: _tool_call(
                tool="create_pull_request",
                args={**_PR_ARGS, "body": "x" * cp.holds.TOOL_ARGS_MAX}),
            "cap-refusal deny": self._over_cap,
        }
        for name, ask in cases.items():
            with self.subTest(name):
                with cp.store._connect() as conn:
                    conn.execute("DELETE FROM tool_call_tokens")
                    conn.commit()
                answer = ask()
                self.assertNotIn("call_token", answer)
                self.assertEqual(self._tokens(), [])

    def _over_cap(self):
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 0):
            answer = _tool_call(tool="create_pull_request",
                                args={**_PR_ARGS, "repo": "elsewhere"})
        self.assertEqual(answer["decision"], "deny")
        return answer

    def test_a_failed_mint_fails_the_answer_and_audits_no_allow(self):
        # As a failed audit write does: the gateway gets an error, and refuses.
        _pin(_PINNED, approval_id=self.CARD)
        failing = mock.patch.object(
            cp.store, "_mint_call_token",
            side_effect=sqlite3.OperationalError("disk I/O error"))
        with failing, self.assertRaises(sqlite3.OperationalError):
            _tool_call(tool="create_pull_request", args=_PR_ARGS)
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM audit WHERE kind='allow'").fetchone()[0], 0)

    def _drain_outcomes(self, *calls):
        """Write an outcome line per ``(status, call_token)`` through the gateway's own
        ``outcomes.record``, as the gateway would for a call to create_pull_request
        from ``CLASS_IP``, and drain them into the store."""
        path = os.path.join(_TMP, f"outcomes-{self.id()}.jsonl")
        outcomes = load_outcomes({"GATEWAY_AUDIT_LOG": path})
        with contextlib.redirect_stdout(io.StringIO()):
            outcomes.setup()
            try:
                for status, call_token in calls:
                    outcomes.record(status, "mcp-github", "create_pull_request",
                                    call_token=call_token, client=CLASS_IP)
            finally:
                for handler in list(outcomes.logger.handlers):
                    outcomes.logger.removeHandler(handler)
                    handler.close()
            stream = next(s for s in cp.ingest.STREAMS if s.name == "tool outcomes")
            self.addCleanup(setattr, stream, "path", stream.path)
            stream.path = path
            cp.ingest._drain(stream)

    def test_a_cards_search_finds_its_pins_calls_and_how_they_ended(self):
        card = _ask_id(_tool_call(tool="create_pull_request", args=_PR_ARGS))
        _resolve(card, "allow_pinned", pins=["owner", "repo"])
        answers = [_tool_call(tool="create_pull_request",
                              args={**_PR_ARGS, "title": title})
                   for title in ("another", "a third")]
        self.assertEqual([a["decision"] for a in answers], ["allow", "allow"])
        self._drain_outcomes(*[(status, a["call_token"]) for status, a in
                               zip(("ok", "tool-error"), answers)])
        found = sorted((r["kind"], r["stage"], r["status"], r["approval_id"])
                       for r in cp.api_views.api_audit_events(q=card)["rows"])
        self.assertEqual(found, [
            ("allow", "tool-ask", None, card), ("allow", "tool-call", None, card),
            ("allow", "tool-call", None, card), ("create", "tool-policy", None, card),
            ("hold", "tool-call", None, card),
            ("outcome", "tool-result", "ok", card),
            ("outcome", "tool-result", "tool-error", card)])
        self.assertEqual(self._tokens(), [])

    def test_the_glance_folds_a_pins_outcomes_apart_from_rule_allowed_ones(self):
        # A pin's outcomes are one human decision and fold under its card's id; the
        # same tool allowed by a rule folds on its own, under none.
        _pin(_PINNED, approval_id=self.CARD)
        tokens = [_tool_call(tool="create_pull_request", args=_PR_ARGS)["call_token"]
                  for _ in range(2)]
        self._drain_outcomes(("ok", tokens[0]), ("ok", tokens[1]), ("ok", None))
        with cp.store._connect() as conn:
            lines = sorted(r["n"] for r in cp.audit.grouped(
                conn, 50, cp.audit.parse(), 500) if r["kind"] == "outcome")
        self.assertEqual(lines, [1, 2])


class McpPinTests(_CPTestCase):
    """``/api/mcp/pins`` and taking a pin back, and what a pin does to its rule's
    verbs."""

    audits = True

    def setUp(self):
        super().setUp()
        _register()
        _enable()
        self.rule_id = _tool_rule("create_pull_request", "ask").body["id"]
        self.pin_id = _pin(_PINNED)

    def _edit_rule(self, action):
        return _edit_tool_rule(self.rule_id, action)

    def _decides(self):
        return {p["id"]: p["decides"] for p in cp.api_mcp.api_mcp_pins()}

    def test_the_view_serves_the_pin_set_and_its_provenance(self):
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertEqual(served["pins"], _PINNED)
        # As stored, for the page to show without a parse that rounds large integers.
        self.assertEqual(served["pins_json"], cp.policy._canonical_pins(_PINNED))
        self.assertEqual((served["server"], served["tool"], served["rule"]),
                         ("mcp-github", "create_pull_request", "ask"))
        self.assertEqual(served["approval_id"], "a1")
        self.assertIsNone(served["expires_at"])
        self.assertTrue(served["decides"])

    def test_the_view_says_a_pin_decides_only_when_the_decision_would_read_it(self):
        for action in ("allow", "deny"):
            with self.subTest(action=action):
                self._edit_rule(action)
                self.assertEqual(self._decides(), {self.pin_id: False})
        self._edit_rule("ask")
        self.assertEqual(self._decides(), {self.pin_id: True})
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        self.assertEqual(self._decides(), {self.pin_id: False})

    def test_a_blob_pins_json_serves_the_placeholder_and_revokes_by_id(self):
        utf8_pin = cp.policy._canonical_pins(
            {"owner": "acme", "repo": "widgets"}).encode("utf-8")
        utf16_pin = cp.policy._canonical_pins(
            {"owner": "acme", "repo": "other"}).encode("utf-16")
        cases = [("non_utf8", b"\x80\xff"), ("utf8_json", utf8_pin),
                 ("utf16_json", utf16_pin)]
        inserted = []
        with cp.store._connect() as conn:
            for name, raw in cases:
                pid = conn.execute(
                    "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                    "created_at, granted_by, expires_at, schema_digest, sandbox) "
                    "VALUES ('mcp-github', 'create_pull_request', ?, ?, 0, "
                    "'test', NULL, ?, '')",
                    (raw, f"blob-{name}", _SCHEMA)).lastrowid
                inserted.append((name, pid))
            conn.commit()
        served = cp.api_mcp.api_mcp_pins()
        # Whole reply must serialize cleanly to JSON even with a non-UTF-8 BLOB row.
        json.dumps(served)
        by_id = {p["id"]: p for p in served}
        sound = by_id[self.pin_id]
        self.assertEqual(sound["pins"], _PINNED)
        self.assertEqual(sound["pins_json"], cp.policy._canonical_pins(_PINNED))
        self.assertTrue(sound["decides"])
        for name, pid in inserted:
            with self.subTest(case=name):
                row = by_id[pid]
                self.assertEqual(row["id"], pid)
                self.assertEqual(row["pins_json"], cp.api_mcp._PIN_NOT_TEXT)
                self.assertIsNone(row["pins"])
                self.assertFalse(row["decides"])
                resp = cp.api_mcp.revoke_mcp_pin(pid, _FakeRequest())
                self.assertEqual(resp.status_code, 200)
                self.assertIn("an unreadable pin set", self._revoke_reason())
                remaining = {p["id"] for p in cp.api_mcp.api_mcp_pins()}
                self.assertNotIn(pid, remaining)
        self.assertEqual([p["id"] for p in cp.api_mcp.api_mcp_pins()], [self.pin_id])

    def test_an_unreadable_row_is_listed_as_deciding_nothing(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET pins_json='{}' WHERE id=?",
                         (self.pin_id,))
            conn.commit()
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertIsNone(served["pins"])
        self.assertEqual(served["pins_json"], "{}")
        self.assertFalse(served["decides"])

    def test_a_deeply_nested_row_is_unreadable_in_view_and_revoke(self):
        for raw in ("[" * 200000, b"[" * 200000):
            with self.subTest(kind=type(raw).__name__):
                with cp.store._connect() as conn:
                    pin_id = conn.execute(
                        "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                        "created_at, granted_by, expires_at, schema_digest, sandbox) "
                        "VALUES ('mcp-github', 'create_pull_request', ?, 'deep', 0, "
                        "'test', NULL, ?, '')",
                        (raw, _SCHEMA)).lastrowid
                    conn.commit()
                [served] = [p for p in cp.api_mcp.api_mcp_pins()
                            if p["id"] == pin_id]
                self.assertIsNone(served["pins"])
                self.assertEqual(served["pins_json"],
                                 raw if isinstance(raw, str)
                                 else cp.api_mcp._PIN_NOT_TEXT)
                self.assertFalse(served["decides"])
                resp = cp.api_mcp.revoke_mcp_pin(pin_id, _FakeRequest())
                self.assertEqual(resp.status_code, 200)
                self.assertIn("an unreadable pin set", self._revoke_reason())
                self.assertIn(f"pin {pin_id} revoked", self._revoke_reason())

    def test_editing_the_rule_keeps_its_pins(self):
        self._edit_rule("deny")
        self._edit_rule("ask")
        self.assertEqual(
            _tool_call(tool="create_pull_request", args=_PR_ARGS)["decision"], "allow")

    def test_revoking_a_pin_sends_its_calls_back_to_a_card(self):
        resp = cp.api_mcp.revoke_mcp_pin(self.pin_id, _FakeRequest())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(cp.api_mcp.api_mcp_pins(), [])
        self.assertEqual(
            _tool_call(tool="create_pull_request", args=_PR_ARGS)["decision"], "ask")

    def test_a_revoked_pin_is_audited_with_its_fields_and_actor(self):
        cp.api_mcp.revoke_mcp_pin(self.pin_id, _FakeRequest())
        with cp.store._connect() as conn:
            row = conn.execute("SELECT kind, stage, tool, actor, reason FROM audit "
                               "WHERE kind='revoke' ORDER BY id DESC LIMIT 1").fetchone()
        self.assertEqual((row["kind"], row["stage"], row["tool"]),
                         ("revoke", "tool-policy", "create_pull_request"))
        self.assertIsNotNone(row["actor"])
        self.assertNotIn("peer=", row["reason"])
        self.assertIn(f"pin {self.pin_id}", row["reason"])
        self.assertIn("owner, repo", row["reason"])

    def test_revoking_an_unknown_pin_is_a_404(self):
        self.assertEqual(
            cp.api_mcp.revoke_mcp_pin(self.pin_id + 1, _FakeRequest()).status_code, 404)

    def test_revoking_an_id_sqlite_cannot_hold_is_a_404(self):
        for bad in (*_OUT_OF_RANGE, *_RANGE_ENDS):
            with self.subTest(pin_id=bad):
                resp = cp.api_mcp.revoke_mcp_pin(bad, _FakeRequest())
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.body, {"ok": False, "detail": "unknown pin"})
        self.assertEqual([p["id"] for p in cp.api_mcp.api_mcp_pins()], [self.pin_id])

    def _expire(self, pin_id, offset):
        """Make the pin timed, ``offset`` seconds from now, and so scoped to a
        sandbox, as the CHECK pairing the two requires."""
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET expires_at=?, sandbox=? WHERE id=?",
                         (time.time() + offset, _SBX, pin_id))
            conn.commit()

    def _revoke_reason(self):
        with cp.store._connect() as conn:
            return conn.execute("SELECT reason FROM audit WHERE kind='revoke' "
                                "ORDER BY id DESC LIMIT 1").fetchone()["reason"]

    def test_the_view_serves_a_timed_pins_deadline_and_leaves_out_an_expired_one(self):
        deadline = time.time() + 600
        self._expire(self.pin_id, 600)
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertAlmostEqual(served["expires_at"], deadline, delta=5)
        self._expire(self.pin_id, -3600)
        self.assertEqual(cp.api_mcp.api_mcp_pins(), [])

    def test_revoking_a_timed_pin_names_the_time_it_had_left(self):
        self._expire(self.pin_id, 7200)
        resp = cp.api_mcp.revoke_mcp_pin(self.pin_id, _FakeRequest())
        self.assertTrue(resp.body["was_live"])
        # And which sandbox it answered, by prefix only, as its creation said.
        self.assertIn(f"revoked with 1h59m left, sandbox {_SBX[:8]} only; ",
                      self._revoke_reason())
        self.assertNotIn(_SBX[:9], self._revoke_reason())

    def test_revoking_an_expired_pin_says_it_had_already_stopped(self):
        # The page listed it before it lapsed; the click still removes it.
        self._expire(self.pin_id, -3600)
        resp = cp.api_mcp.revoke_mcp_pin(self.pin_id, _FakeRequest())
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.body["was_live"])
        self.assertIn("expired pin", self._revoke_reason())

    def test_a_live_timed_pin_holds_its_rule_as_a_permanent_one_does(self):
        self._expire(self.pin_id, 600)
        self.assertEqual(
            cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest()).status_code, 409)

    def test_a_refused_rule_revoke_counts_only_live_pins_and_keeps_the_lapsed_one(self):
        lapsed = _pin({"owner": "acme"}, expires_at=time.time() - 3600)
        refused = cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest())
        self.assertEqual((refused.status_code, refused.body["tool_pins"]), (409, 1))
        with cp.store._connect() as conn:
            ids = {r["id"] for r in conn.execute("SELECT id FROM tool_pins")}
        self.assertEqual(ids, {self.pin_id, lapsed})

    def test_a_pin_at_its_deadline_has_stopped_answering(self):
        # `> now`, not `>=`, in the decision and the view alike.
        deadline = time.time() + 600
        self._expire(self.pin_id, 600)
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET expires_at=?", (deadline,))
            conn.commit()
        with mock.patch("time.time", return_value=deadline):
            self.assertEqual(cp.api_mcp.api_mcp_pins(), [])
            self.assertEqual(cp.policy._decide_tool(
                "mcp-github", "create_pull_request", _PR_ARGS, _SCHEMA,
                _SBX)[0], "ask")

    def test_a_live_timed_pin_answers_again_when_its_rule_asks_again(self):
        # Editing the rule keeps its pins, and a timed one keeps its deadline.
        self._expire(self.pin_id, 600)
        self._edit_rule("deny")
        self.assertEqual(
            _tool_call(tool="create_pull_request", args=_PR_ARGS)["decision"], "deny")
        self._edit_rule("ask")
        self.assertEqual(
            _tool_call(tool="create_pull_request", args=_PR_ARGS)["decision"], "allow")

    def test_a_deadline_that_is_not_a_number_cannot_be_stored(self):
        # SQLite orders text above every number, so a text deadline would read as live
        # in every query on this table. The column refuses it, hand edits included.
        with cp.store._connect() as conn:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                conn.execute("UPDATE tool_pins SET expires_at='2099-01-01', "
                             "sandbox=?", (_SBX,))
            # A number written as text is a number: the column's REAL affinity.
            conn.execute("UPDATE tool_pins SET expires_at='4102444800', sandbox=?",
                         (_SBX,))
            self.assertEqual(conn.execute(
                "SELECT typeof(expires_at) FROM tool_pins").fetchone()[0], "real")

    def test_expired_pins_do_not_hold_their_rule_and_go_with_it(self):
        # An expired pin cannot come back with the next `ask` rule, so it holds
        # nothing back; a pin on another tool is not touched.
        _tool_rule("update_pull_request", "ask")
        other = _pin(_PINNED, tool="update_pull_request", expires_at=time.time() - 3600)
        self._expire(self.pin_id, -3600)
        self.assertEqual(
            cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest()).status_code, 200)
        with cp.store._connect() as conn:
            left = [r["id"] for r in conn.execute("SELECT id FROM tool_pins")]
        self.assertEqual(left, [other])
        with cp.store._connect() as conn:
            reason = conn.execute("SELECT reason FROM audit WHERE kind='revoke' "
                                  "ORDER BY id DESC LIMIT 1").fetchone()["reason"]
        self.assertIn("1 expired pin(s) removed with it", reason)

    def test_a_rule_with_pins_cannot_be_revoked_until_they_are(self):
        # A pin left behind would come back, unasked, with the next `ask` rule for
        # the same tool.
        refused = cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest())
        self.assertEqual(refused.status_code, 409)
        self.assertEqual(refused.body["tool_pins"], 1)
        self.assertEqual(cp.policy._decide_tool("mcp-github",
                                                "create_pull_request")[0], "ask")
        cp.api_mcp.revoke_mcp_pin(self.pin_id, _FakeRequest())
        self.assertEqual(
            cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest()).status_code, 200)


class PinFromCardTests(_ToolBridgeTestCase):
    """``allow_pinned``: allowing a tool ask and pinning the fields an operator ticked,
    so that later calls carrying the same values run without a card."""

    audits = True

    def setUp(self):
        super().setUp()
        self.rule_id = _tool_rule("create_pull_request", "ask").body["id"]
        self.ask = _ask_id(_tool_call(tool="create_pull_request", args=_PR_ARGS))

    def _pin_rows(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT server, tool, pins_json, approval_id, granted_by "
                "FROM tool_pins ORDER BY id")]

    def test_the_card_offers_what_resolve_will_accept(self):
        [card] = cp.holds._pending_payload()["holds"]
        options = card["pin_options"]
        self.assertIsNone(options["refused"])
        self.assertEqual({o["field"] for o in options["fields"]}, set(_PR_ARGS))

    def test_pinning_allows_this_call_and_answers_the_next_one(self):
        resp = _resolve(self.ask, "allow_pinned", pins=["owner", "repo"])
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["pin"]["fields"], ["owner", "repo"])
        self.assertTrue(resp.body["pin"]["created"])
        self.assertEqual(cp.holds._get_tool_ask(self.ask)["status"], "allowed")
        self.assertTrue(_claim(self.ask).body["ok"])
        # A different PR on the same repository runs without a card.
        later = _tool_call(tool="create_pull_request",
                           args={**_PR_ARGS, "title": "another", "head": "other"})
        self.assertEqual(later["decision"], "allow")

    def test_the_values_come_from_the_stored_ask_and_the_pin_names_its_card(self):
        _resolve(self.ask, "allow_pinned", pins=["repo"])
        [pin] = self._pin_rows()
        self.assertEqual(pin["pins_json"], cp.policy._canonical_pins({"repo": "dockade"}))
        self.assertEqual((pin["approval_id"], pin["tool"]),
                         (self.ask, "create_pull_request"))
        self.assertTrue(pin["granted_by"])

    def test_a_field_the_ask_does_not_offer_is_refused_and_nothing_is_written(self):
        for pins in (["reviewers"], ["owner", "nope"], [], ["owner", "owner"], "owner",
                     [{"owner": "x"}], None):
            with self.subTest(pins=pins):
                self.assertEqual(
                    _resolve(self.ask, "allow_pinned", pins=pins).status_code, 400)
        self.assertEqual(cp.holds._get_tool_ask(self.ask)["status"], "pending")
        self.assertEqual(self._pin_rows(), [])

    def test_pins_on_any_other_action_are_refused(self):
        for action in ("allow", "deny"):
            with self.subTest(action=action):
                self.assertEqual(
                    _resolve(self.ask, action, pins=["owner"]).status_code, 400)
        self.assertEqual(cp.holds._get_tool_ask(self.ask)["status"], "pending")

    def test_a_rule_moved_while_the_card_was_pending_refuses_the_pin_only(self):
        for action in ("deny", "allow"):
            with self.subTest(action=action):
                _edit_tool_rule(self.rule_id, action)
                resp = _resolve(self.ask, "allow_pinned", pins=["owner"])
                self.assertEqual(resp.status_code, 409)
                self.assertTrue(resp.body["pin_refused"])
                self.assertIn(f"is ruled '{action}'", resp.body["detail"])
        self.assertEqual(self._pin_rows(), [])
        # The card is still decidable, and a plain allow still works.
        self.assertEqual(_resolve(self.ask, "allow").status_code, 200)

    def test_a_pin_already_in_place_allows_the_call_and_writes_nothing(self):
        _resolve(self.ask, "allow_pinned", pins=["owner", "repo"])
        second = _ask_id(_tool_call(tool="create_pull_request",
                            args={**_PR_ARGS, "repo": "widgets"}))
        # The same values as the first pin, from a call it did not answer.
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET pins_json=?",
                         (cp.policy._canonical_pins({"owner": "acme",
                                                     "repo": "widgets"}),))
            conn.commit()
        resp = _resolve(second, "allow_pinned", pins=["owner", "repo"])
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.body["pin"]["created"])
        self.assertEqual(len(self._pin_rows()), 1)

    def test_an_answered_card_cannot_be_pinned(self):
        _resolve(self.ask, "deny")
        resp = _resolve(self.ask, "allow_pinned", pins=["owner"])
        self.assertEqual(resp.status_code, 409)
        self.assertNotIn("pin_refused", resp.body)
        self.assertEqual(self._pin_rows(), [])

    def test_the_record_has_the_answer_and_the_policy_write_under_one_id(self):
        _resolve(self.ask, "allow_pinned", pins=["owner", "repo"])
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, stage, actor, reason FROM audit WHERE approval_id=? "
                "AND stage IN ('tool-ask', 'tool-policy') ORDER BY id", (self.ask,))]
        self.assertEqual([(r["kind"], r["stage"]) for r in rows],
                         [("allow", "tool-ask"), ("create", "tool-policy")])
        for row in rows:
            self.assertIn("owner, repo", row["reason"])
            self.assertIsNotNone(row["actor"])
            self.assertNotIn("acme", row["reason"])


def _loads_recursing_on(marker, after=0, real=json.loads):
    """``json.loads`` that raises RecursionError on text holding ``marker``, once it has
    parsed ``after`` such texts, and parses every other: the patch is module-wide, so
    the bridge's own parses go through it. The depth at which the real parser gives up
    is the interpreter's, so a test proving a catch raises the error."""
    seen = 0

    def loads(s, *a, **kw):
        nonlocal seen
        if marker in (s.decode("utf-8", "replace") if isinstance(s, bytes) else s):
            seen += 1
            if seen > after:
                raise RecursionError("maximum recursion depth exceeded")
        return real(s, *a, **kw)
    return loads


class UnparseableArgsCardTests(_ToolBridgeTestCase):
    """A pending ask whose stored ``args_json`` was edited by hand or corrupted costs its
    own card's pin options, never the queue, its stream or the other cards."""

    MARKED = '{"owner":"too-deep"}'

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")
        self.good = _ask_id(_tool_call(tool="create_pull_request", args=_PR_ARGS))
        self.bad = _ask_id(_tool_call(tool="create_pull_request",
                                      args={**_PR_ARGS, "repo": "widgets"}))

    def _store(self, value):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET args_json=? WHERE id=?",
                         (value, self.bad))
            conn.commit()

    def _recursing(self, **kw):
        return mock.patch.object(cp.policy.json, "loads",
                                 _loads_recursing_on("too-deep", **kw))

    def _cards(self):
        """The queue's cards by id, once it has serialised as the stream sends it."""
        payload = cp.holds._pending_payload()
        json.dumps(payload)
        return {card["id"]: card for card in payload["holds"]}

    def _pin_rows(self):
        with cp.store._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM tool_pins").fetchone()[0]

    def _assert_only_the_bad_card_loses_its_pins(self, cards):
        self.assertEqual(set(cards), {self.good, self.bad})
        good = cards[self.good]["pin_options"]
        self.assertIsNone(good["refused"])
        self.assertEqual({o["field"] for o in good["fields"]}, set(_PR_ARGS))
        bad = cards[self.bad]["pin_options"]
        self.assertEqual((bad["fields"], bad["unpinnable"], bad["stale"]), ([], [], []))
        self.assertEqual(bad["refused"], cp.policy.NOT_AN_OBJECT)

    def _assert_pinning_the_bad_card_is_refused(self):
        resp = _resolve(self.bad, "allow_pinned", pins=["owner"])
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.body["detail"], cp.policy.NOT_AN_OBJECT)
        self.assertEqual(cp.holds._get_tool_ask(self.bad)["status"], "pending")
        self.assertEqual(self._pin_rows(), 0)

    def test_arguments_too_deep_to_parse_cost_one_card(self):
        for value in (self.MARKED, self.MARKED.encode()):
            with self.subTest(type=type(value).__name__):
                self._store(value)
                with self._recursing():
                    cards = self._cards()
                    self._assert_pinning_the_bad_card_is_refused()
                self._assert_only_the_bad_card_loses_its_pins(cards)
                self.assertEqual(cards[self.bad]["args_json"], self.MARKED)

    def test_really_deep_arguments_cost_one_card(self):
        deep = "[" * 200000
        for value in (deep, deep.encode()):
            with self.subTest(type=type(value).__name__):
                self._store(value)
                self._assert_only_the_bad_card_loses_its_pins(self._cards())
                self._assert_pinning_the_bad_card_is_refused()

    def test_arguments_too_deep_to_parse_meet_no_stale_pin(self):
        _pin({"owner": "acme"}, schema_digest=_MOVED)
        self._store('{"owner":"acme","title":"too-deep"}')
        row = {**cp.holds._get_tool_ask(self.bad), "sandbox": None}
        # The pin is one these arguments meet when they parse.
        self.assertEqual(len(cp.holds._stale_pins(row)), 1)
        with self._recursing():
            self.assertEqual(cp.holds._stale_pins(row), [])

    def test_the_resolves_own_parse_is_guarded(self):
        # The first parse, _pin_candidates', goes through and offers the field.
        self._store(self.MARKED)
        with self._recursing(after=1):
            self._assert_pinning_the_bad_card_is_refused()

    def test_a_utf8_blob_is_shown_as_its_text_and_stays_pinnable(self):
        text = '{"owner":"caf\u00e9"}'
        self._store(text.encode())
        card = self._cards()[self.bad]
        self.assertEqual(card["args_json"], text)
        self.assertIsNone(card["pin_options"]["refused"])
        self.assertEqual([o["field"] for o in card["pin_options"]["fields"]], ["owner"])
        self.assertEqual(
            _resolve(self.bad, "allow_pinned", pins=["owner"]).status_code, 200)

    def test_a_blob_that_is_not_utf8_is_shown_escaped_and_refused_a_pin(self):
        # An object under a lenient decode, so only a strict one refuses it.
        self._store(b'{"owner":"\xff"}')
        cards = self._cards()
        self.assertEqual(cards[self.bad]["args_json"], '{"owner":"\\xff"}')
        self._assert_only_the_bad_card_loses_its_pins(cards)
        self._assert_pinning_the_bad_card_is_refused()

    def test_a_blob_json_loads_would_guess_the_encoding_of_is_refused_a_pin(self):
        text = '{"owner":"acme"}'
        for encoding in ("utf-16", "utf-16-le", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                raw = text.encode(encoding)
                self.assertEqual(json.loads(raw), {"owner": "acme"})
                self._store(raw)
                self._assert_only_the_bad_card_loses_its_pins(self._cards())
                self._assert_pinning_the_bad_card_is_refused()


class TimedPinFromCardTests(_ToolBridgeTestCase):
    """``allow_pinned_lease``: a pin from a card that answers for
    ``policy.PIN_LEASE_SECONDS``, and what a second grant of the same values does to
    it. One timed row per pin set and sandbox, so a second grant from the same sandbox
    under the same digest only ever widens the one in place
    (``SchemaBoundPinFromCardTests`` has the rebind, ``SandboxScopedPinFromCardTests``
    other sandboxes)."""

    audits = True

    def setUp(self):
        super().setUp()
        saved = cp.policy.PIN_LEASE_SECONDS
        cp.policy.PIN_LEASE_SECONDS = 300.0
        self.addCleanup(setattr, cp.policy, "PIN_LEASE_SECONDS", saved)
        self.rule_id = _tool_rule("create_pull_request", "ask").body["id"]
        self.ask = _ask_id(_tool_call(tool="create_pull_request", args=_PR_ARGS))

    def _pins(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, expires_at FROM tool_pins ORDER BY id")]

    def _allow_reason(self):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT reason FROM audit WHERE approval_id=? AND stage='tool-ask' "
                "AND kind='allow'", (self.ask,)).fetchone()["reason"]

    def _policy_rows(self):
        with cp.store._connect() as conn:
            return [(r["kind"], r["reason"]) for r in conn.execute(
                "SELECT kind, reason FROM audit WHERE approval_id=? "
                "AND stage='tool-policy' ORDER BY id", (self.ask,))]

    def _later_call(self):
        return _tool_call(tool="create_pull_request",
                          args={**_PR_ARGS, "title": "another"})["decision"]

    def test_a_timed_pin_answers_until_its_deadline_and_not_after(self):
        before = time.time()
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        self.assertEqual(resp.status_code, 200)
        pin = resp.body["pin"]
        self.assertTrue(pin["created"])
        self.assertAlmostEqual(pin["expires_at"], before + 300, delta=10)
        # What the card is told is what was stored.
        self.assertEqual(self._pins(), [{"id": pin["id"],
                                         "expires_at": pin["expires_at"]}])
        self.assertEqual(self._later_call(), "allow")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET expires_at=?", (time.time() - 3600,))
            conn.commit()
        self.assertEqual(self._later_call(), "ask")

    def test_the_policy_row_says_how_long_the_pin_answers_for(self):
        _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        [(kind, reason)] = self._policy_rows()
        self.assertEqual(kind, "create")
        self.assertIn(f"for 5m00s in sandbox {_SBX[:8]} only while its rule asks",
                      reason)

    def test_a_timed_pin_is_refused_where_a_permanent_one_is(self):
        for pins in ([], ["reviewers"], None):
            with self.subTest(pins=pins):
                self.assertEqual(_resolve(self.ask, "allow_pinned_lease",
                                          pins=pins).status_code, 400)
        _edit_tool_rule(self.rule_id, "deny")
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner"])
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(resp.body["pin_refused"])
        self.assertEqual(self._pins(), [])

    def test_a_timed_pin_on_values_pinned_for_good_leaves_them_permanent(self):
        permanent = _pin(_PINNED)
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        pin = resp.body["pin"]
        self.assertEqual((pin["id"], pin["created"], pin["extended"], pin["expires_at"]),
                         (permanent, False, False, None))
        self.assertEqual(self._pins(), [{"id": permanent, "expires_at": None}])
        self.assertEqual(self._policy_rows(), [])
        # The record says the grant has no end, and that the click asked for one.
        self.assertIn("already in place for good; a timed pin was asked for",
                      self._allow_reason())

    def test_a_permanent_pin_on_a_timed_one_removes_its_expiry(self):
        timed = _pin(_PINNED, expires_at=time.time() + 60)
        resp = _resolve(self.ask, "allow_pinned", pins=["owner", "repo"])
        self.assertTrue(resp.body["pin"]["extended"])
        self.assertIsNone(resp.body["pin"]["expires_at"])
        self.assertEqual(self._pins(), [{"id": timed, "expires_at": None}])
        [(kind, reason)] = self._policy_rows()
        self.assertEqual(kind, "edit")
        self.assertIn("with no expiry", reason)
        self.assertIn("left before it", reason)

    def test_an_extended_pin_names_the_card_and_resolver_that_widened_it(self):
        _pin(_PINNED, expires_at=time.time() + 60)        # granted from 172.31.0.3
        _resolve(self.ask, "allow_pinned", _FakeRequest(peer="172.31.0.9"),
                 pins=["owner", "repo"])
        with cp.store._connect() as conn:
            row = conn.execute("SELECT approval_id, granted_by FROM tool_pins").fetchone()
        self.assertEqual(row["approval_id"], self.ask)
        self.assertIn("172.31.0.9", row["granted_by"])

    def test_a_second_timed_pin_renews_the_first(self):
        timed = _pin(_PINNED, expires_at=time.time() + 60)
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        self.assertTrue(resp.body["pin"]["extended"])
        self.assertGreater(resp.body["pin"]["expires_at"], time.time() + 290)
        self.assertEqual(self._pins()[0]["id"], timed)
        [(kind, reason)] = self._policy_rows()
        self.assertEqual(kind, "edit")
        self.assertIn("for 5m00s", reason)

    def test_a_renewal_never_shortens_a_pin(self):
        # Reachable when the duration is configured shorter than it was.
        deadline = time.time() + 3600
        _pin(_PINNED, expires_at=deadline)
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        self.assertFalse(resp.body["pin"]["extended"])
        self.assertEqual(resp.body["pin"]["expires_at"], deadline)
        self.assertEqual(self._pins()[0]["expires_at"], deadline)
        self.assertRegex(self._allow_reason(), r"already in place with (59|60)m\d\ds left")

    def test_a_lapsed_pin_is_swept_and_granted_again_under_a_new_id(self):
        # AUTOINCREMENT: the swept row had the highest id, and it is not handed on.
        lapsed = _pin(_PINNED, expires_at=time.time() - 3600)
        resp = _resolve(self.ask, "allow_pinned_lease", pins=["owner", "repo"])
        self.assertTrue(resp.body["pin"]["created"])
        [row] = self._pins()
        self.assertGreater(row["id"], lapsed)


class SchemaBoundPinBridgeTests(_ToolBridgeTestCase):
    """``/tool/authorize`` with the digest of the tool's arguments the gateway served:
    a pin answers only a call made under the digest it was pinned under, the hold row
    names a pin the call met under another, and a card joins only its own digest."""

    audits = True

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")
        self.pin_id = _pin(_PINNED)

    def _hold_reason(self, approval_id):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT reason FROM audit WHERE kind='hold' AND approval_id=?",
                (approval_id,)).fetchone()["reason"]

    def test_a_call_under_the_pins_digest_is_answered(self):
        self.assertEqual(_tool_call(tool="create_pull_request", args=_PR_ARGS)
                         ["decision"], "allow")

    def test_a_call_under_a_moved_digest_gets_a_card_naming_the_pin(self):
        answer = _tool_call(tool="create_pull_request", args=_PR_ARGS,
                            schema_digest=_MOVED)
        self.assertEqual(answer["decision"], "ask")
        reason = self._hold_reason(_ask_id(answer))
        self.assertIn(f"pin {self.pin_id} on owner, repo matches the call's values but "
                      f"was pinned under other arguments of the tool", reason)
        self.assertIn(f"registered as tool ask {_ask_id(answer)}", reason)

    def test_a_call_with_no_digest_or_a_malformed_one_gets_a_card(self):
        for digest in (None, "", "5C" * 32, "5c" * 31, _SCHEMA + "\n", 7):
            with self.subTest(digest=digest):
                answer = _tool_call(tool="create_pull_request", args=_PR_ARGS,
                                    schema_digest=digest)
                self.assertEqual(answer["decision"], "ask")
                self.assertIn("the gateway sent no digest",
                              self._hold_reason(_ask_id(answer)))
                _resolve(_ask_id(answer), "deny")

    def test_a_retry_under_a_new_digest_opens_a_new_card(self):
        args = {**_PR_ARGS, "repo": "widgets"}
        first = _tool_call(tool="create_pull_request", args=args)
        same = _tool_call(tool="create_pull_request", args=args)
        moved = _tool_call(tool="create_pull_request", args=args,
                           schema_digest=_MOVED)
        self.assertTrue(same["joined"])
        self.assertEqual(_ask_id(same), _ask_id(first))
        self.assertFalse(moved["joined"])
        self.assertNotEqual(_ask_id(moved), _ask_id(first))
        self.assertEqual(len(cp.holds._list_tool_asks()), 2)

    def test_the_card_stores_the_digest_its_call_was_made_under(self):
        answer = _tool_call(tool="create_pull_request", args=_PR_ARGS,
                            schema_digest=_MOVED)
        self.assertEqual(cp.holds._get_tool_ask(_ask_id(answer))["schema_digest"],
                         _MOVED)


class SchemaBoundPinFromCardTests(_ToolBridgeTestCase):
    """Pinning from a card binds the pin to the card's digest, and pinning the same
    fields from a card raised under another digest rebinds it: a new grant, for as
    long as that click says."""

    audits = True

    def setUp(self):
        super().setUp()
        saved = cp.policy.PIN_LEASE_SECONDS
        cp.policy.PIN_LEASE_SECONDS = 300.0
        self.addCleanup(setattr, cp.policy, "PIN_LEASE_SECONDS", saved)
        _tool_rule("create_pull_request", "ask")

    def _card(self, digest=_SCHEMA, ago=0, **changes):
        """A new card, raised ``ago`` seconds before now."""
        approval_id = _ask_id(_tool_call(
            tool="create_pull_request", args={**_PR_ARGS, **changes},
            schema_digest=digest))
        if ago:
            with cp.store._connect() as conn:
                conn.execute("UPDATE tool_approvals SET ts = ts - ? WHERE id=?",
                             (ago, approval_id))
                conn.commit()
        return approval_id

    def _pins(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, approval_id, granted_by, expires_at, schema_digest "
                "FROM tool_pins ORDER BY id")]

    def _options(self, approval_id):
        [card] = [c for c in cp.holds._pending_payload()["holds"]
                  if c["id"] == approval_id]
        return card["pin_options"]

    def _call(self, digest):
        return _tool_call(tool="create_pull_request",
                          args={**_PR_ARGS, "title": "another"},
                          schema_digest=digest)["decision"]

    def _policy_rows(self, approval_id):
        with cp.store._connect() as conn:
            return [(r["kind"], r["reason"]) for r in conn.execute(
                "SELECT kind, reason FROM audit WHERE approval_id=? "
                "AND stage='tool-policy' ORDER BY id", (approval_id,))]

    def test_a_card_with_no_digest_offers_no_pin_and_refuses_one(self):
        # A pin its call meets first, which a card with no digest names no rebind of.
        pinned = self._card()
        _resolve(pinned, "allow_pinned", pins=["owner", "repo"])
        before = self._pins()
        ask = self._card(digest=None)
        options = self._options(ask)
        self.assertEqual(options["fields"], [])
        self.assertEqual(options["stale"], [])
        self.assertIn("no digest of the tool's arguments", options["refused"])
        resp = _resolve(ask, "allow_pinned", pins=["owner", "repo"])
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.body["detail"], options["refused"])
        self.assertEqual(self._pins(), before)
        self.assertEqual(_resolve(ask, "allow").status_code, 200)

    def test_a_pin_is_bound_to_its_cards_digest(self):
        ask = self._card(digest=_MOVED)
        _resolve(ask, "allow_pinned", pins=["owner", "repo"])
        [pin] = self._pins()
        self.assertEqual((pin["approval_id"], pin["schema_digest"]), (ask, _MOVED))
        self.assertEqual(self._call(_MOVED), "allow")
        self.assertEqual(self._call(_SCHEMA), "ask")

    def test_the_card_names_a_pin_its_call_met_under_another_digest(self):
        first = self._card(ago=10)
        _resolve(first, "allow_pinned", pins=["owner", "repo"])
        [pin] = self._pins()
        moved = self._card(digest=_MOVED)
        self.assertEqual(self._options(moved)["stale"],
                         [{"id": pin["id"], "fields": ["owner", "repo"],
                           "sandbox_prefix": None, "refused": None,
                           "revoke_refused": None}])
        # A card raised under the pin's own digest is not met by it but answered, so
        # only a call that missed it on other values has a card, and names none.
        other = self._card(repo="widgets")
        self.assertEqual(self._options(other)["stale"], [])

    def test_a_deeply_nested_pin_row_does_not_break_pending_payload(self):
        ask = self._card(digest=_SCHEMA)
        for raw in ("[" * 200000, b"[" * 200000):
            with self.subTest(kind=type(raw).__name__):
                with cp.store._connect() as conn:
                    conn.execute("DELETE FROM tool_pins")
                    conn.execute(
                        "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                        "created_at, granted_by, expires_at, schema_digest, sandbox) "
                        "VALUES ('mcp-github', 'create_pull_request', ?, 'deep', 0, "
                        "'test', NULL, ?, '')",
                        (raw, _MOVED))
                    conn.commit()
                self.assertEqual(self._options(ask)["stale"], [])

    def test_a_rebound_pin_answers_under_the_new_digest_and_asks_under_the_old(self):
        first = self._card(ago=10)
        _resolve(first, "allow_pinned", pins=["owner", "repo"])
        [before] = self._pins()
        self.assertEqual(self._call(_MOVED), "ask")
        moved = cp.holds._list_tool_asks()[-1]["id"]
        resp = _resolve(moved, "allow_pinned", pins=["owner", "repo"],
                        request=_FakeRequest(peer="172.31.0.9"))
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.body["pin"]["rebound"])
        self.assertFalse(resp.body["pin"]["created"])
        # The row names this card and the resolver who rebound it.
        self.assertNotEqual(before["granted_by"], "peer=172.31.0.9")
        self.assertEqual(self._pins(), [{**before, "approval_id": moved,
                                         "granted_by": "peer=172.31.0.9",
                                         "schema_digest": _MOVED}])
        self.assertEqual(self._call(_MOVED), "allow")
        self.assertEqual(self._call(_SCHEMA), "ask")
        [(kind, reason)] = self._policy_rows(moved)
        self.assertEqual(kind, "edit")
        self.assertIn(f"pin {before['id']} rebound to the tool's current arguments "
                      f"from this ask (no expiry before it)", reason)
        self.assertIn("with no expiry, in every sandbox while its rule asks", reason)

    def test_a_timed_pin_over_a_stale_permanent_one_revokes_it(self):
        # The operator's answer on plan 112: the timed click writes this sandbox's own
        # row, and the permanent pin, which answers no sandbox under the moved
        # arguments, goes, audited. No row moves across scopes.
        first = self._card(ago=10)
        _resolve(first, "allow_pinned", pins=["owner", "repo"])
        [permanent] = self._pins()
        moved = self._card(digest=_MOVED)
        now = time.time()
        resp = _resolve(moved, "allow_pinned_lease", pins=["owner", "repo"])
        pin = resp.body["pin"]
        self.assertTrue(pin["created"])
        self.assertFalse(pin["rebound"])
        self.assertEqual(pin["revoked"], {"id": permanent["id"]})
        self.assertEqual(pin["sandbox_prefix"], _SBX[:8])
        self.assertAlmostEqual(pin["expires_at"], now + 300, delta=10)
        [row] = self._pins()
        self.assertNotEqual(row["id"], permanent["id"])
        self.assertEqual((row["expires_at"], row["schema_digest"]),
                         (pin["expires_at"], _MOVED))
        [(kind, reason)] = self._policy_rows(moved)
        self.assertEqual(kind, "create")
        self.assertIn(f"for 5m00s in sandbox {_SBX[:8]} only while its rule asks",
                      reason)
        # The revoke names the revoked pin's own card, as a revoke from the panel does.
        [(kind, reason)] = self._policy_rows(first)[-1:]
        self.assertEqual(kind, "revoke")
        self.assertTrue(reason.startswith(
            f"pin {permanent['id']} revoked by a timed pin from card {moved}: it "
            f"answered every sandbox, under older arguments"), reason)
        self.assertIn(f"answers sandbox {_SBX[:8]} only through pin {pin['id']}",
                      reason)
        self.assertEqual(self._call(_MOVED), "allow")
        self.assertEqual(self._call(_SCHEMA), "ask")

    def test_a_rebind_of_a_timed_pin_says_how_long_it_had_left(self):
        first = self._card(ago=10)
        _resolve(first, "allow_pinned_lease", pins=["owner", "repo"])
        moved = self._card(digest=_MOVED)
        _resolve(moved, "allow_pinned", pins=["owner", "repo"])
        [(kind, reason)] = self._policy_rows(moved)
        self.assertEqual(kind, "edit")
        self.assertRegex(reason, r"from this ask \(\dm\d\ds left before it, and now "
                                 r"answers every sandbox where it answered one\)")
        self.assertIn("with no expiry, in every sandbox while its rule asks", reason)
        self.assertEqual([p["expires_at"] for p in self._pins()], [None])

    def test_a_card_raised_before_the_one_a_pin_was_bound_from_cannot_rebind_it(self):
        old = self._card()
        later = self._card(digest=_MOVED)
        with cp.store._connect() as conn:          # strictly earlier, whatever the clock
            conn.execute("UPDATE tool_approvals SET ts = ts - 10 WHERE id=?", (old,))
            conn.commit()
        _resolve(later, "allow_pinned", pins=["owner", "repo"])
        [pin] = self._pins()
        [stale] = self._options(old)["stale"]
        self.assertEqual(stale["id"], pin["id"])
        self.assertIn("raised after this one", stale["refused"])
        self.assertIn("cannot bind it back", stale["refused"])
        self.assertIn("cannot revoke it", stale["revoke_refused"])
        # A permanent click would rebind the pin, and a timed one revoke it: each is
        # refused in its own words.
        for action, why in (("allow_pinned", stale["refused"]),
                            ("allow_pinned_lease", stale["revoke_refused"])):
            with self.subTest(action=action):
                resp = _resolve(old, action, pins=["owner", "repo"])
                self.assertEqual(resp.status_code, 409)
                self.assertTrue(resp.body["pin_refused"])
                self.assertEqual(resp.body["detail"], why)
                self.assertEqual(self._pins(), [pin])
        self.assertEqual(cp.holds._get_tool_ask(old)["status"], "pending")
        # Other fields are a new pin, not a rebind, and the card can still be allowed.
        self.assertEqual(_resolve(old, "allow_pinned", pins=["repo"]).status_code, 200)
        self.assertEqual(len(self._pins()), 2)


class SandboxScopedPinFromCardTests(_ToolBridgeTestCase):
    """What a pin click writes now that a timed pin answers only its card's sandbox: a
    pin set has one permanent row and one timed row per sandbox, a click reads only
    the permanent row and its own sandbox's, and a timed click revokes a permanent row
    made under other arguments (the operator's answer on plan 112)."""

    audits = True

    def setUp(self):
        super().setUp()
        saved = cp.policy.PIN_LEASE_SECONDS
        cp.policy.PIN_LEASE_SECONDS = 300.0
        self.addCleanup(setattr, cp.policy, "PIN_LEASE_SECONDS", saved)
        _tool_rule("create_pull_request", "ask")
        self._titles = iter(range(1000))

    def _card(self, sandbox=_SBX, digest=_SCHEMA, ago=0):
        """A new card from ``sandbox``, raised ``ago`` seconds before now."""
        approval_id = _ask_id(_tool_call(
            tool="create_pull_request",
            args={**_PR_ARGS, "title": f"t{next(self._titles)}"},
            schema_digest=digest, sandbox=sandbox))
        if ago:
            with cp.store._connect() as conn:
                conn.execute("UPDATE tool_approvals SET ts = ts - ? WHERE id=?",
                             (ago, approval_id))
                conn.commit()
        return approval_id

    def _pins(self):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT id, approval_id, expires_at IS NULL AS permanent, "
                "schema_digest, sandbox FROM tool_pins ORDER BY id")]

    def _call(self, sandbox, digest=_SCHEMA):
        return _tool_call(tool="create_pull_request",
                          args={**_PR_ARGS, "title": "later"}, schema_digest=digest,
                          sandbox=sandbox)["decision"]

    def _policy_rows(self, approval_id):
        with cp.store._connect() as conn:
            return [(r["kind"], r["reason"]) for r in conn.execute(
                "SELECT kind, reason FROM audit WHERE approval_id=? "
                "AND stage='tool-policy' ORDER BY id", (approval_id,))]

    def _options(self, approval_id):
        [card] = [c for c in cp.holds._pending_payload()["holds"]
                  if c["id"] == approval_id]
        return card["pin_options"]

    def _pin_both(self, action, approval_id):
        return _resolve(approval_id, action, pins=["owner", "repo"])

    # ── reads ────────────────────────────────────────────────────────────────

    def test_a_timed_pin_from_a_card_answers_only_that_cards_sandbox(self):
        resp = self._pin_both("allow_pinned_lease", self._card())
        self.assertEqual(resp.body["pin"]["sandbox_prefix"], _SBX[:8])
        self.assertEqual(self._call(_SBX), "allow")
        self.assertEqual(self._call(_SBX_B), "ask")
        self.assertEqual(self._call(None), "ask")

    def test_another_sandboxs_stale_pin_is_on_no_card(self):
        mine, theirs = self._card(), self._card(sandbox=_SBX_B)
        _pin(_PINNED, expires_at=time.time() + 600, schema_digest=_MOVED,
             approval_id=self._card(digest=_MOVED))
        [stale] = self._options(mine)["stale"]
        self.assertEqual((stale["sandbox_prefix"], stale["revoke_refused"]),
                         (_SBX[:8], None))
        self.assertEqual(self._options(theirs)["stale"], [])

    # ── writes across sandboxes ──────────────────────────────────────────────

    def test_another_sandboxs_timed_click_makes_its_own_row(self):
        a = self._pin_both("allow_pinned_lease", self._card()).body["pin"]
        before = self._pins()
        b = self._pin_both("allow_pinned_lease", self._card(sandbox=_SBX_B)).body["pin"]
        self.assertTrue(b["created"])
        self.assertNotEqual(a["id"], b["id"])
        self.assertEqual(self._pins()[:-1], before)
        self.assertEqual({k: v for k, v in self._pins()[-1].items()
                          if k != "approval_id"},
                         {"id": b["id"], "permanent": 0, "schema_digest": _SCHEMA,
                          "sandbox": _SBX_B})
        self.assertEqual((self._call(_SBX), self._call(_SBX_B)), ("allow", "allow"))

    def test_another_sandboxs_permanent_click_makes_a_permanent_row_beside_it(self):
        self._pin_both("allow_pinned_lease", self._card())
        [a] = self._pins()
        b = self._pin_both("allow_pinned", self._card(sandbox=_SBX_B)).body["pin"]
        self.assertTrue(b["created"])
        self.assertFalse(b["promoted"])
        self.assertIsNone(b["sandbox_prefix"])
        self.assertEqual(self._pins()[0], a)
        self.assertEqual([(p["permanent"], p["sandbox"]) for p in self._pins()],
                         [(0, _SBX), (1, "")])

    # ── a timed click ────────────────────────────────────────────────────────

    def test_a_timed_click_over_a_permanent_pin_under_its_digest_writes_nothing(self):
        # Raised before the pin, which answers every later call like it.
        first, ask = self._card(), self._card()
        self._pin_both("allow_pinned", first)
        before = self._pins()
        resp = self._pin_both("allow_pinned_lease", ask)
        self.assertEqual(resp.status_code, 200)
        pin = resp.body["pin"]
        self.assertEqual((pin["created"], pin["extended"], pin["rebound"],
                          pin["expires_at"], pin["sandbox_prefix"], pin["revoked"]),
                         (False, False, False, None, None, None))
        self.assertEqual(self._pins(), before)
        self.assertEqual(self._policy_rows(ask), [])

    def test_a_timed_click_beside_its_own_timed_row_rebinds_it_and_revokes_the_stale_one(
            self):
        first = self._card(ago=10)
        own = self._pin_both("allow_pinned_lease", first).body["pin"]
        shared = self._pin_both(
            "allow_pinned", self._card(sandbox=_SBX_B, ago=10)).body["pin"]
        moved = self._card(digest=_MOVED)
        resp = self._pin_both("allow_pinned_lease", moved)
        pin = resp.body["pin"]
        self.assertEqual((pin["id"], pin["rebound"], pin["revoked"]),
                         (own["id"], True, {"id": shared["id"]}))
        self.assertEqual([(p["id"], p["schema_digest"], p["sandbox"])
                          for p in self._pins()], [(own["id"], _MOVED, _SBX)])
        self.assertEqual([kind for kind, _ in self._policy_rows(moved)], ["edit"])
        with cp.store._connect() as conn:
            revokes = conn.execute(
                "SELECT COUNT(*) FROM audit WHERE kind='revoke' AND reason LIKE ?",
                (f"pin {shared['id']} revoked by a timed pin%",)).fetchone()[0]
        self.assertEqual(revokes, 1)
        self.assertEqual(self._call(_SBX, _MOVED), "allow")
        self.assertEqual(self._call(_SBX_B), "ask")

    def test_a_timed_click_refused_on_either_row_writes_nothing(self):
        # A newer card bound the permanent row: the old card cannot revoke it.
        old = self._card(digest=_SCHEMA, ago=10)
        shared_card, own_card = self._card(digest=_MOVED), self._card(digest=_MOVED)
        shared = _pin(_PINNED, schema_digest=_MOVED, approval_id=shared_card)
        before = self._pins()
        resp = self._pin_both("allow_pinned_lease", old)
        self.assertEqual(resp.status_code, 409)
        self.assertIn("cannot revoke it", resp.body["detail"])
        self.assertEqual(self._pins(), before)
        # Now the permanent row is older than the card, and the card's own timed row
        # newer: the rebind is refused, and the permanent row is not deleted either.
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts = ts - 20 WHERE id=?",
                         (shared_card,))
            conn.commit()
        _pin(_PINNED, expires_at=time.time() + 600, schema_digest=_MOVED,
             approval_id=own_card)
        before = self._pins()
        # The card lists both, and only the permanent one as one a timed click
        # would revoke.
        stale = {p["id"]: p for p in self._options(old)["stale"]}
        own = next(p["id"] for p in before if p["sandbox"])
        self.assertIn("cannot bind it back", stale[own]["refused"])
        self.assertIsNone(stale[own]["revoke_refused"])
        self.assertIsNone(stale[shared]["revoke_refused"])
        resp = self._pin_both("allow_pinned_lease", old)
        self.assertEqual(resp.status_code, 409)
        self.assertIn("cannot bind it back", resp.body["detail"])
        self.assertEqual(self._pins(), before)
        self.assertIn(shared, [p["id"] for p in before])
        self.assertEqual(cp.holds._get_tool_ask(old)["status"], "pending")

    # ── a permanent click ────────────────────────────────────────────────────

    def test_a_permanent_click_promotes_its_own_timed_row(self):
        first, ask = self._card(), self._card()
        own = self._pin_both("allow_pinned_lease", first).body["pin"]
        pin = self._pin_both("allow_pinned", ask).body["pin"]
        self.assertEqual((pin["id"], pin["extended"], pin["promoted"],
                          pin["expires_at"], pin["sandbox_prefix"]),
                         (own["id"], True, True, None, None))
        self.assertEqual([(p["id"], p["permanent"], p["sandbox"]) for p in self._pins()],
                         [(own["id"], 1, "")])
        [(kind, reason)] = self._policy_rows(ask)
        self.assertEqual(kind, "edit")
        self.assertIn("and now answers every sandbox where it answered one", reason)
        self.assertEqual(self._call(_SBX_B), "allow")

    def test_a_newer_cards_promotion_across_a_digest_rebinds_and_an_older_ones_is_refused(
            self):
        old = self._card(ago=10)
        own = self._pin_both("allow_pinned_lease", self._card(ago=5)).body["pin"]
        moved = self._card(digest=_MOVED)
        pin = self._pin_both("allow_pinned", moved).body["pin"]
        self.assertEqual((pin["id"], pin["rebound"], pin["promoted"]),
                         (own["id"], True, True))
        self.assertEqual([(p["schema_digest"], p["sandbox"], p["permanent"])
                          for p in self._pins()], [(_MOVED, "", 1)])
        self.assertEqual(self._call(_SBX_B, _MOVED), "allow")
        resp = self._pin_both("allow_pinned", old)
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(resp.body["pin_refused"])
        self.assertEqual([p["schema_digest"] for p in self._pins()], [_MOVED])

    def test_a_permanent_click_beside_a_permanent_row_leaves_its_timed_row(self):
        timed, ask = self._card(), self._card()
        self._pin_both("allow_pinned_lease", timed)
        self._pin_both("allow_pinned", self._card(sandbox=_SBX_B))
        before = self._pins()
        resp = self._pin_both("allow_pinned", ask)
        self.assertEqual(resp.status_code, 200)
        pin = resp.body["pin"]
        self.assertEqual((pin["id"], pin["promoted"], pin["extended"]),
                         (before[1]["id"], False, False))
        self.assertEqual(self._pins(), before)

    # ── a card with no id ────────────────────────────────────────────────────

    def test_a_card_with_no_id_offers_and_takes_a_permanent_pin_only(self):
        ask = self._card(sandbox=None)
        self.assertEqual(self._options(ask)["timed_refused"], cp.policy.NO_SANDBOX_TIMED)
        self.assertIsNone(self._options(self._card())["timed_refused"])
        resp = self._pin_both("allow_pinned_lease", ask)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.body["detail"], cp.policy.NO_SANDBOX_TIMED)
        self.assertEqual(self._pins(), [])
        self.assertEqual(self._pin_both("allow_pinned", ask).status_code, 200)
        self.assertEqual(self._call(None), "allow")

    # ── what an operator view carries ────────────────────────────────────────

    def test_operator_views_carry_the_prefix_and_never_the_whole_id(self):
        ask = self._card()
        self._card(sandbox=_SBX_B)
        payload = json.dumps(cp.holds._pending_payload())
        self.assertNotIn(_SBX[:9], payload)
        self.assertNotIn(_SBX_B[:9], payload)
        self._pin_both("allow_pinned_lease", ask)
        self._pin_both("allow_pinned", self._card(sandbox=_SBX_B))
        pins = cp.api_mcp.api_mcp_pins()
        self.assertEqual([(p["expires_at"] is None, p["sandbox_prefix"]) for p in pins],
                         [(False, _SBX[:8]), (True, None)])
        self.assertNotIn(_SBX[:9], json.dumps(pins))
        with cp.store._connect() as conn:
            reasons = " ".join(r[0] for r in conn.execute("SELECT reason FROM audit"))
        self.assertIn(_SBX[:8], reasons)
        self.assertNotIn(_SBX[:9], reasons)
        self.assertNotIn(_SBX_B[:9], reasons)


class SchemaBoundPinViewTests(_CPTestCase):
    """``/api/mcp/pins`` with pins bound to a digest: a row bound to none decides
    nothing, and a pin whose tool's arguments the inventory saw move says so."""

    def setUp(self):
        super().setUp()
        _register()
        _enable()
        _tool_rule("create_pull_request", "ask")
        self.pin_id = _pin(_PINNED)

    def _observe(self, digest):
        cp.inventory.record({"servers": {"mcp-github": {
            "status": "ok", "tools": [{"name": "create_pull_request",
                                       "digest": digest}]}}})

    def test_a_pin_under_the_inventorys_digest_has_not_moved(self):
        self._observe(_SCHEMA)
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertEqual((served["decides"], served["bound"], served["schema_moved"]),
                         (True, True, False))

    def test_a_pin_under_an_older_digest_says_its_schema_moved(self):
        # Display only: `decides` stays the rule's conditions, since which digest a
        # call is made under is per call.
        self._observe(_MOVED)
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertEqual((served["decides"], served["schema_moved"]), (True, True))

    def test_without_an_observed_digest_nothing_is_said_to_have_moved(self):
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertFalse(served["schema_moved"])
        cp.inventory.record({"servers": {"mcp-github": {
            "status": "ok", "tools": [{"name": "create_pull_request"}]}}})
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertFalse(served["schema_moved"])

    def test_a_row_bound_to_no_digest_decides_nothing(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET schema_digest=NULL")
            conn.commit()
        self._observe(_MOVED)
        [served] = cp.api_mcp.api_mcp_pins()
        self.assertEqual((served["decides"], served["bound"], served["schema_moved"]),
                         (False, False, False))


class ToolRosterTests(_ToolBridgeTestCase):
    """``GET /tool/roster`` — what the gateway may dial and what it may present.

    The pollable half of the bridge, and the split from the decision endpoint is the
    point: this answers "what is configured", which is needed at session start and on
    change, while execution policy is per-call and must never be cached."""

    def test_an_enabled_server_arrives_with_its_rules(self):
        _tool_rule("get_me", "allow")
        _tool_rule("create_pull_request", "ask")
        roster = cp.api_tool.tool_roster()
        self.assertEqual([s["server"] for s in roster], ["mcp-github"])
        self.assertEqual(roster[0]["tools"],
                         [{"tool": "create_pull_request", "action": "ask"},
                          {"tool": "get_me", "action": "allow"}])

    def test_a_disabled_server_is_absent_rather_than_reported_as_disabled(self):
        # The whole meaning of the switch: the gateway dials what the roster names,
        # and has nothing different to do with the fact that a server exists but is
        # off. The operator's view of that is /api/mcp/servers.
        _tool_rule("get_me", "allow")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        self.assertEqual(cp.api_tool.tool_roster(), [])
        self.assertEqual(
            [s["server"] for s in cp.api_mcp.api_mcp_servers()], ["mcp-github"])

    def test_an_enabled_server_with_no_rules_is_still_named(self):
        # A fully denied surface rather than a broken one — and the gateway still has
        # to dial it, because enumerating its tools is what turns "never looked at"
        # into a decision an operator can make.
        self.assertEqual(cp.api_tool.tool_roster()[0]["tools"], [])

    def test_deny_rules_ship_too(self):
        # Presentation is the gateway's filter; enforcement is the decision
        # endpoint's. Serving the deny rows is what lets the gateway tell "reviewed
        # and refused" from "never configured" without asking again.
        _tool_rule("delete_file", "deny")
        self.assertEqual(cp.api_tool.tool_roster()[0]["tools"],
                         [{"tool": "delete_file", "action": "deny"}])

    def test_the_descriptor_travels_and_the_secret_does_not(self):
        # Enough to build a request, useless to steal. The material lives in a file
        # at a path DERIVED from the server name, so nothing here — and nothing in
        # the store behind it — can point one server at another's credential.
        cp.api_mcp.edit_mcp_server(
            "mcp-github",
            _edit_request(enabled=True, auth_type="header",
                          auth_header="Authorization",
                          auth_template="Bearer {secret}"),
            _FakeRequest())
        auth = cp.api_tool.tool_roster()[0]["auth"]
        self.assertEqual(auth, {"type": "header", "header": "Authorization",
                                "template": "Bearer {secret}"})
        self.assertNotIn("secret", json.dumps(cp.api_tool.tool_roster()).replace(
            "{secret}", ""))

    def test_the_endpoint_travels(self):
        cp.api_mcp.edit_mcp_server(
            "mcp-github", _edit_request(enabled=True, port=3000, path="/v1/mcp"),
            _FakeRequest())
        self.assertEqual(cp.api_tool.tool_roster()[0]["endpoint"],
                         {"port": 3000, "path": "/v1/mcp"})

    def test_no_server_is_an_empty_list_not_an_error(self):
        cp.api_mcp.revoke_mcp_server("mcp-github", _FakeRequest())
        self.assertEqual(cp.api_tool.tool_roster(), [])

    def test_the_roster_carries_no_constant_enabled_field(self):
        # Every server here is enabled by definition, and a field that never varies
        # invites a reader to believe it does.
        self.assertNotIn("enabled", cp.api_tool.tool_roster()[0])


class ToolClaimTests(_ToolBridgeTestCase):
    """``POST /tool/asks/{resume_token}/claim`` — resumption, and the only place this
    bridge releases anything.

    The gateway executes HERE rather than at the human's click, which is what makes
    the stranded-caller property structural: an approved call nobody comes back for
    simply never runs."""

    def _ask(self, args=None, client=CLASS_IP):
        _tool_rule("create_pull_request", "ask")
        return _ask_id(_tool_call(tool="create_pull_request",
                          args={"title": "x"} if args is None else args,
                          client=client))

    def test_an_approved_ask_hands_back_exactly_what_the_human_read(self):
        ask = self._ask(args={"b": 2, "a": 1})
        _resolve(ask, "allow")
        resp = _claim(ask)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["server"], "mcp-github")
        self.assertEqual(resp.body["tool"], "create_pull_request")
        # The canonical string rather than re-parsed JSON: it is what the digest
        # covers and what was shown, so the arguments that execute are necessarily
        # the approved ones.
        self.assertEqual(resp.body["args_json"], '{"a":1,"b":2}')

    def test_a_pending_ask_is_refused_as_a_delay_not_as_a_refusal(self):
        # An agent that cannot tell "come back later" from "no" retries a refusal
        # forever, or abandons a call a human is about to approve.
        resp = _claim(self._ask())
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "pending")
        self.assertFalse(resp.body["terminal"])

    def test_a_denied_or_expired_ask_is_terminal_and_says_so(self):
        denied = self._ask(args={"n": 1})
        _resolve(denied, "deny")
        resp = _claim(denied)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "denied")
        self.assertTrue(resp.body["terminal"])

        expiring = self._ask(args={"n": 2})
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, expiring))
            conn.commit()
        resp = _claim(expiring)
        self.assertEqual(resp.body["status"], "expired")
        self.assertTrue(resp.body["terminal"])

    def test_a_grant_is_single_use(self):
        # The gateway can be asked to resume twice — by a retrying agent, or by one
        # that reformulated and fell back to the id. Exactly one claim may run the
        # side effect, and the second answer has to be "spent", which is a different
        # fact from "denied".
        ask = self._ask()
        _resolve(ask, "allow")
        self.assertEqual(_claim(ask).status_code, 200)
        resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(resp.body["spent"])
        self.assertTrue(resp.body["terminal"])
        # Spent is all this endpoint knows. The claim is written before the call, so
        # a claim whose answer was lost spent the grant with nothing run.
        self.assertNotIn("has run", resp.body["detail"])

    def test_another_sandboxs_id_is_unknown_rather_than_forbidden(self):
        # Every tier shares sandbox-net, so an id that leaked between sandboxes must not
        # confirm that it exists: a guessed id and a real one answer identically.
        ask = self._ask()
        _resolve(ask, "allow")
        resp = _claim(ask, client="172.30.0.137")
        self.assertEqual(resp.status_code, 404)
        self.assertIsNone(resp.body["status"])
        # ...and the approval is still there, unclaimed, for the client that raised it.
        self.assertEqual(_claim(ask).status_code, 200)

    def test_an_unknown_id_is_a_terminal_404(self):
        # Terminal like the refusals above, so the gateway reads one field for every
        # answer: an id unknown to this caller does not become known by asking again.
        resp = _claim_with("no-such-approval")
        self.assertEqual(resp.status_code, 404)
        self.assertTrue(resp.body["terminal"])

    def test_the_claim_is_audited_as_the_moment_capability_is_released(self):
        # Two rows for one grant, deliberately: `resolve` records what a human
        # decided, this records that it is being acted on. The gap between them is
        # exactly the window in which an approved call was never run.
        ask = self._ask()
        _resolve(ask, "allow")
        with mock.patch.object(cp.store, "_audit") as audited:
            _claim(ask)
        self.assertEqual(audited.call_args[0][0], "allow")
        self.assertEqual(audited.call_args[1]["stage"], "tool-resume")
        self.assertIn(ask, audited.call_args[1]["reason"])

    def test_auditing_the_split_does_not_leak_it_to_the_caller(self):
        # Two rows, one answer: the branches were split to write different records,
        # and the response must not follow them apart.
        ask = self._ask()
        foreign = _claim(ask, client="172.30.0.137")
        unknown = _claim_with("f" * 32, client="172.30.0.137")
        self.assertEqual((foreign.status_code, foreign.body),
                         (unknown.status_code, unknown.body))

    def test_a_refused_claim_is_not_audited_as_a_release(self):
        # The ask is raised OUTSIDE the patch: registering it audits a hold of its
        # own, and counting that here would report the release this asserts is absent.
        ask = self._ask()
        with mock.patch.object(cp.store, "_audit") as audited:
            _claim(ask)
        self.assertEqual(audited.call_count, 0)

    def test_nothing_here_can_decide_an_ask(self):
        # The criterion for this whole bridge: a caller reaching it cannot GRANT.
        # A claim releases only what a human already approved, so under a rule that
        # still asks, a pending ask stays pending no matter how often it is claimed.
        ask = self._ask()
        for _ in range(3):
            _claim(ask)
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "pending")

    def test_disabling_the_server_stops_a_call_a_human_already_approved(self):
        # The switch has to reach THIS surface, not only the decision endpoint. It is
        # the one-click way to stop a server without touching its rules, and it does
        # not write to `tool_approvals` — so without a policy read here the operator's
        # stop button leaves every outstanding grant redeemable.
        ask = self._ask()
        _resolve(ask, "allow")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(resp.body["terminal"])
        self.assertFalse(resp.body["spent"])
        self.assertIn("disabled", resp.body["detail"])
        self.assertEqual(resp.body["status"], "allowed")
        self.assertIs(resp.body["by_policy"], True)

    def test_revoking_or_denying_the_rule_stops_an_approved_call(self):
        # The same reasoning one level down: the approval was for a call the policy
        # then stopped permitting, and an id is not a grant that outlives its rule.
        # Two shapes of the same operator move. Nothing REPLACES a rule, so flipping
        # one to `deny` is a revoke followed by a write — both halves land here.
        def _flip_to_deny(rule_id):
            cp.api_mcp.revoke_mcp_rule(rule_id, _FakeRequest())
            _tool_rule("create_pull_request", "deny")

        for undo in (lambda rid: cp.api_mcp.revoke_mcp_rule(rid, _FakeRequest()),
                     _flip_to_deny):
            with self.subTest(undo=undo):
                rule_id = _tool_rule("create_pull_request", "ask").body["id"]
                ask = _ask_id(_tool_call(tool="create_pull_request",
                                 args={"title": "x"}))
                _resolve(ask, "allow")
                undo(rule_id)
                resp = _claim(ask)
                self.assertEqual(resp.status_code, 409)
                self.assertIs(resp.body["by_policy"], True)

    def test_a_policy_refusal_leaves_the_grant_to_be_redeemed_later(self):
        # Checked BEFORE the claim, so a refusal does not consume the approval: the
        # server can be switched back on, and the human's answer is still there.
        ask = self._ask()
        _resolve(ask, "allow")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        self.assertEqual(_claim(ask).status_code, 409)
        self.assertIsNone(cp.holds._get_tool_ask(ask)["claimed_at"])
        _enable()
        self.assertEqual(_claim(ask).status_code, 200)

    def test_a_call_stopped_by_policy_is_audited_as_a_deny_not_a_release(self):
        # The record has to distinguish "approved and run" from "approved and
        # refused at the door" — the second is the interesting one, because it is the
        # only evidence the operator's switch did anything.
        ask = self._ask()
        _resolve(ask, "allow")
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        with mock.patch.object(cp.store, "_audit") as audited:
            _claim(ask)
        self.assertEqual(audited.call_args[0][0], "deny")
        self.assertEqual(audited.call_args[1]["stage"], "tool-resume")
        self.assertIn(ask, audited.call_args[1]["reason"])

    def test_every_release_row_records_which_population_called(self):
        # `client_class` is a searchable and grouped audit field, so an operator
        # filtering by class must not lose the row where capability was actually
        # released — a tool ask's own row cannot carry the class.
        ask = self._ask()
        _resolve(ask, "allow")
        with mock.patch.object(cp.store, "_audit") as audited:
            _claim(ask)
        self.assertEqual(audited.call_args[1]["client_class"],
                         cp.policy._client_class(CLASS_IP))

    def _lapse(self, ask):
        """Approve ``ask`` and let the grant window pass, as expiry reads it."""
        _resolve(ask, "allow")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET resolved_at=? WHERE id=?",
                         (time.time() - cp.holds.TOOL_GRANT_TIMEOUT - 3600, ask))
            conn.commit()

    def _assert_no_provenance(self, body):
        # ``resolved_by`` is the operator's peer and UA; the flag is all of it the
        # agent gets.
        self.assertNotIn("resolved_by", body)
        self.assertNotIn("peer=", json.dumps(body))

    def test_a_lapsed_grant_is_told_apart_from_an_unanswered_ask(self):
        # Both rows read `expired`; only one had a human answer it, and the agent
        # must not be told nobody did.
        lapsed = self._ask(args={"n": 1})
        self._lapse(lapsed)
        resp = _claim(lapsed)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "expired")
        self.assertTrue(resp.body["terminal"])
        self.assertIs(resp.body["lapsed"], True)
        self._assert_no_provenance(resp.body)

        unanswered = self._ask(args={"n": 2})
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, unanswered))
            conn.commit()
        resp = _claim(unanswered)
        self.assertEqual(resp.body["status"], "expired")
        self.assertIs(resp.body["lapsed"], False)
        self._assert_no_provenance(resp.body)

    def test_only_an_expired_grant_reads_as_lapsed(self):
        # A human answered each of these too, so ``resolved_by`` alone is not the
        # predicate: an approved-then-withdrawn ask is not a lapse.
        denied = self._ask(args={"n": 1})
        _resolve(denied, "deny")
        withdrawn = self._ask(args={"n": 2})
        _withdraw(withdrawn)
        dropped = self._ask(args={"n": 3})
        _resolve(dropped, "allow")
        _withdraw(dropped)
        for ask, status in ((denied, "denied"), (withdrawn, "withdrawn"),
                            (dropped, "withdrawn")):
            with self.subTest(status=status):
                resp = _claim(ask)
                self.assertEqual(resp.body["status"], status)
                self.assertIs(resp.body["lapsed"], False)
                self._assert_no_provenance(resp.body)

    def test_a_lapsed_grant_answers_as_closed_and_lapsed_whatever_policy_says(self):
        # A closed ask answers as closed whatever policy now says, so a lapsed grant
        # whose server was then disabled still reaches the agent as lapsed.
        ask = self._ask()
        self._lapse(ask)
        cp.api_mcp.edit_mcp_server("mcp-github",
                                   _edit_request(enabled=False),
                                   _FakeRequest())
        resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertIn("not claimable", resp.body["detail"])
        self.assertEqual(resp.body["status"], "expired")
        self.assertIs(resp.body["lapsed"], True)
        self._assert_no_provenance(resp.body)

    def _denies(self, how):
        """Raise a pending ask under a fresh `ask` rule, then make policy deny it the
        way ``how`` names. Returns the ask and a callable that restores the rule."""
        rule_id = _tool_rule("create_pull_request", "ask").body["id"]
        ask = _ask_id(_tool_call(tool="create_pull_request", args={"how": how}))
        if how == "server disabled":
            cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                                       _FakeRequest())
            return ask, _enable
        cp.api_mcp.revoke_mcp_rule(rule_id, _FakeRequest())
        if how == "rule revoked":
            return ask, lambda: _tool_rule("create_pull_request", "ask")
        deny_id = _tool_rule("create_pull_request", "deny").body["id"]

        def restore():
            cp.api_mcp.revoke_mcp_rule(deny_id, _FakeRequest())
            _tool_rule("create_pull_request", "ask")
        return ask, restore

    def test_a_pending_ask_under_a_deny_is_retired_rather_than_left_queued(self):
        # Its agent is told the ask is final, so a card left in the queue would ask a
        # human a question whose answer nobody will come back for.
        for how in ("server disabled", "rule revoked", "rule flipped to deny"):
            with self.subTest(how=how):
                ask, restore = self._denies(how)
                with mock.patch.object(cp.store, "_audit") as audited:
                    resp = _claim(ask)
                self.assertEqual(resp.status_code, 409)
                self.assertEqual(resp.body["status"], "expired")
                self.assertIs(resp.body["by_policy"], True)
                self.assertIs(resp.body["lapsed"], False)
                self.assertTrue(resp.body["terminal"])
                self.assertFalse(resp.body["spent"])
                self.assertIn("not releasable (", resp.body["detail"])
                if how == "server disabled":
                    self.assertIn("disabled", resp.body["detail"])
                with cp.store._connect() as conn:
                    row = conn.execute(
                        "SELECT status, resolved_by FROM tool_approvals WHERE id=?",
                        (ask,)).fetchone()
                self.assertEqual((row["status"], row["resolved_by"]),
                                 ("expired", None))
                self.assertNotIn(ask, [a["id"] for a in cp.holds._list_tool_asks()])
                [call] = audited.call_args_list
                self.assertEqual(call[0][0], "deny")
                self.assertEqual(call[1]["stage"], "tool-resume")
                self.assertEqual(call[1]["approval_id"], ask)
                self.assertIn(ask, call[1]["reason"])
                self.assertNotIn("approved", call[1]["reason"])
                self.assertNotIn("stands", call[1]["reason"])
                # Closed for the operator too, and for good once policy relents.
                self.assertEqual(_resolve(ask, "allow").body["status"], "expired")
                restore()
                resp = _claim(ask)
                self.assertEqual(resp.status_code, 409)
                self.assertEqual(resp.body["status"], "expired")
                self.assertTrue(resp.body["terminal"])
                self.assertNotIn("by_policy", resp.body)

    def test_a_retired_ask_charges_no_withdraw_cooldown(self):
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING_PER_CLIENT", 1), \
                mock.patch.object(cp.holds, "TOOL_WITHDRAW_COOLDOWN", 60):
            ask, restore = self._denies("server disabled")
            _claim(ask)
            restore()
            self.assertEqual(
                _tool_call(tool="create_pull_request", args={"n": 2})["decision"],
                "ask")

    def test_an_approval_landing_before_the_retire_is_kept_and_not_released(self):
        # The human answers between the claim's policy read and its retire. The retire
        # then changes nothing, and the deny already read still decides: the call must
        # not run, and the approval is still there for when the server comes back.
        ask, _ = self._denies("server disabled")
        retire = cp.holds._retire_tool_ask

        def approved_first(approval_id, record):
            self.assertEqual(_resolve(approval_id, "allow").status_code, 200)
            # Policy relents too, so only the deny already read can still refuse.
            _enable()
            return retire(approval_id, record)

        with mock.patch.object(cp.holds, "_retire_tool_ask",
                               side_effect=approved_first):
            resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "allowed")
        self.assertIs(resp.body["by_policy"], True)
        self.assertTrue(resp.body["terminal"])
        self.assertIn("not releasable (", resp.body["detail"])
        self.assertIsNone(cp.holds._get_tool_ask(ask)["claimed_at"])
        self.assertEqual(_claim(ask).status_code, 200)

    def test_a_refusal_landing_before_the_retire_answers_as_the_refusal(self):
        ask, _ = self._denies("server disabled")
        retire = cp.holds._retire_tool_ask

        def denied_first(approval_id, record):
            self.assertEqual(_resolve(approval_id, "deny").status_code, 200)
            return retire(approval_id, record)

        with mock.patch.object(cp.holds, "_retire_tool_ask",
                               side_effect=denied_first), \
                mock.patch.object(cp.store, "_audit") as audited:
            resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "denied")
        self.assertTrue(resp.body["terminal"])
        self.assertNotIn("by_policy", resp.body)
        # The operator's deny writes its own row; the claim writes none.
        self.assertEqual([c for c in audited.call_args_list
                          if c[1].get("stage") == "tool-resume"], [])

    def test_a_closed_or_spent_ask_answers_the_same_whatever_policy_says(self):
        # Policy decides only whether an approval may still be redeemed; an ask with
        # nothing left to redeem answers as what it is.
        denied = self._ask(args={"n": 1})
        _resolve(denied, "deny")
        unanswered = self._ask(args={"n": 2})
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, unanswered))
            conn.commit()
        withdrawn = self._ask(args={"n": 3})
        _withdraw(withdrawn)
        spent = self._ask(args={"n": 4})
        _resolve(spent, "allow")
        self.assertEqual(_claim(spent).status_code, 200)
        asks = {"denied": denied, "expired": unanswered, "withdrawn": withdrawn,
                "spent": spent}
        enabled = {name: _claim(ask) for name, ask in asks.items()}
        cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                                   _FakeRequest())
        for name, ask in asks.items():
            with self.subTest(ask=name):
                with mock.patch.object(cp.store, "_audit") as audited:
                    resp = _claim(ask)
                self.assertEqual((resp.status_code, resp.body),
                                 (enabled[name].status_code, enabled[name].body))
                self.assertNotIn("by_policy", resp.body)
                self.assertTrue(resp.body["terminal"])
                self.assertIs(resp.body["spent"], name == "spent")
                self.assertEqual(audited.call_count, 0)


class ToolWithdrawTests(_ToolBridgeTestCase):
    """``POST /tool/asks/{resume_token}/withdraw`` — the agent taking back its own ask.

    The property that makes it admissible on this bridge is that it only ever REDUCES:
    it retires a question or an unclaimed grant, and nothing it can be asked releases
    a call."""

    def _ask(self, args=None, client=CLASS_IP):
        _tool_rule("create_pull_request", "ask")
        return _ask_id(_tool_call(tool="create_pull_request",
                          args={"title": "x"} if args is None else args,
                          client=client))

    def test_a_pending_ask_leaves_the_operators_queue(self):
        ask = self._ask()
        resp = _withdraw(ask)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.body["status"], "withdrawn")
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "withdrawn")
        self.assertNotIn(ask, [a["id"] for a in cp.holds._list_tool_asks()])

    def test_a_withdrawn_ask_can_no_longer_be_approved_or_claimed(self):
        ask = self._ask()
        _withdraw(ask)
        self.assertIsNone(cp.holds._resolve_tool_ask(ask, "allowed", "test"))
        resp = _claim(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "withdrawn")
        self.assertTrue(resp.body["terminal"])

    def test_an_approved_ask_nobody_claimed_can_be_withdrawn(self):
        # Declining a grant is strictly safe, and otherwise it stays redeemable until
        # TOOL_GRANT_TIMEOUT.
        ask = self._ask()
        _resolve(ask, "allow")
        decided = cp.holds._get_tool_ask(ask)["resolved_at"]
        self.assertEqual(_withdraw(ask).status_code, 200)
        self.assertEqual(_claim(ask).status_code, 409)
        # The human's decision time stays: it records what was decided, and the audit
        # row records that it was dropped.
        self.assertEqual(cp.holds._get_tool_ask(ask)["resolved_at"], decided)

    def test_a_spent_approval_is_left_alone_and_says_so(self):
        # "Its call may have run" must not read as "dropped".
        ask = self._ask()
        _resolve(ask, "allow")
        _claim(ask)
        resp = _withdraw(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertTrue(resp.body["spent"])
        self.assertTrue(resp.body["terminal"])
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "allowed")

    def test_a_closed_ask_is_a_terminal_no_op_naming_its_status(self):
        denied = self._ask(args={"n": 1})
        _resolve(denied, "deny")
        twice = self._ask(args={"n": 2})
        _withdraw(twice)
        for ask, status in ((denied, "denied"), (twice, "withdrawn")):
            with self.subTest(status=status):
                resp = _withdraw(ask)
                self.assertEqual(resp.status_code, 409)
                self.assertEqual(resp.body["status"], status)
                self.assertTrue(resp.body["terminal"])
                self.assertFalse(resp.body["spent"])

    def test_a_stale_grant_reads_as_expired_not_withdrawn(self):
        # The grant window is in the UPDATE, as it is in the claim: a grant past it is
        # expired, and must not be rewritten as something the agent did.
        ask = self._ask()
        _resolve(ask, "allow")
        with mock.patch.object(cp.holds, "TOOL_GRANT_TIMEOUT", -3600):
            resp = _withdraw(ask)
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["status"], "expired")
        self.assertIs(resp.body["lapsed"], True)

    def test_another_sandboxs_id_is_unknown_and_its_ask_survives(self):
        ask = self._ask()
        foreign = _withdraw(ask, client="172.30.0.137")
        unknown = _withdraw_with("f" * 32, client="172.30.0.137")
        self.assertEqual(foreign.status_code, 404)
        self.assertEqual((foreign.status_code, foreign.body),
                         (unknown.status_code, unknown.body))
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "pending")

    def test_withdrawing_frees_the_per_client_slot_after_the_cooldown(self):
        # Not at once: an ask-withdraw loop would otherwise raise cards without limit
        # (``holds.TOOL_WITHDRAW_COOLDOWN``).
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING_PER_CLIENT", 1), \
                mock.patch.object(cp.holds, "TOOL_WITHDRAW_COOLDOWN", 60):
            first = self._ask(args={"n": 1})
            _withdraw(first)
            refused = _tool_call(tool="create_pull_request", args={"n": 2})
            self.assertEqual(refused["decision"], "deny")
            self.assertIn("withdrawn in the last 60s", refused["reason"])
            with cp.store._connect() as conn:
                conn.execute("UPDATE tool_approvals SET resolved_at=? WHERE id=?",
                             (time.time() - 3600, first))
                conn.commit()
            self.assertEqual(
                _tool_call(tool="create_pull_request", args={"n": 2})["decision"],
                "ask")

    def test_withdrawing_says_whether_a_human_had_approved(self):
        # The audit row words the status it withdrew from; the agent is told the
        # same, so a dropped approval is not described as a question still asked.
        approved = self._ask(args={"n": 1})
        _resolve(approved, "allow")
        pending = self._ask(args={"n": 2})
        for ask, was in ((approved, "allowed"), (pending, "pending")):
            with self.subTest(was=was):
                resp = _withdraw(ask)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.body["was"], was)


class WithdrawnPayloadTests(_ToolBridgeTestCase):
    """The pending payload's ``withdrawn`` list: what lets a tool card that left the
    queue say the agent withdrew it, rather than hedge (``holds._list_withdrawn``)."""

    def _ask(self, n, client=CLASS_IP):
        _tool_rule("create_pull_request", "ask")
        return _ask_id(_tool_call(tool="create_pull_request", args={"n": n},
                                  client=client))

    def _withdrawn_at(self, approval_id, at):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET resolved_at=? WHERE id=?",
                         (at, approval_id))
            conn.commit()

    def test_an_ask_withdrawn_while_pending_is_named_and_off_the_queue(self):
        ask = self._ask(1)
        _withdraw(ask)
        payload = cp.holds._pending_payload()
        self.assertEqual(payload["withdrawn"], [ask])
        self.assertNotIn(ask, [c["id"] for c in payload["holds"]])

    def test_only_a_withdrawal_while_pending_is_named(self):
        # Approved then withdrawn: the card left on the operator's own resolve, so
        # there is nothing to explain. Denied and expired asks were never withdrawn.
        approved = self._ask(1)
        _resolve(approved, "allow")
        _withdraw(approved)
        denied = self._ask(2)
        _resolve(denied, "deny")
        expired = self._ask(3)
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, expired))
            conn.commit()
        self.assertEqual(cp.holds._get_tool_ask(approved)["status"], "withdrawn")
        self.assertEqual(cp.holds._pending_payload()["withdrawn"], [])
        self.assertEqual(cp.holds._get_tool_ask(expired)["status"], "expired")

    def test_capped_at_the_tool_card_cap_newest_kept(self):
        with mock.patch.object(cp.holds, "TOOL_WITHDRAW_COOLDOWN", 0):
            asks = [self._ask(n) for n in range(3)]
        for at, ask in enumerate(asks):
            _withdraw(ask)
            self._withdrawn_at(ask, 1000.0 + at)
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 2):
            self.assertEqual(cp.holds._list_withdrawn(), [asks[2], asks[1]])
        # A negative SQLite LIMIT means no limit, so an unclamped cap would send every
        # row the table has ever held.
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", -1):
            self.assertEqual(cp.holds._list_withdrawn(), [])

    def test_the_list_is_stable_while_nothing_happens(self):
        # The stream emits on serialized change, so a field that moved on its own would
        # make every idle page a 1 Hz emitter.
        _withdraw(self._ask(1))
        self._ask(2)
        first = json.dumps(cp.holds._pending_payload(), sort_keys=True)
        self.assertEqual(json.dumps(cp.holds._pending_payload(), sort_keys=True), first)

    def test_the_read_rides_an_index_with_no_sort(self):
        # The table is never pruned, so without the index each listener would scan and
        # sort every withdrawn row ever written, once a second. The plan is of the
        # statement `_list_withdrawn` actually runs, as SQLite expanded it.
        statements = []
        connect = cp.store._connect

        def traced():
            conn = connect()
            conn.set_trace_callback(statements.append)
            return conn

        with mock.patch.object(cp.store, "_connect", traced):
            cp.holds._list_withdrawn()
        [query] = [q for q in statements if q.lstrip().upper().startswith("SELECT")]
        with cp.store._connect() as conn:
            plan = " | ".join(r["detail"] for r in conn.execute(
                "EXPLAIN QUERY PLAN " + query))
        self.assertIn("tool_approvals_status_resolved", plan)
        self.assertNotIn("TEMP B-TREE", plan)

    def test_the_withdrawn_list_is_read_after_the_queue(self):
        # Read before, a withdrawal landing between the two reads would drop the card
        # from the queue with its id missing from the list, and it would keep the
        # vaguer wording for good. Read after, the worst case is an id in both.
        calls = []
        with mock.patch.object(cp.holds, "_list_tool_asks",
                               lambda: calls.append("queue") or []), \
                mock.patch.object(cp.holds, "_list_withdrawn",
                                  lambda: calls.append("withdrawn") or []):
            cp.holds._pending_payload()
        self.assertEqual(calls, ["queue", "withdrawn"])


def _outcome(approval_id, status="ok", server="mcp-github", settled_by="resume",
             reason=None, result_bytes=None, duration=None):
    """An outcome row as ingest stores one, named to ``approval_id`` by the handle
    ``settled_by`` says (``ingest._settle_tool_row``; that marking has its own tests
    in test_control_plane_ingest.py)."""
    with cp.store._connect() as conn:
        conn.execute(
            "INSERT INTO audit(ts, kind, stage, server, tool, approval_id, status, "
            "reason, result_bytes, duration, settled_by) "
            "VALUES (?, 'outcome', 'tool-result', ?, 'create_pull_request', ?, ?, ?, "
            "?, ?, ?)",
            (time.time(), server, approval_id, status, reason, result_bytes, duration,
             settled_by))
        conn.commit()


class GrantedPayloadTests(_ToolBridgeTestCase):
    """The pending payload's ``granted`` list: how each tool ask a human allowed lately
    stands, which its card on the page waits on (``holds._list_granted``)."""

    def setUp(self):
        super().setUp()
        self.rule_id = _tool_rule("create_pull_request", "ask").body["id"]
        self.n = 0

    def _ask(self, client=CLASS_IP):
        self.n += 1
        return _ask_id(_tool_call(tool="create_pull_request",
                                  args={"owner": "acme", "n": self.n}, client=client))

    def _allowed(self, action="allow", **fields):
        ask = self._ask()
        self.assertEqual(_resolve(ask, action, **fields).status_code, 200)
        return ask

    @staticmethod
    def _set(approval_id, **columns):
        with cp.store._connect() as conn:
            for column, value in columns.items():
                conn.execute(f"UPDATE tool_approvals SET {column}=? WHERE id=?",  # noqa: S608
                             (value, approval_id))                # a test's own name
            conn.commit()

    @staticmethod
    def _column(approval_id, column):
        with cp.store._connect() as conn:
            return conn.execute(f"SELECT {column} FROM tool_approvals WHERE id=?",  # noqa: S608
                                (approval_id,)).fetchone()[0]     # a test's own name

    @staticmethod
    def _granted():
        return cp.holds._pending_payload()["granted"]

    def _base(self, ask, *, ran_first=False, pinned=False):
        return {
            "id": ask,
            "pinned": pinned,
            "tool": "create_pull_request",
            "server": "mcp-github",
            "client": CLASS_IP,
            "resolved_at": self._column(ask, "resolved_at"),
            "ran_first": ran_first,
        }

    def _entry(self, approval_id):
        [entry] = [e for e in self._granted() if e["id"] == approval_id]
        return entry

    def _deny_by_policy(self):
        cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest())
        self.rule_id = _tool_rule("create_pull_request", "deny").body["id"]

    # ── each state, with exactly its keys ─────────────────────────────────────

    def test_waiting_until_the_grant_lapses(self):
        ask = self._allowed()
        self.assertEqual(self._entry(ask), {
            **self._base(ask), "state": "waiting",
            "ends_at": self._column(ask, "resolved_at") + cp.holds.TOOL_GRANT_TIMEOUT})

    def test_running_once_claimed(self):
        ask = self._allowed()
        self.assertTrue(_claim(ask).body["ok"])
        self.assertEqual(self._entry(ask), {
            **self._base(ask), "state": "running",
            "claimed_at": self._column(ask, "claimed_at")})

    def test_ended_with_the_rows_store_fields(self):
        ask = self._allowed()
        _claim(ask)
        _outcome(ask, status="tool-error", reason="<b>x</b>", result_bytes=12,
                 duration=0.5)
        self.assertEqual(self._entry(ask), {
            **self._base(ask), "state": "ended", "status": "tool-error",
            "reason": "<b>x</b>", "result_bytes": 12, "duration": 0.5})

    def test_withdrawn_after_the_allow(self):
        ask = self._allowed()
        self.assertEqual(_withdraw(ask).status_code, 200)
        self.assertEqual(self._entry(ask), {**self._base(ask), "state": "withdrawn"})

    def test_lapsed_with_no_earlier_expiry_pass(self):
        # Nothing reads the ask between the lapse and the payload, so only the queue's
        # own expiry pass, run before this list is built, can make it read as lapsed.
        ask = self._allowed()
        with mock.patch.object(cp.holds, "TOOL_GRANT_TIMEOUT", 10.0):
            self._set(ask, resolved_at=time.time() - 120)
            self.assertEqual(self._entry(ask), {**self._base(ask), "state": "lapsed"})

    def test_refused_once_a_claim_is_refused_by_policy_then_running_once_one_lands(self):
        ask = self._allowed()
        self._deny_by_policy()
        self.assertIs(_claim(ask).body["by_policy"], True)
        self.assertEqual(self._entry(ask), {
            **self._base(ask), "state": "refused",
            "ends_at": self._column(ask, "resolved_at") + cp.holds.TOOL_GRANT_TIMEOUT})
        # The first refusal's time is the one kept.
        first = self._column(ask, "refused_at")
        with mock.patch.object(cp.holds.time, "time", return_value=first + 5):
            _claim(ask)
        self.assertEqual(self._column(ask, "refused_at"), first)
        # Policy allows again and the agent's next claim lands: the call runs.
        cp.api_mcp.revoke_mcp_rule(self.rule_id, _FakeRequest())
        _tool_rule("create_pull_request", "ask")
        self.assertTrue(_claim(ask).body["ok"])
        self.assertEqual(self._entry(ask)["state"], "running")

    def test_a_refusal_that_leaves_the_ask_claimable_is_not_a_refusal(self):
        # A foreign caller's claim, and the operator's id presented as a handle, are
        # refused with a `deny` row too, but the agent can still claim.
        ask = self._allowed()
        self.assertEqual(_claim(ask, client="172.30.0.137").status_code, 404)
        self.assertEqual(_claim_with(ask).status_code, 404)
        self.assertEqual(self._entry(ask)["state"], "waiting")
        self.assertIsNone(self._column(ask, "refused_at"))

    def test_a_refusal_is_not_stamped_on_a_claimed_or_closed_ask(self):
        # The stamp is conditional as the claim is, so a claim that landed after the
        # refusal's read keeps its card running, and an ask closed since keeps its own
        # word in the record.
        claimed = self._allowed()
        _claim(claimed)
        withdrawn = self._allowed()
        _withdraw(withdrawn)
        for ask in (claimed, withdrawn):
            cp.holds._mark_refused(ask)
            self.assertIsNone(self._column(ask, "refused_at"))
        self.assertEqual(self._entry(claimed)["state"], "running")

    # ── which outcome row is the card's ───────────────────────────────────────

    def test_an_unsettled_row_alone_leaves_it_running_until_the_call_row(self):
        ask = self._allowed()
        _claim(ask)
        _outcome(ask, status="transport-error", server=cp.holds.UNSETTLED_SERVER)
        self.assertEqual(self._entry(ask)["state"], "running")
        _outcome(ask, status="timeout")
        self.assertEqual(self._entry(ask)["status"], "timeout")
        # A later unsettled row, a second resume's, does not undo the call's.
        _outcome(ask, status="transport-error", server=cp.holds.UNSETTLED_SERVER)
        self.assertEqual(self._entry(ask)["status"], "timeout")

    def test_a_pins_call_row_is_not_the_cards(self):
        ask = self._allowed()
        _outcome(ask, status="rpc-error", settled_by=None)
        self.assertEqual(self._entry(ask)["state"], "waiting")

    def test_the_latest_call_row_is_the_one(self):
        ask = self._allowed()
        _claim(ask)
        _outcome(ask, status="rpc-error")
        _outcome(ask, status="ok")
        self.assertEqual(self._entry(ask)["status"], "ok")

    def test_an_outcome_of_another_card_is_not_this_ones(self):
        ask, other = self._allowed(), self._allowed()
        _outcome(other, status="ok")
        self.assertEqual(self._entry(ask)["state"], "waiting")

    # ── which asks are listed ────────────────────────────────────────────────

    def test_absent_unless_a_human_allowed_it(self):
        denied = self._ask()
        _resolve(denied, "deny")
        unanswered = self._ask()
        self._set(unanswered, deadline=time.time() - 3600)
        withdrawn = self._ask()
        _withdraw(withdrawn)
        retired = self._ask()
        pending = self._ask()
        self._deny_by_policy()
        self.assertIs(_claim(retired).body["by_policy"], True)
        self.assertEqual(
            [self._column(a, "status") for a in (denied, unanswered, withdrawn, retired,
                                                 pending)],
            ["denied", "expired", "withdrawn", "expired", "pending"])
        self.assertEqual(self._granted(), [])

    def test_listed_within_twice_the_wait(self):
        wait = cp.holds.TOOL_OUTCOME_WAIT
        now = time.time()
        ended = self._allowed()
        _claim(ended)
        _outcome(ended)
        withdrawn = self._allowed()
        _withdraw(withdrawn)
        lapsed = self._allowed()
        self._set(lapsed, status="expired")
        for ask in (ended, withdrawn, lapsed):
            # Inside: past one wait, so a page that saw the allow late still finds it.
            self._set(ask, resolved_at=now - 1.5 * wait)
        self.assertEqual({e["id"] for e in self._granted()}, {ended, withdrawn, lapsed})
        for ask in (ended, withdrawn, lapsed):
            self._set(ask, resolved_at=now - 2.5 * wait)
        self.assertEqual(self._granted(), [])

    def test_waiting_and_refused_stay_past_twice_the_wait_until_the_grant_lapses(self):
        wait = cp.holds.TOOL_OUTCOME_WAIT
        grant_window = cp.holds.TOOL_GRANT_TIMEOUT
        now = time.time()
        waiting = self._allowed()
        waiting_rf = self._allowed()
        self._set(waiting_rf, result_sha256="a" * 64)
        refused = self._allowed()
        refused_rf = self._allowed()
        self._set(refused_rf, result_sha256="b" * 64)
        self._deny_by_policy()
        self.assertIs(_claim(refused).body["by_policy"], True)
        self.assertIs(_claim(refused_rf).body["by_policy"], True)
        past_card = now - 2.5 * wait
        self.assertGreater(past_card, now - grant_window)
        for ask in (waiting, waiting_rf, refused, refused_rf):
            self._set(ask, resolved_at=past_card)
        entries = {e["id"]: e for e in self._granted()}
        self.assertEqual(set(entries), {waiting, waiting_rf, refused, refused_rf})
        self.assertEqual(entries[waiting]["state"], "waiting")
        self.assertIs(entries[waiting]["ran_first"], False)
        self.assertEqual(entries[waiting_rf]["state"], "waiting")
        self.assertIs(entries[waiting_rf]["ran_first"], True)
        self.assertEqual(entries[refused]["state"], "refused")
        self.assertIs(entries[refused]["ran_first"], False)
        self.assertEqual(entries[refused]["ends_at"], past_card + grant_window)
        self.assertEqual(entries[refused_rf]["state"], "refused")
        self.assertIs(entries[refused_rf]["ran_first"], True)
        self.assertEqual(entries[refused_rf]["ends_at"], past_card + grant_window)
        # Gone once lapsed without waiting for _expire_tool_asks (exact boundary).
        with mock.patch.object(cp.holds.time, "time", return_value=now):
            self._set(waiting, resolved_at=now - grant_window)
            self._set(refused, resolved_at=now - grant_window)
            self.assertEqual({e["id"] for e in cp.holds._list_granted()},
                             {waiting_rf, refused_rf})
        # And gone after _pending_payload runs _expire_tool_asks.
        for ask in (waiting, waiting_rf, refused, refused_rf):
            self._set(ask, resolved_at=now - grant_window - 3600)
        self.assertEqual(self._granted(), [])

    def test_card_window_exceeding_grant_plus_stall_still_lists_finished_entries(self):
        # Pins the max(2 * TOOL_OUTCOME_WAIT, ...) arm of live_cutoff when the outcome
        # wait is configured longer than half of (TOOL_GRANT_TIMEOUT + TOOL_STALL_GRACE).
        grant_window = cp.holds.TOOL_GRANT_TIMEOUT
        grace = cp.ingest.TOOL_STALL_GRACE
        long_wait = (grant_window + grace) / 2 + 60
        now = time.time()
        ended = self._allowed()
        _claim(ended)
        _outcome(ended)
        self._set(ended, resolved_at=now - (grant_window + grace) - 10)
        with mock.patch.object(cp.holds, "TOOL_OUTCOME_WAIT", long_wait), \
                mock.patch.object(cp.holds.time, "time", return_value=now):
            self.assertEqual([e["id"] for e in self._granted()], [ended])

    def test_running_is_bounded_by_stall_grace_past_twice_the_wait(self):
        wait = cp.holds.TOOL_OUTCOME_WAIT
        grant_window = cp.holds.TOOL_GRANT_TIMEOUT
        grace = cp.ingest.TOOL_STALL_GRACE
        now = time.time()
        plain = self._allowed()
        unsettled = self._allowed()
        _claim(plain)
        _claim(unsettled)
        _outcome(unsettled, status="transport-error", server=cp.holds.UNSETTLED_SERVER)
        # Inside 2 * wait: still listed even past claimed_at + TOOL_STALL_GRACE.
        for ask in (plain, unsettled):
            self._set(ask, resolved_at=now - wait, claimed_at=now - grace - 5)
        self.assertEqual({e["state"] for e in self._granted()}, {"running"})
        self.assertEqual({e["id"] for e in self._granted()}, {plain, unsettled})
        # Past 2 * wait, inside claimed_at + TOOL_STALL_GRACE: still listed, including
        # a grant claimed just before it lapsed so resolved_at is past TOOL_GRANT_TIMEOUT.
        with mock.patch.object(cp.holds.time, "time", return_value=now):
            self._set(plain, resolved_at=now - grant_window - 5,
                      claimed_at=now - grace + 5)
            self._set(unsettled, resolved_at=now - 2.5 * wait,
                      claimed_at=now - grace + 5)
            self.assertEqual({e["id"] for e in self._granted()}, {plain, unsettled})
            # Past 2 * wait, at exact claimed_at + TOOL_STALL_GRACE: gone.
            for ask in (plain, unsettled):
                self._set(ask, claimed_at=now - grace)
            self.assertEqual(self._granted(), [])

    def test_live_precede_finished_under_the_cap_and_granted_cut_counts_live_only(self):
        now = time.time()
        old_live = self._allowed()
        mid_live = self._allowed()
        new_live = self._allowed()
        newest_ended = self._allowed()
        _claim(newest_ended)
        _outcome(newest_ended)
        old_ended = self._allowed()
        _claim(old_ended)
        _outcome(old_ended)
        self._set(old_live, resolved_at=now - 300)
        self._set(mid_live, resolved_at=now - 200)
        self._set(new_live, resolved_at=now - 100)
        self._set(newest_ended, resolved_at=now - 10)
        self._set(old_ended, resolved_at=now - 50)
        # Uncapped: all live newest-first, then all finished newest-first.
        payload = cp.holds._pending_payload()
        self.assertEqual([e["id"] for e in payload["granted"]],
                         [new_live, mid_live, old_live, newest_ended, old_ended])
        self.assertEqual(payload["granted_cut"], 0)
        # Cap cuts one live entry and both finished entries; cut counts only the live one.
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 2):
            payload = cp.holds._pending_payload()
            self.assertEqual([e["id"] for e in payload["granted"]], [new_live, mid_live])
            self.assertEqual(payload["granted_cut"], 1)
        # Cap keeps all live entries and cuts one finished entry: granted_cut stays 0.
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 4):
            payload = cp.holds._pending_payload()
            self.assertEqual([e["id"] for e in payload["granted"]],
                             [new_live, mid_live, old_live, newest_ended])
            self.assertEqual(payload["granted_cut"], 0)
        # A negative cap lists nothing and counts every live entry as cut.
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", -1):
            payload = cp.holds._pending_payload()
            self.assertEqual(payload["granted"], [])
            self.assertEqual(payload["granted_cut"], 3)

    def test_pinned_while_a_live_pin_from_the_card_stands(self):
        # Pinned on `n`, which differs per ask, so neither pin answers the next ask.
        plain = self._allowed()
        pinned = self._allowed("allow_pinned_lease", pins=["n"])
        for_good = self._allowed("allow_pinned", pins=["n"])
        self.assertEqual({e["id"]: e["pinned"] for e in self._granted()},
                         {plain: False, pinned: True, for_good: True})
        # Lapsed, a timed pin answers nothing, though the sweep has not taken it yet.
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_pins SET expires_at=? WHERE approval_id=?",
                         (time.time() - 3600, pinned))
            conn.commit()
        self.assertFalse(self._entry(pinned)["pinned"])

    def test_idle_entries_are_unchanged_as_the_clock_moves(self):
        # The stream emits on serialized change, so an entry that moved on its own
        # would make every idle page a 1 Hz emitter.
        waiting_old = self._allowed()
        self._set(waiting_old, resolved_at=time.time() - 2.5 * cp.holds.TOOL_OUTCOME_WAIT)
        running, ended = self._allowed(), self._allowed()
        _claim(running)
        _claim(ended)
        _outcome(ended)
        p1 = cp.holds._pending_payload()
        first = json.dumps({"granted": p1["granted"], "granted_cut": p1["granted_cut"]},
                           sort_keys=True)
        later = time.time() + 30
        with mock.patch.object(cp.holds.time, "time", return_value=later):
            p2 = cp.holds._pending_payload()
            self.assertEqual(
                json.dumps({"granted": p2["granted"], "granted_cut": p2["granted_cut"]},
                           sort_keys=True), first)
        self.assertEqual({e["state"] for e in p1["granted"]},
                         {"waiting", "running", "ended"})

    def test_the_granted_list_is_read_after_the_queue(self):
        calls = []
        with mock.patch.object(cp.holds, "_list_tool_asks",
                               lambda: calls.append("queue") or []), \
                mock.patch.object(cp.holds, "_list_granted_with_cut",
                                  lambda: calls.append("granted") or ([], 0)):
            cp.holds._pending_payload()
        self.assertEqual(calls, ["queue", "granted"])

    def test_each_read_uses_its_index(self):
        # Both tables are never pruned by default, and this runs once a second per
        # listener. By index name only: the ORDER BY may add a temp B-tree.
        ask = self._allowed("allow_pinned", pins=["owner"])
        _outcome(ask)
        statements = []
        connect = cp.store._connect

        def traced():
            conn = connect()
            conn.set_trace_callback(statements.append)
            return conn

        with mock.patch.object(cp.store, "_connect", traced):
            cp.holds._list_granted()
        reads = [q for q in statements if q.lstrip().upper().startswith("SELECT")]
        self.assertEqual(len(reads), 3)
        with cp.store._connect() as conn:
            plans = [" | ".join(r["detail"] for r in conn.execute(
                "EXPLAIN QUERY PLAN " + q)) for q in reads]
        self.assertIn("tool_approvals_status_resolved", plans[0])
        self.assertIn("audit_settled", plans[1])

    def test_config_serves_the_wait(self):
        with mock.patch.object(cp.holds, "TOOL_OUTCOME_WAIT", 75.0):
            self.assertEqual(cp.api_views.api_config()["tool_outcome_wait"], 75.0)


class WithdrawAuditTests(_ToolBridgeTestCase):
    """What a withdrawal leaves in the trail, asserted through the table."""

    audits = True

    def _ask(self):
        _tool_rule("create_pull_request", "ask")
        return _ask_id(_tool_call(tool="create_pull_request", args={"title": "x"}))

    def _rows(self, approval_id):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT kind, stage, client, server, tool, reason FROM audit "
                "WHERE stage='tool-withdraw' AND approval_id=?",
                (approval_id,)).fetchall()

    @staticmethod
    def _after_approval(approval_id):
        return (f"tool ask {approval_id} withdrawn by the agent after approval, before "
                f"it was claimed; create_pull_request on mcp-github will not run under "
                f"it")

    def test_a_withdrawal_is_one_row_against_the_ask(self):
        ask = self._ask()
        _withdraw(ask)
        [(kind, stage, client, server, tool, reason)] = self._rows(ask)
        self.assertEqual((kind, stage, client), ("withdraw", "tool-withdraw", CLASS_IP))
        self.assertEqual((server, tool), ("mcp-github", "create_pull_request"))
        self.assertIn("pending", reason)

    def test_withdrawing_an_approved_ask_says_after_approval(self):
        ask = self._ask()
        _resolve(ask, "allow")
        _withdraw(ask)
        [row] = self._rows(ask)
        self.assertEqual(row["reason"], self._after_approval(ask))

    def test_an_approval_landing_after_the_read_is_what_was_withdrawn(self):
        # The route reads the ask to check its owner, then retires it. The approval in
        # between is what gets dropped, so the row and the agent must both say so.
        ask = self._ask()
        with _after_the_ask_is_read(lambda: _resolve(ask, "allow")) as answers:
            resp = _withdraw(ask)
        self.assertEqual([a.status_code for a in answers], [200])
        self.assertEqual((resp.status_code, resp.body["was"]), (200, "allowed"))
        [row] = self._rows(ask)
        self.assertEqual(row["reason"], self._after_approval(ask))
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "withdrawn")

    def test_no_write_lands_between_reading_the_ask_and_retiring_it(self):
        # Called directly: through the route, the ownership read starts with the same
        # columns and the hook would fire there.
        ask = self._ask()
        with _write_after_the_read(
                "SELECT id, ts, server, tool, args_json",
                "UPDATE tool_approvals SET status='allowed', resolved_at=? WHERE id=?",
                (time.time(), ask)) as landed:
            retired = cp.holds._withdraw_tool_ask(ask)
        self.assertEqual(landed, [False], "the approval must be refused by the lock")
        self.assertEqual((retired["id"], retired["status"]), (ask, "pending"))
        self.assertEqual(cp.holds._get_tool_ask(ask)["status"], "withdrawn")

    def test_a_foreign_withdrawal_is_audited_as_a_leaked_id(self):
        ask = self._ask()
        _withdraw(ask, client="172.30.0.137")
        [(kind, _stage, client, _server, _tool, reason)] = self._rows(ask)
        self.assertEqual((kind, client), ("deny", "172.30.0.137"))
        self.assertIn(CLASS_IP, reason)

    def test_a_no_op_withdrawal_writes_nothing(self):
        # Repeating a withdrawal is harmless, and should not look like a second one.
        ask = self._ask()
        _withdraw(ask)
        _withdraw(ask)
        self.assertEqual(len(self._rows(ask)), 1)


class RefusedClaimAuditTests(_ToolBridgeTestCase):
    """A claim refused as UNKNOWN still leaves a row. The caller gets one 404 for an
    id that does not exist and for one that belongs to another client, so the
    difference is only ever visible here — and the second is how a leaked approval id
    shows up at all. Asserted through the table for the reason ``audits`` exists."""

    audits = True

    def _ask(self):
        _tool_rule("create_pull_request", "ask")
        return _ask_id(_tool_call(tool="create_pull_request", args={"title": "x"}))

    def _resume_rows(self, approval_id):
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT kind, stage, client, server, tool, reason FROM audit "
                "WHERE stage='tool-resume' AND approval_id=?",
                (approval_id,)).fetchall()

    def test_a_claim_from_another_client_is_audited_against_the_ask(self):
        # The leaked-id signal. The caller is told "unknown"; the operator is told
        # whose id it was, in a row that joins the ask's own history by id.
        ask = self._ask()
        _resolve(ask, "allow")
        _claim(ask, client="172.30.0.137")
        [(kind, stage, client, server, tool, reason)] = self._resume_rows(ask)
        self.assertEqual((kind, stage, client), ("deny", "tool-resume", "172.30.0.137"))
        self.assertEqual((server, tool), ("mcp-github", "create_pull_request"))
        self.assertIn(CLASS_IP, reason)                     # whose id it was

    def test_an_unknown_value_is_audited_with_no_id_and_the_value_in_the_reason(self):
        # It names no ask, so the row joins none: a value written to `approval_id`
        # would read as one in the column the trail is queried by.
        _claim_with("f" * 32, client="172.30.0.137")
        with cp.store._connect() as conn:
            [row] = conn.execute(
                "SELECT kind, client, server, tool, approval_id, reason FROM audit "
                "WHERE stage='tool-resume'").fetchall()
        self.assertEqual((row["kind"], row["client"]), ("deny", "172.30.0.137"))
        self.assertEqual((row["server"], row["tool"], row["approval_id"]),
                         (None, None, None))
        self.assertIn("unknown", row["reason"])
        self.assertIn("f" * 32, row["reason"])

    def test_polling_a_pending_ask_writes_nothing(self):
        # What keeps the new rows from becoming a flood: an agent waiting on a human
        # re-claims its own pending id, and that answer is a delay, not a refusal.
        # It takes no write lock either: a second connection holds BEGIN IMMEDIATE
        # across the claims, so any write (even a zero-row UPDATE) fails locked.
        pending = self._ask()
        _read_only("get_message")
        _run_first_rule()
        preparing = _ask_id(_tool_call(tool="get_message", args={"id": "1a"}))
        self.assertEqual(_ask_row(preparing)["status"], "preparing")
        rule_id = _tool_rule("edit_issue", "ask").body["id"]
        allowed = _ask_id(_tool_call(tool="edit_issue", args={"title": "y"}))
        self.assertEqual(_edit_tool_rule(rule_id, "allow").status_code, 200)
        self.assertEqual(
            cp.policy._decide_tool("mcp-github", "edit_issue")[0], "allow")

        for name, ask in (("pending", pending),
                          ("preparing", preparing),
                          ("pending under allow", allowed)):
            with self.subTest(case=name):
                writer = cp.store._connect()
                try:
                    writer.execute("BEGIN IMMEDIATE")
                    for _ in range(3):
                        resp = _claim(ask)
                        self.assertEqual(resp.status_code, 409)
                        self.assertEqual(resp.body["status"], "pending")
                        self.assertFalse(resp.body["terminal"])
                finally:
                    writer.rollback()
                    writer.close()
                self.assertEqual(self._resume_rows(ask), [])


class ResumeTokenSeparationTests(_ToolBridgeTestCase):
    """Two handles on one ask: the agent's resume token, which claim and withdraw take,
    and the operator's id, which ``resolve`` takes and which nothing the agent side
    receives may carry. Asserted on every answer and every audit row an ask's life
    writes, since one wide select or one f-string is all a leak takes."""

    audits = True

    def setUp(self):
        super().setUp()
        _tool_rule("create_pull_request", "ask")

    @staticmethod
    def _raise(n, client=CLASS_IP):
        return _tool_call(tool="create_pull_request", args={"n": n}, client=client)

    @staticmethod
    def _text(resp):
        return json.dumps(resp.body if hasattr(resp, "body") else resp)

    def test_no_answer_the_agent_side_gets_carries_the_id(self):
        fresh = self._raise(1)
        joined = self._raise(1)
        ask = _ask_id(fresh)
        self.assertTrue(joined["joined"])
        self.assertEqual(joined["resume_token"], fresh["resume_token"])
        answers = {"ask": fresh, "joined ask": joined,
                   "pending claim": _claim(ask),
                   "foreign claim": _claim(ask, client="172.30.0.137"),
                   "unknown claim": _claim_with("f" * 32),
                   "id claim": _claim_with(ask)}
        _resolve(ask, "allow")
        answers["claim"] = _claim(ask)
        answers["spent claim"] = _claim(ask)
        answers["spent withdraw"] = _withdraw(ask)
        other = _ask_id(self._raise(2))
        answers["withdraw"] = _withdraw(other)
        answers["closed withdraw"] = _withdraw(other)
        refused = _ask_id(self._raise(3))
        _resolve(refused, "allow")
        retired = _ask_id(self._raise(4))
        cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                                   _FakeRequest())
        answers["policy-refused claim"] = _claim(refused)
        answers["policy-retired claim"] = _claim(retired)
        self.assertEqual(answers["claim"].status_code, 200)
        self.assertEqual(answers["policy-retired claim"].body["status"], "expired")
        for name, answer in answers.items():
            with self.subTest(answer=name):
                for approval_id in (ask, other, refused, retired):
                    self.assertNotIn(approval_id, self._text(answer))

    def test_an_operator_id_is_unknown_to_claim_and_withdraw_and_says_so(self):
        ask = _ask_id(self._raise(1))
        _resolve(ask, "allow")
        for presented in (_claim_with(ask), _withdraw_with(ask)):
            self.assertEqual(presented.status_code, 404)
            self.assertTrue(presented.body["terminal"])
            self.assertEqual(presented.body, _claim_with("f" * 32).body)
        with cp.store._connect() as conn:
            rows = conn.execute(
                "SELECT kind, stage, server, tool, reason FROM audit "
                "WHERE approval_id=? AND stage IN ('tool-resume', 'tool-withdraw') "
                "ORDER BY id", (ask,)).fetchall()
        self.assertEqual([(r["kind"], r["stage"], r["server"], r["tool"]) for r in rows],
                         [("deny", "tool-resume", "mcp-github", "create_pull_request"),
                          ("deny", "tool-withdraw", "mcp-github",
                           "create_pull_request")])
        for row in rows:
            self.assertIn("operator's approval id", row["reason"])
        # Nothing was claimed or withdrawn by the id: the token still redeems it.
        self.assertEqual(_claim(ask).status_code, 200)

    def test_resolve_given_a_token_decides_nothing(self):
        answer = self._raise(1)
        resp = _resolve(answer["resume_token"], "allow")
        self.assertNotEqual(resp.status_code, 200)
        self.assertEqual(cp.holds._get_tool_ask(_ask_id(answer))["status"], "pending")
        self.assertEqual(_claim(_ask_id(answer)).body["status"], "pending")

    def test_the_token_reaches_no_operator_surface(self):
        # Every row an ask's life writes, through each branch: the hold, a join, a
        # pending poll, a foreign and an id-presented claim, the click, a
        # policy-refused claim, a policy-retired one, the release, a withdrawal, and an
        # expiry.
        tokens = []
        first = self._raise(1)
        tokens.append(first["resume_token"])
        ask = _ask_id(first)
        self._raise(1)
        _claim(ask)
        _claim(ask, client="172.30.0.137")
        _withdraw(ask, client="172.30.0.137")
        _claim_with(ask)
        payload = json.dumps(cp.holds._pending_payload())
        resolved = _resolve(ask, "allow")
        retired = self._raise(4)
        tokens.append(retired["resume_token"])
        cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                                   _FakeRequest())
        _claim(ask)
        self.assertEqual(_claim(_ask_id(retired)).body["status"], "expired")
        _enable()
        _claim(ask)
        dropped = self._raise(2)
        tokens.append(dropped["resume_token"])
        _withdraw(_ask_id(dropped))
        lapsing = self._raise(3)
        tokens.append(lapsing["resume_token"])
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, _ask_id(lapsing)))
            conn.commit()
        cp.holds._expire_tool_asks()
        with cp.store._connect() as conn:
            audit = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit")])
            kinds = {(r["kind"], r["stage"]) for r in conn.execute(
                "SELECT kind, stage FROM audit")}
        # The branches above did write their rows, so their absence below is evidence.
        self.assertLessEqual({("hold", "tool-call"), ("deny", "tool-resume"),
                              ("deny", "tool-withdraw"), ("allow", "tool-resume"),
                              ("withdraw", "tool-withdraw"), ("deny", "tool-ask")},
                             kinds)
        for token in tokens:
            with self.subTest(token=token):
                self.assertNotIn(token, payload)
                self.assertNotIn(token, self._text(resolved))
                self.assertNotIn(token, audit)


class ToolOwedLineTests(_ToolBridgeTestCase):
    """The answers after which the gateway writes an outcome line, and so the ones the
    tool stream owes a line for (``ingest._check_growth``): an allowed call and a
    granted claim. A deny, an ask and a refused claim run nothing, so owe nothing."""

    def setUp(self):
        super().setUp()
        # Found by its file, not by name, so a handler counting under any other key
        # than the stream's own is caught.
        self.stream = next(s for s in cp.ingest.STREAMS
                           if s.path == cp.ingest.TOOL_AUDIT_LOG)

    def owed(self):
        return cp.ingest._owed.get(self.stream.name, 0)

    def _approved(self):
        _tool_rule("create_pull_request", "ask")
        ask = _ask_id(_tool_call(tool="create_pull_request", args={"title": "x"}))
        _resolve(ask, "allow")
        return ask

    def test_an_allowed_call_owes_one_line(self):
        _tool_rule("get_me", "allow")
        before = self.owed()
        self.assertEqual(_tool_call()["decision"], "allow")
        self.assertEqual(self.owed(), before + 1)

    def test_a_granted_claim_owes_one_line(self):
        ask = self._approved()
        before = self.owed()
        self.assertEqual(_claim(ask).status_code, 200)
        self.assertEqual(self.owed(), before + 1)

    def test_a_deny_or_an_ask_owes_nothing(self):
        _tool_rule("delete_file", "deny")
        _tool_rule("create_pull_request", "ask")
        before = self.owed()
        self.assertEqual(_tool_call(tool="delete_file")["decision"], "deny")
        self.assertEqual(
            _tool_call(tool="create_pull_request", args={"n": 1})["decision"], "ask")
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING", 0):
            self.assertEqual(
                _tool_call(tool="create_pull_request", args={"n": 2})["decision"],
                "deny")
        self.assertEqual(self.owed(), before)

    def test_a_refused_claim_owes_nothing(self):
        _tool_rule("create_pull_request", "ask")
        pending = _ask_id(_tool_call(tool="create_pull_request", args={"n": 1}))
        disabled = self._approved()
        before = self.owed()
        self.assertEqual(_claim(pending).status_code, 409)
        self.assertEqual(_claim(disabled, client="172.30.0.137").status_code, 404)
        cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                                   _FakeRequest())
        resp = _claim(disabled)
        self.assertEqual(resp.status_code, 409)
        self.assertIs(resp.body["by_policy"], True)
        self.assertEqual(self.owed(), before)

    def test_an_answer_whose_audit_row_fails_owes_nothing(self):
        # A 500 is an answer the gateway never acts on, so it never writes a line.
        _tool_rule("get_me", "allow")
        ask = self._approved()
        before = self.owed()
        with mock.patch.object(cp.store, "_audit", side_effect=RuntimeError("locked")):
            with self.assertRaises(RuntimeError):
                _tool_call()
            with self.assertRaises(RuntimeError):
                _claim(ask)
        self.assertEqual(self.owed(), before)


class ToolCorrelationColumnTests(_ToolBridgeTestCase):
    """``audit.server`` / ``audit.tool`` / ``audit.approval_id`` — the trail as
    something to QUERY rather than to grep.

    Every column the audit table had was egress vocabulary, so a tool decision borrowed
    it by writing "create_pull_request on mcp-github: ..." into ``reason``. That reads
    well and joins to nothing. One tool ask writes rows at three separate moments here —
    the hold, the human's click, the claim — and with the id only inside prose, the
    single question an operator has after an approval ("what came of it?") is a string
    search whose recall depends on wording that has been reworded before.

    So the property under test is ONE APPROVAL, ONE KEY: every row that belongs to an
    ask carries its id in a column. Asserted through the endpoints rather than on
    ``_audit`` calls, because the value has to survive the write — a kwarg that reaches
    ``_audit`` and not the table would pass a mock-based test and leave the column
    empty."""

    audits = True

    def _rows_for(self, approval_id):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, server, tool, approval_id FROM audit "
                "WHERE approval_id=? ORDER BY id", (approval_id,))]

    def test_one_ask_is_three_rows_reachable_by_its_id_alone(self):
        # The end-to-end property, and the one the UI's outcome-on-the-card needs: the
        # hold, the human's answer and the release are selectable together WITHOUT
        # parsing a sentence. The stages are asserted as a set because what matters is
        # that none of the three is missing, not the order they were written in.
        _tool_rule("create_pull_request", "ask")
        approval_id = _ask_id(_tool_call(tool="create_pull_request",
                                 args={"title": "x"}))
        _resolve(approval_id, "allow")
        _claim(approval_id)
        rows = self._rows_for(approval_id)
        self.assertEqual({r["stage"] for r in rows},
                         {"tool-call", "tool-ask", "tool-resume"})
        for row in rows:
            with self.subTest(stage=row["stage"]):
                self.assertEqual(row["server"], "mcp-github")
                self.assertEqual(row["tool"], "create_pull_request")

    def test_every_row_of_one_ask_carries_the_same_client_class(self):
        # Filtering the audit by class must not drop the human's decision: the hold
        # and the answer both belong to the one agent that asked.
        _tool_rule("create_pull_request", "ask")
        approval_id = _ask_id(_tool_call(tool="create_pull_request",
                                 args={"title": "x"}))
        _resolve(approval_id, "deny")
        with cp.store._connect() as conn:
            rows = conn.execute("SELECT stage, client_class FROM audit "
                                "WHERE approval_id=?", (approval_id,)).fetchall()
        self.assertEqual({r["stage"] for r in rows}, {"tool-call", "tool-ask"})
        classes = {r["client_class"] for r in rows}
        self.assertEqual(len(classes), 1, classes)
        self.assertIsNotNone(classes.pop())

    def test_a_decided_call_names_its_tool_without_an_approval(self):
        # `allow` and `deny` answer immediately, so there is no id to carry — and the
        # server/tool pair still has to be a column, because "everything that touched
        # this server" must not silently omit the calls that never became asks. Those
        # are the rows that grow with every tool an operator allows.
        _tool_rule("get_me", "allow")
        _tool_call(tool="get_me")
        _tool_call(tool="merge_pull_request")            # unconfigured, so denied
        with cp.store._connect() as conn:
            rows = {r["tool"]: (r["kind"], r["server"], r["approval_id"])
                    for r in conn.execute(
                        "SELECT kind, server, tool, approval_id FROM audit "
                        "WHERE stage='tool-call'")}
        self.assertEqual(rows, {"get_me": ("allow", "mcp-github", None),
                                "merge_pull_request": ("deny", "mcp-github", None)})

    def test_a_call_naming_no_server_records_null_rather_than_a_blank(self):
        # The bridge accepts an empty server/tool and denies them (the `(no tool)`
        # wording in the reason). An empty STRING in a column would be a third state
        # beside "absent" and "present" that every reader would have to know about, and
        # the one thing a record must not do is assert something nothing observed.
        _tool_call(server="", tool="")
        with cp.store._connect() as conn:
            row = conn.execute("SELECT server, tool FROM audit "
                               "WHERE stage='tool-call'").fetchone()
        self.assertEqual((row["server"], row["tool"]), (None, None))

    def test_a_surface_change_names_the_server_it_concerns(self):
        # The `observe` row is NOT a decision, and it still belongs to a server — so a
        # filter for one server must not drop exactly the supply-chain rows. The name
        # travels beside the line from `inventory.changes` rather than being read back
        # out of it, which is the whole point of the column.
        cp.api_tool.tool_inventory(cp.api_tool.InventoryRequest(servers={
            "mcp-github": {"status": "ok", "tools": [{"name": "get_me"}]}}),
            _FakeRequest())
        cp.api_tool.tool_inventory(cp.api_tool.InventoryRequest(servers={
            "mcp-github": {"status": "ok", "tools": [{"name": "get_me"},
                                                     {"name": "delete_repository"}]}}),
            _FakeRequest())
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT server, reason FROM audit WHERE stage='mcp-tools' "
                "ORDER BY id")]
        self.assertEqual([r["server"] for r in rows], ["mcp-github", "mcp-github"])
        self.assertIn("delete_repository", rows[-1]["reason"])

    def test_writing_a_rule_is_filed_under_the_tool_it_governs(self):
        # Policy rows and the calls they decide, selectable together. Without this, "why
        # did this tool start being allowed" and "what did it do" are two searches over
        # two wordings, and only one of them is in the same vocabulary as the decision.
        rule_id = _tool_rule("get_me", "allow").body["id"]
        cp.api_mcp.revoke_mcp_rule(rule_id, _FakeRequest())
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, server, tool FROM audit WHERE stage='tool-policy' "
                "ORDER BY id")]
        self.assertEqual(rows, [{"kind": "create", "server": "mcp-github",
                                 "tool": "get_me"},
                                {"kind": "revoke", "server": "mcp-github",
                                 "tool": "get_me"}])

    def test_an_egress_decision_leaves_the_tool_columns_empty(self):
        # The columns are additive, not a re-interpretation of the table. An egress row
        # whose identity is host/port/url must not acquire a tool identity it never had
        # — that would make `WHERE server IS NOT NULL` stop meaning "tool rows".
        _set_rules([("example.com", "allow")])
        cp.api_authorize.authorize(_auth_req("example.com"))
        with cp.store._connect() as conn:
            row = conn.execute("SELECT server, tool, approval_id FROM audit "
                               "WHERE host='example.com'").fetchone()
        self.assertEqual((row["server"], row["tool"], row["approval_id"]),
                         (None, None, None))


class ActorColumnTests(_ToolBridgeTestCase):
    """``audit.actor`` beside ``audit.client``: who performed the act, and which
    sandbox's request the row concerns.

    Before the column the operator was in ``reason`` prose on six kinds of row and the
    gateway was in ``client`` on one, so "what did this operator do" was a text search
    and a search for a sandbox could match an inventory push."""

    audits = True
    OPERATOR = "172.31.0.9"

    def _operator(self):
        return _FakeRequest(peer=self.OPERATOR)

    def _rows(self, where, *params):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, client, client_class, actor, reason "  # noqa: S608
                "FROM audit "
                f"WHERE {where} ORDER BY id", params)]

    def test_every_configuration_change_names_its_actor_and_no_client(self):
        # No sandbox asked for any of these, so `client` is empty and so is the class
        # derived from it. An egress rule's class is in its reason instead.
        op = self._operator()
        rule = _create(".example.com", "allow", request=op).body["id"]
        _edit_rule(rule, "example.com", "allow", op)
        _revoke_rule(rule, op)
        cp.api_egress.revoke_lease(
            LeaseRevokeTests._insert(self, "api.example.com", 900), op)
        tool = _tool_rule("get_me", "allow", request=op).body["id"]
        _edit_tool_rule(tool, "ask", op)
        cp.api_mcp.revoke_mcp_rule(tool, op)
        _register("mcp-other", request=op)
        cp.api_mcp.edit_mcp_server("mcp-other",
                                   _edit_request(enabled=True, server="mcp-other"), op)
        cp.api_mcp.revoke_mcp_server("mcp-other", op)

        rows = self._rows("stage IN ('policy', 'tool-policy', 'mcp-server')")
        mine = [r for r in rows if f"peer={self.OPERATOR}" in (r["actor"] or "")]
        self.assertEqual(len(mine), 10)
        for row in rows:                       # setUp's register and enable included
            with self.subTest(stage=row["stage"], kind=row["kind"]):
                self.assertIsNotNone(row["actor"])
                self.assertEqual((row["client"], row["client_class"]), (None, None))
                # Said once, in its column; the reason says what happened.
                self.assertNotIn("peer=", row["reason"])

    def test_a_human_answer_to_a_tool_ask_keeps_the_asker_and_names_the_answerer(self):
        _tool_rule("create_pull_request", "ask")
        ask = _ask_id(_tool_call(tool="create_pull_request", args={"title": "x"}))
        _resolve(ask, "deny", self._operator())
        [row] = self._rows("stage='tool-ask' AND approval_id=?", ask)
        self.assertEqual((row["client"], row["client_class"]),
                         (CLASS_IP, cp.policy._client_class(CLASS_IP)))
        self.assertIn(f"peer={self.OPERATOR}", row["actor"])
        self.assertNotIn("peer=", row["reason"])

    def test_an_egress_request_a_human_decided_names_the_human(self):
        saved = cp.holds.HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT = 5
        try:
            t, _result, approval_id = HoldHandshakeTests._authorize_in_thread(
                self, "decided.example.com")
            _resolve(approval_id, "deny_once", self._operator())
            t.join(2)
        finally:
            cp.holds.HOLD_TIMEOUT = saved
        hold, decided = self._rows("host='decided.example.com'")
        self.assertEqual((hold["kind"], hold["actor"]), ("hold", None))
        self.assertEqual((decided["kind"], decided["client"]), ("deny", CLASS_IP))
        self.assertIn(f"peer={self.OPERATOR}", decided["actor"])
        self.assertNotIn("peer=", decided["reason"])

    def test_rows_nobody_acted_on_carry_no_actor(self):
        # Policy answered, or a window ran out. An actor here would claim a human was
        # involved in a decision no human saw.
        _set_rules([("example.com", "allow")])
        cp.api_authorize.authorize(_auth_req("example.com", stage="connect"))
        _tool_rule("get_me", "allow")
        _tool_call(tool="get_me")
        _tool_rule("create_pull_request", "ask")
        saved = cp.holds.HOLD_TIMEOUT, cp.holds.TOOL_HOLD_TIMEOUT
        cp.holds.HOLD_TIMEOUT, cp.holds.TOOL_HOLD_TIMEOUT = 0.05, -3600
        try:
            cp.api_authorize.authorize(_auth_req("nobody.example.com", stage="connect"))
            _tool_call(tool="create_pull_request", args={"title": "x"})
            cp.holds._expire_tool_asks()
        finally:
            cp.holds.HOLD_TIMEOUT, cp.holds.TOOL_HOLD_TIMEOUT = saved
        rows = self._rows("stage NOT IN ('policy', 'tool-policy', 'mcp-server')")
        self.assertEqual({(r["stage"], r["kind"]) for r in rows},
                         {("connect", "allow"), ("connect", "hold"),
                          ("connect", "deny"), ("tool-call", "allow"),
                          ("tool-call", "hold"), ("tool-ask", "deny")})
        for row in rows:
            with self.subTest(stage=row["stage"], kind=row["kind"]):
                self.assertIsNone(row["actor"])

    def test_no_handler_builds_a_reason_with_the_actor_in_it(self):
        # The tests above exercise the writers that exist; this covers the next one.
        # Every actor a handler holds is a local named for what it is, so one
        # interpolated into an f-string is an actor on its way into a reason.
        for name in ("{actor}", "{resolved_by}", "{granted_by}"):
            with self.subTest(name=name):
                self.assertNotIn(name, _HANDLER_SOURCE)

    def test_an_inventory_push_names_the_gateway_as_actor_not_as_client(self):
        # The one row that used to put an actor in `client`: a formatted provenance
        # string where every other row has a sandbox address.
        cp.api_tool.tool_inventory(cp.api_tool.InventoryRequest(servers={
            "mcp-github": {"status": "ok", "tools": [{"name": "get_me"}]}}),
            _FakeRequest(peer="172.29.0.4"))
        [row] = self._rows("stage='mcp-tools'")
        self.assertEqual((row["client"], row["client_class"]), (None, None))
        self.assertIn("peer=172.29.0.4", row["actor"])


class ToolArgumentsChangedAuditTests(_ToolBridgeTestCase):
    """A tool's arguments moving is an `observe` row on `mcp-tools`, as a new tool is:
    a plain `allow` on a dispatcher widens when its enum grows, and the rule is not
    bound to the schema, so this row is what records it."""

    audits = True

    def _push(self, digest: str) -> None:
        cp.api_tool.tool_inventory(cp.api_tool.InventoryRequest(servers={
            "mcp-github": {"status": "ok", "tools": [
                {"name": "pull_request_read", "digest": digest}]}}), _FakeRequest())

    def test_a_moved_digest_is_an_observe_row_naming_server_and_tool(self):
        _tool_rule("pull_request_read", "allow")
        self._push("a" * 64)
        self._push("a" * 64)
        self._push("b" * 64)
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, server, reason FROM audit WHERE stage='mcp-tools' "
                "ORDER BY id")]
        self.assertEqual([(r["kind"], r["server"]) for r in rows],
                         [("observe", "mcp-github")] * 2)
        self.assertEqual(rows[-1]["reason"],
                         "mcp-github changed the arguments of pull_request_read")
        self.assertNotIn("b" * 64, rows[-1]["reason"])


class InventoryShapeTests(_ToolBridgeTestCase):
    """A push of the wrong shape is a 400 the gateway logs, not a 500. On main each of
    these raised past ``InventoryError`` out of ``inventory.record``."""

    def _push(self, server_body: dict):
        return cp.api_tool.tool_inventory(cp.api_tool.InventoryRequest(servers={
            "mcp-github": server_body}), _FakeRequest())

    def test_a_tool_list_that_is_not_a_list_is_a_400(self):
        for bad in ({"name": "get_me"}, 7):
            with self.subTest(tools=bad):
                resp = self._push({"status": "ok", "tools": bad})
                self.assertEqual(resp.kwargs.get("status_code"), 400)
                self.assertFalse(resp.body["ok"])
                self.assertIn("not a list", resp.body["detail"])

    def test_a_malformed_entry_is_dropped_and_the_push_accepted(self):
        resp = self._push({"status": "ok", "tools": [
            {"name": 5}, {"name": ["x"]},
            {"name": "get_me", "annotations": "ro"}]})
        self.assertTrue(resp.body["ok"])
        seen = cp.inventory.snapshot()["mcp-github"]
        self.assertEqual((seen["tools"], seen["read_only"], seen["unnameable"]),
                         (["get_me"], [], 2))


class TwoServersOneToolNameTests(_ToolBridgeTestCase):
    """The reason ``server`` is a COLUMN and ``tool_rules`` is UNIQUE on the pair.

    Tool names are not namespaced across servers: two servers can each expose an
    `issue_read`, and nothing in the name says which. If the audit trail could not tell
    them apart, every query about one server would quietly merge in the other's history
    — and policy would be worse than quiet, since one server's rule would decide the
    other's identically named tool.

    The multi-server path has never run against real containers (only one is
    registered in `mcp-servers.yml`), which is exactly why it is asserted here."""

    audits = True

    def setUp(self):
        super().setUp()
        _register("mcp-other")
        _enable("mcp-other")

    def test_a_rule_on_one_server_does_not_decide_the_others_tool(self):
        # The boundary, not the bookkeeping. `issue_read` is allowed on one server and
        # unconfigured on the other, and unconfigured is DENIED — so a leak here is a
        # call running against a server no one ruled.
        _tool_rule("issue_read", "allow", server="mcp-github")
        self.assertEqual(_tool_call(server="mcp-github", tool="issue_read")["decision"],
                         "allow")
        self.assertEqual(_tool_call(server="mcp-other", tool="issue_read")["decision"],
                         "deny")

    def test_both_servers_can_hold_a_rule_for_the_same_tool_name(self):
        # UNIQUE(server, tool), not UNIQUE(tool). A constraint on the name alone would
        # make the second write fail or silently no-op, leaving one server unruled
        # while the operator believes they configured it.
        _tool_rule("issue_read", "allow", server="mcp-github")
        _tool_rule("issue_read", "deny", server="mcp-other")
        self.assertEqual(_tool_call(server="mcp-github", tool="issue_read")["decision"],
                         "allow")
        self.assertEqual(_tool_call(server="mcp-other", tool="issue_read")["decision"],
                         "deny")

    def test_the_audit_rows_are_told_apart_by_the_column(self):
        # And not by parsing the reason prose, which names both but is a sentence.
        _tool_rule("issue_read", "allow", server="mcp-github")
        _tool_rule("issue_read", "deny", server="mcp-other")
        _tool_call(server="mcp-github", tool="issue_read")
        _tool_call(server="mcp-other", tool="issue_read")
        with cp.store._connect() as conn:
            rows = {r["server"]: r["kind"] for r in conn.execute(
                "SELECT server, kind FROM audit WHERE tool='issue_read'")}
        self.assertEqual(rows, {"mcp-github": "allow", "mcp-other": "deny"})


class LiveFeedTests(_CPTestCase):
    """``store._audit``'s stdout mirror, which is `make logs-cp`. Its fields come from
    the far side of every boundary the store has — a host the agent named, a tool
    name, a third party's error — so one row has to stay one line."""

    audits = True

    def test_a_field_cannot_add_a_line_to_the_feed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cp.store._audit("deny", stage="http", host="a.example\nAUDIT allow b",
                            reason="refused\r\x1bAUDIT allow c")
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("a.example\\nAUDIT allow b", lines[0])
        self.assertNotIn("\x1b", lines[0])

    def test_a_lone_surrogate_is_printed_escaped(self):
        # A strict UTF-8 stdout, the stricter harness: a StringIO prints a surrogate
        # whole, while the container's python opens stdout with surrogateescape, which
        # writes U+DC80 to U+DCFF as raw bytes and raises on every other surrogate. A
        # high and a low one, so neither half of the range can go unescaped.
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="utf-8", errors="strict")
        with contextlib.redirect_stdout(out):
            cp.store._audit("deny", stage="http", host="a" + _SURROGATE + ".example",
                            reason="r" + chr(0xDFFF))
        out.flush()
        self.assertEqual(raw.getvalue().decode(),
                         f"AUDIT deny stage=http host=a{_ESCAPED}.example "
                         f":: r{chr(92)}udfff\n")


class LoneSurrogateTests(_ToolBridgeTestCase):
    """A lone surrogate in a request that passes validation, on every enforcer route.
    It has no UTF-8 form, so SQLite cannot bind it: each route answers rather than
    500s, and the attempt is audited with the surrogate escaped."""

    audits = True

    def _audit_rows(self, *columns):
        # The column names are this class's own literals.
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(
                f"SELECT {', '.join(('kind', *columns, 'reason'))} "  # noqa: S608
                "FROM audit ORDER BY id")]

    @staticmethod
    def _forget_audit():
        """Drop the rows setUp wrote, so a test reads only its own."""
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            conn.commit()

    def _count(self, table):
        with cp.store._connect() as conn:
            return conn.execute(
                f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608

    def test_an_escaped_field_is_capped_after_the_escape(self):
        # Capped first, a field of surrogates would be stored at six times the cap.
        n = cp.store.DRAIN_MAX_FIELD
        self._forget_audit()
        cp.store._audit("deny", stage="http", host=_SURROGATE * n)
        with cp.store._connect() as conn:
            (host,), = conn.execute("SELECT host FROM audit").fetchall()
        self.assertEqual(host, (_ESCAPED * n)[:n])

    def test_authorize_refuses_each_field_and_audits_it(self):
        # The host is unmatched, so every field but `host` reaches the hold path if
        # the guard does not stop it first: the empty registry is what shows the
        # guard sits ahead of the slot.
        fields = {"host": "unmatched.example", "proto": "https", "client": CLASS_IP,
                  "method": "GET", "url": "https://unmatched.example/", "stage": "http"}
        for name in fields:
            with self.subTest(field=name):
                self._forget_audit()
                sent = {**fields, name: fields[name] + _SURROGATE}
                resp = cp.api_authorize.authorize(cp.api_authorize.AuthorizeRequest(
                    port=443, **sent))
                self.assertEqual((resp.decision, resp.reason, resp.refusal),
                                 ("deny", cp.store.UNENCODABLE, "policy"))
                self.assertEqual(self._audit_rows(*fields), [
                    ("deny", *[v.replace(_SURROGATE, _ESCAPED)
                               for v in sent.values()], cp.store.UNENCODABLE)])
                self.assertEqual(self._count("approvals"), 0)
                self.assertEqual((cp.holds._GROUPS, cp.holds._PENDING_EVENTS,
                                  cp.holds._PENDING_WAITERS), ({}, {}, {}))

    def test_tool_authorize_refuses_each_name_and_audits_it(self):
        _tool_rule("get_me", "allow")
        fields = {"server": "mcp-github", "tool": "get_me", "client": CLASS_IP}
        for name in fields:
            with self.subTest(field=name):
                self._forget_audit()
                sent = {**fields, name: fields[name] + _SURROGATE}
                self.assertEqual(_tool_call(**sent),
                                 {"decision": "deny", "reason": cp.store.UNENCODABLE})
                shown = {k: v.replace(_SURROGATE, _ESCAPED) for k, v in sent.items()}
                self.assertEqual(self._audit_rows(*fields), [
                    ("deny", *shown.values(),
                     f"{shown['tool']} on {shown['server']}: {cp.store.UNENCODABLE}")])
                self.assertEqual(self._count("tool_approvals"), 0)

    def test_args_holding_one_are_refused_where_an_ask_would_store_them(self):
        _tool_rule("create_pull_request", "ask")
        why = "tool arguments hold a lone surrogate, which has no UTF-8 form"
        for args in ({_SURROGATE: 1}, {"a": [{"b": _SURROGATE}]}):
            with self.subTest(args=ascii(args)):
                self._forget_audit()
                self.assertEqual(_tool_call(tool="create_pull_request", args=args),
                                 {"decision": "deny", "reason": why})
                self.assertEqual(self._audit_rows("server", "tool"), [
                    ("deny", "mcp-github", "create_pull_request",
                     f"create_pull_request on mcp-github: {why}")])
                self.assertEqual(self._count("tool_approvals"), 0)
                self.assertEqual(cp.holds._saturation()["rejections"], 0)

    def test_args_holding_one_still_run_under_allow_since_nothing_stores_them(self):
        _tool_rule("get_me", "allow")
        self._forget_audit()
        self.assertEqual(_tool_call(args={"a": [{"b": _SURROGATE}]})["decision"],
                         "allow")
        self.assertEqual(self._audit_rows("tool"), [
            ("allow", "get_me", "get_me on mcp-github: 'allow' by rule (get_me on "
                                "mcp-github)")])

    def test_a_pin_answers_args_holding_one_in_an_unpinned_field(self):
        # Allowed with one row and no ask: nothing stores the args on this path. A
        # change that did would have to refuse them, as the ask path does.
        _tool_rule("create_pull_request", "ask")
        pin_id = _pin(_PINNED)
        self._forget_audit()
        answer = _tool_call(tool="create_pull_request",
                            args={**_PR_ARGS, "body": _SURROGATE})
        self.assertEqual(answer["decision"], "allow")
        (row,) = self._audit_rows("tool")
        self.assertEqual(row[:2], ("allow", "create_pull_request"))
        self.assertIn(f"by pin {pin_id}", row[2])
        self.assertEqual(self._count("tool_approvals"), 0)

    def test_claim_and_withdraw_answer_the_unknown_404_and_audit_it(self):
        _tool_rule("create_pull_request", "ask")
        answer = _tool_call(tool="create_pull_request", args={"n": 1})
        approval_id = _ask_id(answer)
        for verb, call in (("claim", _claim_with), ("withdrawal", _withdraw_with)):
            with self.subTest(verb=verb):
                self._forget_audit()
                response = call(answer["resume_token"], CLASS_IP + _SURROGATE)
                self.assertEqual(response.status_code, 404)
                self.assertEqual(self._audit_rows("client", "approval_id"), [
                    ("deny", CLASS_IP + _ESCAPED, approval_id,
                     f"{verb} for approval {approval_id} refused: it was raised by "
                     f"{CLASS_IP}, not by this caller — a leaked or guessed resume "
                     f"token; answered as unknown")])


class AuthorizePortRangeTests(_CPTestCase):
    """A port SQLite cannot bind is refused by ``/authorize`` as a lone surrogate is: an
    audited policy deny, before policy or a hold slot is read. Its row has a NULL port,
    since no row could hold the value. Any port that does bind is decided as usual."""

    audits = True

    def setUp(self):
        super().setUp()
        _set_rules([("allowed.example", "allow")])
        self.sent = {"proto": "https", "client": CLASS_IP, "method": "GET",
                     "url": "https://port.example/", "stage": "http"}

    def _authorize(self, host, port):
        """The answer, and the audit rows the request wrote."""
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            conn.commit()
        resp = cp.api_authorize.authorize(cp.api_authorize.AuthorizeRequest(
            host=host, port=port, **self.sent))
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, host, port, proto, client, client_class, method, url, "
                "stage, approval_id, reason FROM audit")]
        return (resp.decision, resp.reason, resp.refusal), rows

    def _row(self, kind, host, port, reason):
        return {"kind": kind, "host": host, "port": port, **self.sent,
                "client_class": CLASS, "approval_id": None, "reason": reason}

    def test_a_port_past_either_end_is_refused_before_policy_and_audited(self):
        why = cp.api_authorize.PORT_OUT_OF_RANGE
        # One host a rule allows and one that would be held. The mocks show the order:
        # a guard after either call could still give this answer.
        for host in ("allowed.example", "unmatched.example"):
            for port in _OUT_OF_RANGE:
                with (self.subTest(host=host, port=port),
                      mock.patch.object(cp.policy, "_ruling") as ruling,
                      mock.patch.object(cp.holds, "_reserve_hold") as reserve):
                    answer, rows = self._authorize(host, port)
                    self.assertEqual(answer, ("deny", why, "policy"))
                    self.assertEqual(rows, [self._row("deny", host, None, why)])
                    ruling.assert_not_called()
                    reserve.assert_not_called()
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT count(*) FROM approvals").fetchone()[0], 0)

    def test_a_port_at_either_end_and_no_port_are_decided_and_recorded(self):
        why = f"allowed by rule (allowed.example for {CLASS})"
        for port in (*_RANGE_ENDS, None):
            with self.subTest(port=port):
                answer, rows = self._authorize("allowed.example", port)
                self.assertEqual(answer, ("allow", why, None))
                self.assertEqual(rows, [self._row("allow", "allowed.example", port, why)])

    def test_a_lone_surrogate_beside_such_a_port_is_one_deny(self):
        why = cp.store.UNENCODABLE
        for port in _OUT_OF_RANGE:
            with self.subTest(port=port):
                answer, rows = self._authorize("a" + _SURROGATE + ".example", port)
                self.assertEqual(answer, ("deny", why, "policy"))
                self.assertEqual(rows, [
                    self._row("deny", f"a{_ESCAPED}.example", None, why)])


class ToolFieldCapTests(_ToolBridgeTestCase):
    """The tool columns are agent-INFLUENCED, and nothing upstream bounds them.

    ``ToolCallRequest.tool`` is a bare ``str`` (app.py) — it arrives from the gateway,
    which relays what the agent named, and no validator caps its length. Before these
    were columns the text landed only inside ``reason``, which ``store._audit`` has
    always capped; now it lands in two places, and the cap has to cover both or one
    oversized call bloats the crown-jewel store and the glanceable list."""

    audits = True

    def test_an_over_long_tool_name_is_capped_rather_than_stored_whole(self):
        _tool_call(tool="x" * 9000)
        with cp.store._connect() as conn:
            row = conn.execute("SELECT tool, reason FROM audit "
                               "WHERE stage='tool-call'").fetchone()
        self.assertEqual(len(row["tool"]), cp.store.DRAIN_MAX_FIELD)
        self.assertLessEqual(len(row["reason"]), cp.store.DRAIN_MAX_FIELD)

    def test_an_over_long_server_name_is_capped_too(self):
        # Refused by policy long before it could be dialled — a server name is held to
        # a DNS label — but the REFUSAL is still audited, and the row is what is capped.
        _tool_call(server="s" * 9000, tool="get_me")
        with cp.store._connect() as conn:
            row = conn.execute("SELECT server FROM audit "
                               "WHERE stage='tool-call'").fetchone()
        self.assertEqual(len(row["server"]), cp.store.DRAIN_MAX_FIELD)


class OutcomeFoldingTests(_CPTestCase):
    """What the GLANCE may fold, once rows can stand for side effects.

    Folding is right for a decision repeated: fifty CONNECTs allowed by one rule is one
    fact fifty times, and a list that showed them all would answer nothing. It is not
    obviously right for an outcome, because an outcome records that something HAPPENED
    — and two pull requests opened is not one event seen twice.

    The line drawn here is narrower than "never fold outcomes": what must never merge is
    two SPENT GRANTS."""

    def _outcomes(self, *rows):
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            for i, r in enumerate(rows):
                conn.execute(
                    "INSERT INTO audit(ts, kind, stage, client, server, tool, "
                    "status, approval_id) VALUES (?,'outcome','tool-result',?,?,?,?,?)",
                    (float(i), "172.30.0.130", r.get("server", "mcp-github"),
                     r.get("tool", "get_me"), r.get("status", "ok"),
                     r.get("approval_id")))
            conn.commit()

    def _grouped(self):
        with cp.store._connect() as conn:
            return cp.audit.grouped(conn, 50, cp.audit.parse(), 500)

    def test_two_approved_calls_are_never_one_line(self):
        # THE ONE THAT MATTERS. A grant is single-use, so two approval ids are two
        # distinct human decisions and two side effects. Folded, the count would be the
        # only trace that a second approval ever happened — and the count is exactly
        # what a reader skims past.
        self._outcomes({"tool": "create_pull_request", "approval_id": "a" * 32},
                       {"tool": "create_pull_request", "approval_id": "b" * 32})
        rows = self._grouped()
        # Two rows, each standing for exactly one call. The ids themselves are NOT
        # served here — the glance carries what it displays — so the assertion is the
        # one an operator can actually see: no count above 1 absorbed a second grant.
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["n"] for r in rows}, {1})
        self.assertNotIn("approval_id", rows[0].keys())

    def test_unapproved_calls_still_fold(self):
        # The high-volume read-only rows, which are what the glance exists to keep
        # quiet. Their approval_id is NULL and SQLite groups NULLs together.
        self._outcomes({"tool": "actions_list"}, {"tool": "actions_list"},
                       {"tool": "actions_list"})
        rows = self._grouped()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["n"], 3)

    def test_two_tools_do_not_fold_into_one_unattributable_count(self):
        # Both `ok`, both with a NULL host and a NULL reason — so before the tool
        # columns joined the group key these folded into one row saying "2x" with
        # nothing on it to say what it stood for.
        self._outcomes({"tool": "get_me"}, {"tool": "actions_list"})
        self.assertEqual({r["tool"] for r in self._grouped()},
                         {"get_me", "actions_list"})

    def test_a_failure_does_not_fold_into_the_successes(self):
        # `status` is in the key, so the one row worth noticing cannot be absorbed by
        # the run of ordinary ones around it.
        self._outcomes({}, {}, {"status": "tool-error"})
        rows = {r["status"]: r["n"] for r in self._grouped()}
        self.assertEqual(rows, {"ok": 2, "tool-error": 1})

    def test_the_same_tool_on_two_servers_stays_apart(self):
        # Tool names are not namespaced across servers, so the pair is the identity —
        # the same reason `tool_rules` is UNIQUE on it.
        self._outcomes({"server": "mcp-github", "tool": "issue_read"},
                       {"server": "mcp-other", "tool": "issue_read"})
        self.assertEqual({r["server"] for r in self._grouped()},
                         {"mcp-github", "mcp-other"})


class _FreshStoreTestCase(unittest.TestCase):
    """Base for tests that need a genuinely empty database rather than the shared one:
    schema questions cannot be asked of a store the rest of the suite has been
    writing to. ``name`` is per-test so a leftover file never decides the answer."""

    def _use_store(self, name):
        saved = cp.store.DB_PATH
        path = os.path.join(_TMP, name)
        if os.path.exists(path):
            os.unlink(path)
        cp.store.DB_PATH = path
        self.addCleanup(setattr, cp.store, "DB_PATH", saved)
        return path


class FreshSchemaTests(_FreshStoreTestCase):
    """A brand-new store must carry every column the code names, from the DDL itself.

    ``_migrate`` covers the stores that already exist; this covers the ones created
    from here on, and the two have to agree. If a column fell out of the
    ``CREATE TABLE``, every statement naming it would fail at runtime on a fresh
    deployment while every migrated one kept working — the worst shape of bug this
    schema can have."""

    def test_new_store_has_the_provenance_column(self):
        self._use_store("fresh-schema.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)")}
        self.assertIn("resolved_by", cols)
        self.assertIn("pattern", cols)
        cp.store._init_db()          # idempotent: a second run must not fail

    def test_new_store_has_the_tool_policy_table(self):
        self._use_store("fresh-tool-rules.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in
                    conn.execute("PRAGMA table_info(tool_rules)")}
        self.assertEqual(cols, {"id", "server", "tool", "action", "source",
                                "created_at", "run_first"})

    def test_new_store_has_the_leases_table(self):
        # An EXACT set, like the two below it. What the exactness asserts here is that
        # no `pattern` or `action` column has crept in: a lease matches one host by
        # equality and only ever allows, and either column would be an invitation to
        # give the timed path a breadth ladder or a timed deny.
        self._use_store("fresh-leases.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(leases)")}
        self.assertEqual(cols, {"id", "host", "client_class", "approval_id",
                                "created_at", "expires_at", "granted_by"})

    def test_new_store_has_the_pins_table(self):
        # Exact, for the reason the leases set is: no `action` column, because a pin
        # only ever allows — a pinned deny is dodged by any spelling the server reads
        # as the same value.
        self._use_store("fresh-pins.db")
        cp.store._init_db()
        insert = ("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                  "created_at, granted_by) VALUES ('s', 't', '{\"a\":1}', ?, 0, 'g')")
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(tool_pins)")}
            conn.execute(insert, ("a1",))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(insert, ("a2",))     # the same pin set from another card
        self.assertEqual(cols, {"id", "server", "tool", "pins_json", "approval_id",
                                "created_at", "granted_by", "expires_at",
                                "schema_digest", "sandbox"})

    def test_a_pins_sandbox_is_set_exactly_when_it_is_timed(self):
        # The CHECK pairing `sandbox` with `expires_at`, both ways, and the UNIQUE
        # that holds one permanent row per pin set and one timed row per sandbox.
        self._use_store("fresh-pins-sandbox.db")
        cp.store._init_db()
        insert = ("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                  "created_at, granted_by, expires_at, sandbox) "
                  "VALUES ('s', 't', '{\"a\":1}', 'c', 0, 'g', ?, ?)")
        with cp.store._connect() as conn:
            for expires_at, sandbox in ((4102444800.0, ""), (None, _SBX)):
                with self.subTest(expires_at=expires_at, sandbox=sandbox), \
                        self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                    conn.execute(insert, (expires_at, sandbox))
            # NULL would pass the CHECK, which a NULL comparison does not fail.
            with self.assertRaisesRegex(sqlite3.IntegrityError, "NOT NULL"):
                conn.execute(insert, (4102444800.0, None))
            conn.execute(insert, (None, ""))
            conn.execute(insert, (4102444800.0, _SBX))
            conn.execute(insert, (4102444800.0, _SBX_B))
            for expires_at, sandbox in ((None, ""), (4102444800.0, _SBX)):
                with self.subTest(again=sandbox), \
                        self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                    conn.execute(insert, (expires_at, sandbox))
            # Left out, the column is '': a permanent pin, and only that.
            conn.execute("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                         "created_at, granted_by) VALUES ('s', 't', '{\"b\":1}', "
                         "'c', 0, 'g')")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                conn.execute("INSERT INTO tool_pins(server, tool, pins_json, "
                             "approval_id, created_at, granted_by, expires_at) VALUES "
                             "('s', 't', '{\"c\":1}', 'c', 0, 'g', 4102444800.0)")

    def test_a_lease_or_ask_deadline_that_is_not_a_number_cannot_be_stored(self):
        # Task 182: SQLite orders text above every number, so a text deadline would
        # make a lease live forever and an ask never fall due.
        self._use_store("fresh-deadlines.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            for statement in (
                    "INSERT INTO leases(host, client_class, approval_id, created_at, "
                    "expires_at, granted_by) VALUES ('x.example','a','c',0,?,'t')",
                    "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                    "args_digest, status, deadline) VALUES "
                    "('t', 0, 's', 't', '{}', 'd', 'pending', ?)",
                    # An approved ask's grant lapses from `resolved_at`.
                    "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                    "args_digest, status, deadline, resolved_at) VALUES "
                    "('r', 0, 's', 't', '{}', 'd', 'allowed', 0, ?)"):
                with self.subTest(statement=statement.split("(")[0]):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
                        conn.execute(statement, ("9999999999abc",))
                    # A number written as text is a number: REAL affinity.
                    conn.execute(statement, ("4102444800",))
            # NULL is an ask nobody has answered, and stays allowed.
            conn.execute("INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                         "args_digest, status, deadline, resolved_at) VALUES "
                         "('n', 0, 's', 't', '{}', 'd', 'pending', 0, NULL)")

    def test_a_fresh_store_lets_two_leases_hold_the_same_host(self):
        # The absent UNIQUE, asserted rather than assumed. Unreachable through the API
        # — a live lease decides the request, so no card is raised to grant a second
        # from — and the schema says so by not constraining it, which is what keeps a
        # future insert path from having to choose between ignoring and extending.
        self._use_store("fresh-leases-unique.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            for _ in range(2):
                conn.execute(
                    "INSERT INTO leases(host, client_class, approval_id, created_at, "
                    "expires_at, granted_by) VALUES ('x.example','a','c',0,1,'t')")
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0], 2)

    def test_new_store_has_the_tool_approvals_table(self):
        self._use_store("fresh-tool-approvals.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in
                    conn.execute("PRAGMA table_info(tool_approvals)")}
        # ``deadline`` is the one with no counterpart on ``approvals``, where the
        # window lives in memory because a blocked worker enforces it. Nothing is
        # blocked here, so the window has to be durable or a restart would leave asks
        # pending forever.
        self.assertEqual(cols, {"id", "ts", "server", "tool", "args_json",
                                "args_digest", "client", "status", "deadline",
                                "resolved_at", "resolved_by", "claimed_at",
                                "schema_digest", "resume_token", "sandbox",
                                "refused_at", "result_view", "result_view_cut",
                                "result_bytes", "result_sha256"})

    def test_new_store_has_the_mcp_server_table_and_no_secret_reference(self):
        # Asserted as an EXACT set, and the exactness is the assertion: a column
        # holding a path or a handle to the credential is what must never appear here,
        # because a stored free-text reference is what would let a forged config write
        # point one server at another's secret. It is also what keeps the property
        # that a crown-jewel backup contains no credential. `path` is the URL path the
        # server is dialled on, held to a shape that names no file
        # (``policy._endpoint_error``).
        self._use_store("fresh-mcp-servers.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in
                    conn.execute("PRAGMA table_info(mcp_servers)")}
        self.assertEqual(cols, {"server", "enabled", "auth_type", "auth_header",
                                "auth_template", "created_at", "port", "path"})

    def test_the_tool_policy_key_is_the_server_tool_pair(self):
        # Tool names are not namespaced across servers, so uniqueness has to be the
        # pair. If it were `tool` alone, a second server exposing an identically named
        # tool could not be given its own rule: the INSERT would be ignored and the
        # first server's action would silently decide for both.
        self._use_store("fresh-tool-rules-key.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.executemany(
                "INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES (?,?,?, 'operator', 0)",
                [("mcp-github", "issue_read", "allow"),
                 ("mcp-other", "issue_read", "deny")])
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM tool_rules").fetchone()[0], 2)
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO tool_rules(server, tool, action, source, "
                    "created_at) VALUES ('mcp-github','issue_read','deny',"
                    "'operator',0)")

    def test_new_store_carries_client_class_on_every_table_that_records_one(self):
        self._use_store("fresh-class-schema.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            for table in ("rules", "audit", "approvals"):
                cols = {r["name"] for r in
                        conn.execute(f"PRAGMA table_info({table})")}
                self.assertIn("client_class", cols, table)

    def test_a_fresh_stores_rules_default_matches_the_migrations(self):
        # The DDL default is mirrored from the migration deliberately, so a fresh
        # store and a migrated one behave identically on an insert that omits the
        # column. Divergence there would be invisible until a deployment that had
        # never migrated hit an insert path the migrated ones had exercised for
        # months.
        self._use_store("fresh-default.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at) "
                         "VALUES ('x.example', 'allow', 'test', 0)")
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT client_class FROM rules").fetchone()[0],
                cp.store.LEGACY_CLIENT_CLASS)

    def test_a_fresh_store_keys_uniqueness_on_the_pattern_and_the_class(self):
        self._use_store("fresh-unique.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('x.example','allow','test',0,'a')")
            # Same pattern, different class: a different rule, and storable.
            conn.execute("INSERT INTO rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('x.example','block','test',0,'b')")
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 2)
            # Same pattern AND class is still one rule — the constraint that makes
            # `resolve`'s plain INSERT raise rather than duplicate a rule.
            with self.assertRaises(Exception):
                conn.execute("INSERT INTO rules(pattern, action, source, "
                             "created_at, client_class) "
                             "VALUES ('x.example','allow','test',0,'a')")


class MigrationTests(_FreshStoreTestCase):
    """Upgrading a store that already exists.

    This is the case with the most to lose and the least test coverage available by
    accident: the store is a long-lived named volume holding the policy rules and the
    audit history — the crown jewels — and the alternative to migrating it is `make
    destroy`. So the pre-change schema is built here BY HAND, exactly as the shipped
    code wrote it, and ``_init_db`` is asked to bring it forward."""

    # The rules/audit/approvals DDL as it stood before client_class, reproduced
    # rather than referenced: the point is to start from what is actually on disk in
    # an existing deployment, which no current code path can produce any more.
    _OLD_SCHEMA = (
        """CREATE TABLE rules (
               id INTEGER PRIMARY KEY, pattern TEXT NOT NULL UNIQUE,
               action TEXT NOT NULL, source TEXT NOT NULL, created_at REAL NOT NULL)""",
        """CREATE TABLE audit (
               id INTEGER PRIMARY KEY, ts REAL NOT NULL, decision TEXT NOT NULL,
               stage TEXT, host TEXT, port INTEGER, proto TEXT, client TEXT,
               method TEXT, url TEXT, reason TEXT)""",
        """CREATE TABLE approvals (
               id TEXT PRIMARY KEY, ts REAL NOT NULL, host TEXT NOT NULL,
               port INTEGER, proto TEXT, client TEXT, method TEXT, url TEXT,
               status TEXT NOT NULL, mode TEXT, resolved_at REAL, resolved_by TEXT)""",
    )

    def _old_store(self, name, rules=(("example.com", "allow", "operator"),)):
        self._use_store(name)
        with cp.store._connect() as conn:
            for ddl in self._OLD_SCHEMA:
                conn.execute(ddl)
            conn.executemany(
                "INSERT INTO rules(pattern, action, source, created_at) "
                "VALUES (?,?,?, 0)", rules)
            conn.execute(
                "INSERT INTO audit(ts, decision, host, client) "
                "VALUES (1.0, 'allow', 'old.example', '172.30.0.130')")
            conn.commit()

    def test_existing_rules_survive_and_are_scoped_to_the_agent(self):
        # The whole risk of this migration in one assertion. Every rule in an existing
        # store was approved while the proxy had ONE client population, so scoping
        # them to the agent is what they already meant; losing them, or widening them
        # to every client, are the two ways to get this wrong.
        self._old_store("migrate-rules.db",
                        rules=(("example.com", "allow", "operator"),
                               ("evil.com", "block", "operator"),
                               ("pypi.org", "allow", "seed")))
        cp.store._init_db()
        with cp.store._connect() as conn:
            rows = {r["pattern"]: (r["action"], r["source"], r["client_class"])
                    for r in conn.execute(
                        "SELECT pattern, action, source, client_class FROM rules")}
        self.assertEqual(rows, {
            "example.com": ("allow", "operator", cp.store.LEGACY_CLIENT_CLASS),
            "evil.com": ("block", "operator", cp.store.LEGACY_CLIENT_CLASS),
            "pypi.org": ("allow", "seed", cp.store.LEGACY_CLIENT_CLASS)})

    def test_rule_ids_are_carried_over_not_regenerated(self):
        # The UI's revoke button keys on the id, so renumbering during a migration
        # would aim a click the operator has already made at a different rule.
        self._old_store("migrate-ids.db",
                        rules=(("a.example", "allow", "operator"),
                               ("b.example", "allow", "operator")))
        with cp.store._connect() as conn:
            before = {r["id"]: r["pattern"]
                      for r in conn.execute("SELECT id, pattern FROM rules")}
        cp.store._init_db()
        with cp.store._connect() as conn:
            after = {r["id"]: r["pattern"]
                     for r in conn.execute("SELECT id, pattern FROM rules")}
        self.assertEqual(before, after)

    def test_the_old_unique_pattern_constraint_is_gone(self):
        # The reason this is a REBUILD and not an ADD COLUMN. Under the old
        # constraint a second class could never have a rule for a host the first
        # already covered: `resolve`'s insert (then INSERT OR IGNORE) wrote nothing and
        # reported the rule already present, leaving that client held forever on a
        # host the operator believed they had just approved.
        self._old_store("migrate-unique.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('example.com','allow','operator',0,"
                         "'mcp')")
            conn.commit()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules WHERE pattern='example.com'")
                .fetchone()[0], 2)

    def test_audit_and_approvals_gain_a_nullable_column(self):
        # Records, not constraints: a row written before classes existed genuinely has
        # no class, and NULL says so where a backfilled name would put a claim in the
        # audit trail that nothing ever observed.
        self._old_store("migrate-audit.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertIsNone(
                conn.execute("SELECT client_class FROM audit").fetchone()[0])
            # And the column is writable on new rows, which is the point of adding it.
            conn.execute("INSERT INTO audit(ts, kind, host, client_class) "
                         "VALUES (2.0, 'allow', 'new.example', 'mcp')")
            conn.commit()

    def test_a_migrated_store_decides_exactly_as_it_did_for_the_agent(self):
        # Behavioural, not structural: after the migration the agent's own traffic
        # must be decided by the same rules as before. A migration that preserved the
        # rows but changed what they matched would be worse than one that failed.
        self._old_store("migrate-decide.db",
                        rules=(("example.com", "allow", "operator"),
                               ("evil.com", "block", "operator")))
        cp.store._init_db()
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("evil.com", CLASS)[0], "deny")
        # ...and decides nothing for the population that did not exist before it.
        self.assertEqual(cp.policy._decide("example.com", "mcp")[0], "hold")

    def test_a_migrated_rules_table_has_the_same_schema_as_a_fresh_one(self):
        # Divergence is the failure mode with no symptom: both stores work,
        # differently, until one hits an insert path the other has not. One string
        # (`store._RULES_DDL`) is behind both, through v11's rebuild, so the stored SQL
        # matches byte for byte, as for the pins.
        self._old_store("migrate-schema.db")
        cp.store._init_db()
        migrated = self._rules_sql()
        self._use_store("fresh-for-compare.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._rules_sql())

    @staticmethod
    def _rules_sql():
        with cp.store._connect() as conn:
            return conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='rules'"
            ).fetchone()[0]

    def test_a_new_table_reaches_an_existing_store_without_a_step(self):
        # Why `tool_rules` appends no `_STEPS` entry, asserted rather than argued:
        # `CREATE TABLE IF NOT EXISTS` is a no-op only on a table that already
        # exists, so it CREATES a wholly new one on a long-lived store just as it
        # does on a fresh one. That is the difference between adding a table and
        # adding a column — the latter is silently skipped, which is what the NOTE
        # under `_init_db` is about. If this ever fails, the gateway's policy table
        # is missing on exactly the stores that have real history in them.
        self._old_store("migrate-new-table.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            # EVERY new table, because the decisions below read them all: a rule grants
            # nothing for a server that is not registered and enabled, and a pin
            # nothing without an `ask` rule.
            conn.execute("INSERT INTO mcp_servers(server, enabled, auth_type, "
                         "created_at) VALUES ('mcp-github', 1, 'none', 0)")
            conn.execute("INSERT INTO tool_rules(server, tool, action, source, "
                         "created_at) VALUES ('mcp-github','get_me','allow',"
                         "'operator',0), ('mcp-github','issue_write','ask',"
                         "'operator',0)")
            conn.execute("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                         "created_at, granted_by, schema_digest) VALUES ('mcp-github',"
                         "'issue_write','{\"method\":\"create\"}','a1',0,'g',?)",
                         (_SCHEMA,))
            conn.commit()
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")
        self.assertEqual(cp.policy._decide_tool("mcp-github", "issue_write",
                                                {"method": "create"}, _SCHEMA)[0],
                         "allow")

    def test_migration_is_idempotent(self):
        self._old_store("migrate-twice.db")
        cp.store._init_db()
        cp.store._init_db()
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 1)
            # And it leaves no scaffolding behind for the next one to trip over.
            names = {r["name"] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn("rules_migrating", names)

    def test_a_fresh_store_needs_no_migration_at_all(self):
        # `_migrate` runs on every start, including the first. On an empty file there
        # is nothing to inspect and it must be a clean no-op rather than an error.
        self._use_store("migrate-fresh.db")
        cp.store._migrate()
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 0)

    def test_a_failed_migration_leaves_the_rules_intact(self):
        # The crash window the explicit BEGIN/COMMIT exists to close: without a
        # transaction around the copy and the DROP, a failure between them loses every
        # policy rule in the store. Injected at the rename, which is after the DROP.
        self._old_store("migrate-crash.db",
                        rules=(("keep.example", "allow", "operator"),))
        real_connect = cp.store._connect

        class _FailsOnRename:
            """Wraps the connection rather than patching it: sqlite3.Connection.execute
            is read-only, so the fault has to be injected from outside the object."""

            def __init__(self, conn):
                object.__setattr__(self, "_conn", conn)

            def execute(self, sql, *a):
                if "RENAME TO rules" in sql:
                    raise RuntimeError("injected failure mid-migration")
                return self._conn.execute(sql, *a)

            def __getattr__(self, name):
                return getattr(self._conn, name)

            def __setattr__(self, name, value):
                setattr(self._conn, name, value)

            def __enter__(self):
                self._conn.__enter__()
                return self

            def __exit__(self, *exc):
                return self._conn.__exit__(*exc)

        with mock.patch.object(cp.store, "_connect",
                               lambda: _FailsOnRename(real_connect())), \
                self.assertRaises(RuntimeError):
            cp.store._migrate()
        # The rules table is still there, still holding the rule, still on the old
        # schema — a failed migration that can be retried, not a destroyed store.
        with cp.store._connect() as conn:
            rows = [r["pattern"] for r in conn.execute("SELECT pattern FROM rules")]
        self.assertEqual(rows, ["keep.example"])
        # And a retry after the fault clears completes it.
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT client_class FROM rules").fetchone()[0],
                cp.store.LEGACY_CLIENT_CLASS)


class SchemaVersionTests(_FreshStoreTestCase):
    """What decides that a migration step runs, now that the schema is not the thing
    being interrogated.

    ``MigrationTests`` above covers what step 1 DOES; this covers the loop that picks
    steps. The failure it exists to catch has no symptom at start-up: a step that runs
    a second time on a store already past it completes without error and silently
    rewrites data — for step 1, every per-class rule an operator made would be dragged
    back to the legacy class."""

    def _old_store(self, name):
        """A store on the pre-client_class schema — the same hand-built shape
        ``MigrationTests`` starts from, which is where its DDL is explained."""
        self._use_store(name)
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            conn.execute("INSERT INTO rules(pattern, action, source, created_at) "
                         "VALUES ('example.com','allow','operator',0)")
            conn.commit()

    @staticmethod
    def _version():
        with cp.store._connect() as conn:
            return conn.execute("PRAGMA user_version").fetchone()[0]

    def test_a_fresh_store_is_stamped_at_the_current_version(self):
        # A fresh store gets today's schema from the DDL, so it must come out stamped
        # as current — not 0. Stamped 0, the next release would run every step in
        # ``_STEPS`` over a store that already has their result.
        self._use_store("version-fresh.db")
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)

    def test_a_migrated_store_is_stamped_at_the_current_version(self):
        self._old_store("version-migrated.db")
        self.assertEqual(self._version(), 0)
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)

    def test_an_unstamped_store_past_a_step_is_placed_not_re_run(self):
        # The store the PREVIOUS release left behind: migrated by the old
        # shape-keyed code, so it has client_class and no stamp. `_detect_version`
        # has to place it at 1 from its schema. If it placed it at 0, step 1 would
        # re-run and re-scope every rule to the legacy class — including the
        # per-class rules that are the whole reason the column exists.
        self._old_store("version-unstamped.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('tools.example','allow','operator',"
                         "0,'mcp')")
            conn.execute("PRAGMA user_version = 0")     # back to unstamped
            conn.commit()

        cp.store._init_db()

        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        with cp.store._connect() as conn:
            rows = {r["pattern"]: r["client_class"]
                    for r in conn.execute("SELECT pattern, client_class FROM rules")}
        self.assertEqual(rows, {"example.com": cp.store.LEGACY_CLIENT_CLASS,
                                "tools.example": "mcp"})

    def test_a_failed_step_leaves_the_version_where_it_was(self):
        # The stamp is written inside the step's transaction, so a failure must roll
        # it back with the schema change. A stamp that survived a failed step would
        # be the worst outcome available: the store would be recorded as migrated,
        # the next start would skip the step, and nothing would ever complete it.
        self._old_store("version-failed-step.db")

        def boom(conn):
            conn.execute("ALTER TABLE rules ADD COLUMN half_applied TEXT")
            raise RuntimeError("injected failure mid-step")

        with mock.patch.object(cp.store, "_STEPS", ((1, "boom", boom),)), \
                self.assertRaises(RuntimeError):
            cp.store._migrate()

        self.assertEqual(self._version(), 0)
        with cp.store._connect() as conn:
            self.assertNotIn("half_applied", cp.store._columns(conn, "rules"))

    def test_an_old_store_gains_the_leases_table(self):
        # Step 2 is the cheapest shape a step has — a new table — but it still has to
        # RUN on the stores already in the field. Without it, `resolve` would 500 on
        # every lease and `_decide` on every request, on exactly the deployments that
        # have been governing egress the longest.
        self._old_store("version-leases.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(leases)")}
        self.assertEqual(cols, {"id", "host", "client_class", "approval_id",
                                "created_at", "expires_at", "granted_by"})
        # And the rules the earlier step migrated are untouched by it.
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 1)

    def test_a_migrated_and_a_fresh_store_agree_on_the_leases_table(self):
        # The v1 rules rebuild kept two near-copies of its DDL and needed a test to
        # hold them equal; this table shares ONE string (`store._LEASES_DDL`), so what
        # is asserted is that both paths really use it rather than that two copies
        # match.
        self._old_store("agree-migrated.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            migrated = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='leases'").fetchone()[0]
        self._use_store("agree-fresh.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='leases'").fetchone()[0]
        self.assertEqual(migrated, fresh)

    def test_an_old_store_gains_the_tool_correlation_columns(self):
        # Step 3 on the stores already in the field. Without it every `_audit` call
        # fails on the INSERT naming columns that are not there — which is every
        # decision, egress included, on exactly the deployments that have been
        # governing the longest.
        self._old_store("version-correlation.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit)")}
        self.assertLessEqual({"server", "tool", "approval_id"}, cols)

    def test_an_audit_row_that_predates_the_columns_is_not_backfilled(self):
        # NULL means "nothing observed this", and that is the honest value for a row
        # written before the gateway reported one. Some of them DO name a server inside
        # their reason prose — filling the column from that would be the record
        # asserting something it derived, in the one table whose worth is that it
        # only holds what was seen.
        self._old_store("version-correlation-rows.db")
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO audit(ts, decision, stage, reason) VALUES "
                         "(1.0, 'hold', 'tool-call', 'get_me on mcp-github: ask')")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            row = conn.execute("SELECT server, tool, approval_id, reason FROM audit "
                               "WHERE stage='tool-call'").fetchone()
        self.assertEqual((row["server"], row["tool"], row["approval_id"]),
                         (None, None, None))
        self.assertIn("mcp-github", row["reason"])      # and the prose is untouched

    def test_a_migrated_and_a_fresh_store_agree_on_the_audit_columns(self):
        # The DDL and the step are two spellings of one schema with nothing tying
        # them: a column added to `_init_db` alone is missing on every store in the
        # field, and one added to the step alone is missing from every new one. The
        # ORDER legitimately differs — `ALTER TABLE` appends, and `client_class` sits
        # mid-table in the DDL — so the SET is what has to match.
        def columns_of(name):
            self._use_store(name)
            cp.store._init_db()
            with cp.store._connect() as conn:
                return {r["name"] for r in conn.execute("PRAGMA table_info(audit)")}

        self._old_store("audit-agree-migrated.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            migrated = {r["name"] for r in conn.execute("PRAGMA table_info(audit)")}
        self.assertEqual(migrated, columns_of("audit-agree-fresh.db"))

    def test_an_old_store_gains_the_outcome_status_column(self):
        # Step 4 on the stores already in the field. `_audit`'s INSERT names it, so
        # without this EVERY audit write fails — egress included — on exactly the
        # deployments that have been governing the longest.
        self._old_store("version-status.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertIn("status", {r["name"] for r in
                                     conn.execute("PRAGMA table_info(audit)")})

    def test_status_is_a_step_of_its_own_rather_than_part_of_v3(self):
        # The split was deliberate: when the correlation columns landed nothing could
        # write this one, and a column no writer fills is schema documenting an
        # intention rather than a record. Asserted so a later tidy-up does not merge
        # them — a store already stamped v3 would then never gain the column.
        self.assertEqual([label for v, label, _ in cp.store._STEPS if v == 4],
                         ["tool outcome status"])

    def test_an_old_store_renames_the_decision_column(self):
        # Step 5 on the stores already in the field. `_audit`'s INSERT names `kind`, so
        # without it EVERY audit write fails — egress included — on exactly the
        # deployments with the most history to lose.
        self._old_store("version-kind.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit)")}
        self.assertIn("kind", cols)
        self.assertNotIn("decision", cols)

    def test_the_rename_carries_the_rows_rather_than_reinventing_them(self):
        # THE ONE THAT MATTERS on this table. A RENAME keeps the data in place, where a
        # new-column-and-copy has a window in which the two disagree and a half-run
        # migration leaves rows whose kind was invented by a migration rather than
        # recorded by a writer. On the audit trail that is the worst available failure.
        self._old_store("version-kind-rows.db")
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO audit(ts, decision, host, reason) "
                         "VALUES (1.0, 'hold', 'evil.example', 'held for a human')")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            row = conn.execute("SELECT kind, host, reason FROM audit "
                               "WHERE host='evil.example'").fetchone()
        self.assertEqual((row["kind"], row["reason"]), ("hold", "held for a human"))

    def test_v6_adds_the_persisted_pattern_to_approvals(self):
        # A store from before the column, brought forward: the column exists, old
        # rows read NULL, and `_decision_scope` on such a row still says a rule was
        # written without inventing which.
        self._old_store("version-pattern.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO approvals(id, ts, host, status, mode) "
                         "VALUES ('old-persist', 1.0, 'old.example', 'allowed', "
                         "'persist')")
            conn.commit()
            row = conn.execute("SELECT status, mode, resolved_by, pattern FROM "
                               "approvals WHERE id='old-persist'").fetchone()
        self.assertIsNone(row["pattern"])
        self.assertEqual(cp.api_authorize._decision_scope(row), "standing rule written")

    def test_v7_adds_the_actor_without_reading_it_out_of_old_reasons(self):
        # The actor of an old config row IS in its reason, and stays there only: a
        # column filled by parsing sentences would record what a regex found.
        self._old_store("version-actor.db")
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO audit(ts, decision, host, reason) VALUES "
                         "(1.0, 'create', '.example.com', "
                         "'allow rule created by peer=172.31.0.9; .example.com')")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            row = conn.execute("SELECT actor, reason FROM audit "
                               "WHERE host='.example.com'").fetchone()
        self.assertIsNone(row["actor"])
        self.assertIn("peer=172.31.0.9", row["reason"])

    # `tool_pins` as #155 created it, before `expires_at`.
    _PINS_V7 = """CREATE TABLE tool_pins (
        id INTEGER PRIMARY KEY, server TEXT NOT NULL, tool TEXT NOT NULL,
        pins_json TEXT NOT NULL, approval_id TEXT NOT NULL, created_at REAL NOT NULL,
        granted_by TEXT NOT NULL, UNIQUE(server, tool, pins_json))"""

    def _v7_store(self, name, pins_table):
        """A store at v7, with ``tool_pins`` as #155 made it or, where
        ``pins_table`` is False, from before it existed."""
        self._old_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE tool_pins")
            if pins_table:
                conn.execute(self._PINS_V7)
                conn.execute("INSERT INTO tool_pins(server, tool, pins_json, "
                             "approval_id, created_at, granted_by) "
                             "VALUES ('s', 't', '{\"repo\":\"dockade\"}', 'a', 0, 'g')")
            conn.execute("PRAGMA user_version = 7")
            conn.commit()

    def test_v8_drops_the_pins_audits_each_and_recreates_the_table(self):
        # Discarding a pin only sends its calls back to a card, which is why this one
        # step may drop policy rather than carry it.
        self._v7_store("version-pin-expiry.db", pins_table=True)
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM tool_pins").fetchone()[0], 0)
            self.assertIn("expires_at", cp.store._columns(conn, "tool_pins"))
            self.assertIn("AUTOINCREMENT", conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_pins'").fetchone()[0])
            [row] = conn.execute(
                "SELECT kind, stage, server, tool, approval_id, reason FROM audit "
                "WHERE stage='tool-policy'").fetchall()
        self.assertEqual((row["kind"], row["server"], row["tool"], row["approval_id"]),
                         ("revoke", "s", "t", "a"))
        self.assertIn("dropped by schema v8", row["reason"])
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        # Numbering continues past the dropped pin, so "pin 1" names one pin.
        with cp.store._connect() as conn:
            new_id = conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by) VALUES ('s', 't', '{\"a\":1}', 'b', 0, 'g')"
                ).lastrowid
        self.assertEqual(new_id, 2)

    def test_a_migrated_and_a_fresh_store_agree_on_the_pins_table(self):
        # One string (`store._TOOL_PINS_DDL`) behind both, as for the leases.
        self._v7_store("pins-agree-migrated.db", pins_table=True)
        cp.store._init_db()
        with cp.store._connect() as conn:
            migrated = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_pins'").fetchone()[0]
        self._use_store("pins-agree-fresh.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_pins'").fetchone()[0]
        self.assertEqual(migrated, fresh)

    def test_v8_on_a_store_from_before_the_pins_table(self):
        # Stamped v7 by #149-#154, which had no `tool_pins`: the step has nothing to
        # alter, and the DDL creates the table with the column.
        self._v7_store("version-pin-expiry-no-table.db", pins_table=False)
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertIn("expires_at", cp.store._columns(conn, "tool_pins"))
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM audit WHERE stage='tool-policy'").fetchone()[0], 0)

    # `leases` as v2 created it, before AUTOINCREMENT.
    _LEASES_V8 = """CREATE TABLE leases (
        id INTEGER PRIMARY KEY, host TEXT NOT NULL, client_class TEXT NOT NULL,
        approval_id TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
        granted_by TEXT NOT NULL)"""

    def test_v9_rebuilds_the_leases_keeping_each_under_its_id(self):
        self._old_store("version-lease-ids.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE leases")
            conn.execute(self._LEASES_V8)
            conn.executemany(
                "INSERT INTO leases(id, host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?, ?, ?, ?, 0, ?, 'g')",
                [(1, "lapsed.test", CLASS, "a", 1.0),
                 (2, "live.test", CLASS, "b", time.time() + 900)])
            conn.execute("PRAGMA user_version = 8")
            conn.commit()
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        with cp.store._connect() as conn:
            self.assertEqual(
                [(r["id"], r["host"], r["approval_id"]) for r in conn.execute(
                    "SELECT id, host, approval_id FROM leases ORDER BY id")],
                [(1, "lapsed.test", "a"), (2, "live.test", "b")])
            self.assertIn("AUTOINCREMENT", conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='leases'").fetchone()[0])
            self.assertIsNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE name='leases_v8'").fetchone())
        # Carried, so the live one still decides and nothing was narrowed.
        self.assertEqual(cp.policy._decide("live.test", CLASS)[0], "allow")
        # The highest id swept, and the next lease does not take it.
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM leases WHERE id=2")
            new_id = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('next.test', ?, 'c', 0, 0, 'g')",
                (CLASS,)).lastrowid
        self.assertEqual(new_id, 3)

    def test_v9_on_a_store_missing_the_leases_table_still_boots(self):
        # A damaged store, not one any release leaves: refusing to boot over it would
        # leave hand SQL as the only way out, and the DDL creates the table anyway.
        self._old_store("version-lease-ids-no-table.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE leases")
            conn.execute("PRAGMA user_version = 8")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertIn("AUTOINCREMENT", conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='leases'").fetchone()[0])

    # `mcp_servers` as it was before v10.
    _MCP_SERVERS_V9 = """CREATE TABLE mcp_servers (
        server TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
        auth_type TEXT NOT NULL DEFAULT 'none', auth_header TEXT, auth_template TEXT,
        created_at REAL NOT NULL)"""

    def test_v10_keeps_each_server_where_it_was_dialled(self):
        self._old_store("version-server-endpoint.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE mcp_servers")
            conn.execute(self._MCP_SERVERS_V9)
            conn.execute("INSERT INTO mcp_servers(server, enabled, created_at) "
                         "VALUES ('mcp-github', 1, 0)")
            conn.execute("PRAGMA user_version = 9")
            conn.commit()
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        [server] = cp.api_mcp.api_mcp_servers()
        self.assertEqual(server["endpoint"], {"port": 8082, "path": "/mcp"})
        self.assertTrue(server["enabled"])
        # The step's defaults are the API's, so a migrated row and a fresh
        # registration with no endpoint given are dialled the same way.
        self.assertEqual((cp.policy.DEFAULT_PORT, cp.policy.DEFAULT_PATH),
                         (8082, "/mcp"))

    def test_a_migrated_and_a_fresh_store_agree_on_the_server_columns(self):
        # Compared column by column rather than by the stored SQL: v10 ALTERs the
        # columns in, so its text differs from the CREATE even where the schema agrees.
        def columns(name, migrate):
            self._old_store(name) if migrate else self._use_store(name)
            cp.store._init_db()
            with cp.store._connect() as conn:
                if migrate:
                    conn.execute("DROP TABLE mcp_servers")
                    conn.execute(self._MCP_SERVERS_V9)
                    conn.execute("PRAGMA user_version = 9")
                    conn.commit()
            cp.store._init_db()
            with cp.store._connect() as conn:
                return {tuple(r)[1:] for r in
                        conn.execute("PRAGMA table_info(mcp_servers)")}

        self.assertEqual(columns("agree-servers-migrated.db", True),
                         columns("agree-servers-fresh.db", False))

    # `rules` as v1 rebuilt it and `tool_rules` as it arrived, before AUTOINCREMENT.
    _RULES_V10 = """CREATE TABLE rules (
        id INTEGER PRIMARY KEY, pattern TEXT NOT NULL, action TEXT NOT NULL,
        source TEXT NOT NULL, created_at REAL NOT NULL,
        client_class TEXT NOT NULL DEFAULT 'sandbox', UNIQUE(pattern, client_class))"""
    _TOOL_RULES_V10 = """CREATE TABLE tool_rules (
        id INTEGER PRIMARY KEY, server TEXT NOT NULL, tool TEXT NOT NULL,
        action TEXT NOT NULL, source TEXT NOT NULL, created_at REAL NOT NULL,
        UNIQUE(server, tool))"""

    def _v10_store(self, name, tool_rules_table=True):
        """A store at v10, with both policy tables as v10 left them or, where
        ``tool_rules_table`` is False, from before ``tool_rules`` existed. The ids have
        gaps, as revokes leave them, so a copy that renumbered would be seen. One rule
        is scoped to a class other than the column's default, so a copy that left
        ``client_class`` out would be seen too."""
        self._old_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE rules")
            conn.execute(self._RULES_V10)
            conn.executemany(
                "INSERT INTO rules(id, pattern, action, source, created_at, "
                "client_class) VALUES (?, ?, ?, 'operator', 0, ?)",
                [(2, "kept.test", "allow", CLASS), (3, "tools.test", "allow", "mcp"),
                 (5, "blocked.test", "block", CLASS)])
            conn.execute("DROP TABLE tool_rules")
            if tool_rules_table:
                conn.execute(self._TOOL_RULES_V10)
                conn.executemany(
                    "INSERT INTO tool_rules(id, server, tool, action, source, "
                    "created_at) VALUES (?, 'mcp-github', ?, ?, 'operator', 0)",
                    [(2, "get_me", "allow"), (5, "delete_repo", "deny")])
            conn.execute("PRAGMA user_version = 10")
            conn.commit()

    def test_v11_rebuilds_both_policy_tables_keeping_each_rule_under_its_id(self):
        self._v10_store("version-rule-ids.db")
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        with cp.store._connect() as conn:
            self.assertEqual(
                [tuple(r) for r in conn.execute(
                    "SELECT id, pattern, action, client_class FROM rules ORDER BY id")],
                [(2, "kept.test", "allow", CLASS), (3, "tools.test", "allow", "mcp"),
                 (5, "blocked.test", "block", CLASS)])
            self.assertEqual(
                [tuple(r) for r in conn.execute(
                    "SELECT id, tool, action FROM tool_rules ORDER BY id")],
                [(2, "get_me", "allow"), (5, "delete_repo", "deny")])
            for table in ("rules", "tool_rules"):
                self.assertIn("AUTOINCREMENT", conn.execute(
                    "SELECT sql FROM sqlite_master WHERE name=?",
                    (table,)).fetchone()[0])
                self.assertIsNone(conn.execute(
                    "SELECT name FROM sqlite_master WHERE name=?",
                    (f"{table}_v10",)).fetchone())
        # Carried, so policy decides as it did.
        self.assertEqual(cp.policy._decide("kept.test", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("blocked.test", CLASS)[0], "deny")
        self.assertEqual(cp.policy._decide("tools.test", "mcp")[0], "allow")
        self.assertEqual(cp.policy._decide("tools.test", CLASS)[0], "hold")
        _register()
        _enable()
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")
        # The highest id revoked, and the next rule does not take it.
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM rules WHERE id=5")
            conn.execute("DELETE FROM tool_rules WHERE id=5")
            new_rule = conn.execute(
                "INSERT INTO rules(pattern, action, source, created_at, client_class) "
                "VALUES ('next.test', 'allow', 'operator', 0, ?)", (CLASS,)).lastrowid
            new_tool_rule = conn.execute(
                "INSERT INTO tool_rules(server, tool, action, source, created_at) "
                "VALUES ('mcp-github', 'get_teams', 'ask', 'operator', 0)").lastrowid
        self.assertEqual((new_rule, new_tool_rule), (6, 6))

    def test_a_failed_v11_leaves_both_policy_tables_as_they_were(self):
        # Failed at the second table, after the first is already rebuilt: the
        # transaction has to take back the first table's rebuild too.
        self._v10_store("version-rule-ids-failed.db")
        with mock.patch.object(cp.store, "_TOOL_RULES_DDL", "CREATE TABLE broken ("), \
                self.assertRaises(sqlite3.OperationalError):
            cp.store._init_db()
        self.assertEqual(self._version(), 10)
        with cp.store._connect() as conn:
            for table, ids in (("rules", [2, 3, 5]), ("tool_rules", [2, 5])):
                self.assertEqual([r[0] for r in conn.execute(
                    f"SELECT id FROM {table} ORDER BY id")], ids)  # noqa: S608
                self.assertNotIn("AUTOINCREMENT", conn.execute(
                    "SELECT sql FROM sqlite_master WHERE name=?",
                    (table,)).fetchone()[0])
            self.assertIsNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE name LIKE '%_v10'").fetchone())
        cp.store._init_db()                             # and a retry completes it
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)

    def test_v11_on_a_store_from_before_the_tool_rules_table(self):
        self._v10_store("version-rule-ids-no-tool-rules.db", tool_rules_table=False)
        cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertIn("AUTOINCREMENT", conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_rules'").fetchone()[0])

    def test_a_migrated_and_a_fresh_store_agree_on_the_tool_rules_table(self):
        self._v10_store("tool-rules-agree-migrated.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            migrated = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_rules'").fetchone()[0]
        self._use_store("tool-rules-agree-fresh.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='tool_rules'").fetchone()[0]
        self.assertEqual(migrated, fresh)

    def test_a_store_already_renamed_is_left_alone(self):
        # `ALTER TABLE ... RENAME COLUMN` raises rather than no-ops if it runs twice.
        # The version stamp should make that unreachable; the guard is there because
        # this is the table where being wrong is least recoverable.
        self._old_store("version-kind-twice.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("PRAGMA user_version = 4")     # pretend v5 never ran
            conn.commit()
        cp.store._init_db()                             # must not raise
        with cp.store._connect() as conn:
            self.assertIn("kind", {r["name"] for r in
                                   conn.execute("PRAGMA table_info(audit)")})

    def test_a_store_newer_than_the_code_refuses_to_boot_and_is_left_alone(self):
        # Older code can read newer policy more widely than it was written, so the
        # way back past a step is a restore, never a quiet re-stamp.
        self._use_store("version-newer.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute(f"PRAGMA user_version = {cp.store.SCHEMA_VERSION + 1}")
            conn.commit()
        with self.assertRaisesRegex(RuntimeError, "newer than this code"):
            cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION + 1)

    def test_the_steps_are_contiguous_and_end_at_the_declared_version(self):
        # ``SCHEMA_VERSION`` and ``_STEPS`` are two halves of one fact, and only this
        # holds them together. A step appended without the bump would never run (its
        # version is reachable, but nothing stamps past it on a fresh store); a bump
        # without the step would stamp stores as having applied one that does not
        # exist, so it could never be added later.
        versions = [v for v, _, _ in cp.store._STEPS]
        self.assertEqual(versions, list(range(1, cp.store.SCHEMA_VERSION + 1)))


class SchemaDigestMigrationTests(_FreshStoreTestCase):
    """v12, which binds pins to the digest of the tool's arguments: every pin made
    before it is dropped and audited (the operator's choice, over binding each to the
    first call that meets it), and an ask from before it keeps no digest."""

    # `tool_pins` and `tool_approvals` as v8 and the tool bridge left them, before v12.
    _PINS_V11 = """CREATE TABLE tool_pins (
        id INTEGER PRIMARY KEY AUTOINCREMENT, server TEXT NOT NULL, tool TEXT NOT NULL,
        pins_json TEXT NOT NULL, approval_id TEXT NOT NULL, created_at REAL NOT NULL,
        granted_by TEXT NOT NULL,
        expires_at REAL CHECK (expires_at IS NULL OR typeof(expires_at) = 'real'),
        UNIQUE(server, tool, pins_json))"""
    _ASKS_V11 = """CREATE TABLE tool_approvals (
        id TEXT PRIMARY KEY, ts REAL NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
        args_json TEXT NOT NULL, args_digest TEXT NOT NULL, client TEXT,
        status TEXT NOT NULL, deadline REAL NOT NULL, resolved_at REAL,
        resolved_by TEXT, claimed_at REAL)"""

    def _v11_store(self, name):
        """A store at v11 holding two pins, the higher one revoked already so the
        sequence is past every row, and one pending ask."""
        self._use_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE tool_pins")
            conn.execute(self._PINS_V11)
            conn.executemany(
                "INSERT INTO tool_pins(id, server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at) VALUES (?, 'mcp-github', ?, ?, ?, "
                "0, 'g', ?)",
                [(4, "issue_read", '{"method":"get"}', "card-4", None),
                 (7, "issue_write", '{"method":"create"}', "card-7", 4102444800.0),
                 (9, "issue_write", '{"method":"update"}', "card-9", None)])
            conn.execute("DELETE FROM tool_pins WHERE id=9")
            conn.execute("DROP TABLE tool_approvals")
            conn.execute(self._ASKS_V11)
            conn.execute(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, client, status, deadline) VALUES ('old-ask', ?, "
                "'mcp-github', 'issue_read', '{\"method\":\"get\"}', 'd', NULL, "
                "'pending', ?)", (time.time(), time.time() + 3600))
            conn.execute("PRAGMA user_version = 11")
            conn.commit()

    @staticmethod
    def _version():
        with cp.store._connect() as conn:
            return conn.execute("PRAGMA user_version").fetchone()[0]

    @staticmethod
    def _table(name):
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(f"PRAGMA table_info({name})")]

    def test_v12_is_the_pin_binding_step(self):
        self.assertEqual(cp.store._STEPS[11][:2],
                         (12, "pins bound to the tool's arguments"))

    def test_v12_drops_every_pin_audits_each_and_keeps_counting(self):
        self._v11_store("schema-digest-pins.db")
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM tool_pins").fetchone()[0], 0)
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, stage, server, tool, approval_id, reason FROM audit "
                "WHERE stage='tool-policy' ORDER BY id")]
            new_id = conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, schema_digest) VALUES ('s', 't', "
                "'{\"a\":1}', 'b', 0, 'g', ?)", (_SCHEMA,)).lastrowid
        self.assertEqual(
            [(r["kind"], r["server"], r["tool"], r["approval_id"]) for r in rows],
            [("revoke", "mcp-github", "issue_read", "card-4"),
             ("revoke", "mcp-github", "issue_write", "card-7")])
        self.assertTrue(rows[0]["reason"].startswith("pin 4 dropped by schema v12"))
        self.assertTrue(rows[1]["reason"].startswith("pin 7 dropped by schema v12"))
        # Past the revoked pin 9 too, so no id a page or the audit named comes back.
        self.assertEqual(new_id, 10)

    def test_v12_keeps_a_pending_ask_which_cannot_then_be_pinned(self):
        self._v11_store("schema-digest-asks.db")
        cp.store._init_db()
        [card] = cp.holds._list_tool_asks()
        self.assertEqual((card["id"], card["schema_digest"]), ("old-ask", None))
        self.assertIn("no digest", card["pin_options"]["refused"])

    def test_a_store_below_v8_loses_its_pins_once_to_v8(self):
        self._use_store("schema-digest-below-v8.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            conn.execute(SchemaVersionTests._PINS_V7)
            conn.execute("INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                         "created_at, granted_by) VALUES ('s', 't', "
                         "'{\"repo\":\"dockade\"}', 'a', 0, 'g')")
            conn.commit()
        cp.store._init_db()
        self.assertEqual(self._version(), cp.store.SCHEMA_VERSION)
        with cp.store._connect() as conn:
            reasons = [r["reason"] for r in conn.execute(
                "SELECT reason FROM audit WHERE stage='tool-policy'")]
            self.assertIn("schema_digest", cp.store._columns(conn, "tool_pins"))
            self.assertIn("schema_digest", cp.store._columns(conn, "tool_approvals"))
        self.assertEqual(len(reasons), 1)
        self.assertIn("dropped by schema v8", reasons[0])

    def test_v12_skips_a_table_the_store_does_not_have(self):
        # A store stamped before either table existed: the DDL after the steps
        # creates both with the column.
        self._use_store("schema-digest-no-tables.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            cp.store._step_12_schema_digest(conn)
            self.assertEqual(cp.store._columns(conn, "tool_pins"), set())
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())

    def test_a_migrated_and_a_fresh_store_agree_on_both_tables(self):
        # Compared column by column, as v10's: v12 ALTERs the column in, so the stored
        # SQL differs from the CREATE even where the schema agrees. The column is last
        # in the DDL, so the order agrees too.
        self._v11_store("schema-digest-agree-migrated.db")
        cp.store._init_db()
        migrated = {t: self._table(t) for t in ("tool_pins", "tool_approvals")}
        self._use_store("schema-digest-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated,
                         {t: self._table(t) for t in ("tool_pins", "tool_approvals")})


class ResumeTokenMigrationTests(_FreshStoreTestCase):
    """v13, which gives each ask a resume token apart from its id. Only a PENDING row
    gets one: no token was issued for any other, and the operator chose to fail closed
    on the handles agents hold from before (task 138's decision)."""

    _ASKS_V12 = SchemaDigestMigrationTests._ASKS_V11[:-1] + ", schema_digest TEXT)"

    def _v12_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        now = time.time()
        with cp.store._connect() as conn:
            conn.execute("DROP INDEX IF EXISTS tool_approvals_resume_token")
            conn.execute("DROP TABLE tool_approvals")
            conn.execute(self._ASKS_V12)
            conn.executemany(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, client, status, deadline, resolved_at) VALUES "
                "(?, ?, 'mcp-github', 'issue_read', '{}', ?, ?, ?, ?, ?)",
                [("p1", now, "d1", CLASS_IP, "pending", now + 3600, None),
                 ("p2", now, "d2", CLASS_IP, "pending", now + 3600, None),
                 ("a1", now, "d3", CLASS_IP, "allowed", now + 3600, now),
                 ("x1", now, "d4", CLASS_IP, "denied", now + 3600, now)])
            conn.execute("PRAGMA user_version = 12")
            conn.commit()

    @staticmethod
    def _tokens():
        with cp.store._connect() as conn:
            return {r["id"]: r["resume_token"] for r in conn.execute(
                "SELECT id, resume_token FROM tool_approvals")}

    def test_v13_is_the_thirteenth_step(self):
        self.assertEqual(cp.store._STEPS[12][:2], (13, "resume tokens on tool asks"))

    def test_pending_rows_get_distinct_tokens_and_every_other_row_keeps_null(self):
        self._v12_store("resume-token-mint.db")
        cp.store._init_db()
        tokens = self._tokens()
        self.assertRegex(tokens["p1"], r"^[0-9a-f]{32}$")
        self.assertRegex(tokens["p2"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(tokens["p1"], tokens["p2"])
        self.assertNotIn(tokens["p1"], ("p1", "p2"))
        self.assertEqual((tokens["a1"], tokens["x1"]), (None, None))

    def test_an_identical_retry_joins_a_migrated_pending_ask_and_gets_its_token(self):
        self._v12_store("resume-token-join.db")
        cp.store._init_db()
        _register()
        _enable()
        _tool_rule("issue_read", "ask")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET args_digest=? WHERE id='p1'",
                         (cp.holds._args_digest("mcp-github", "issue_read", "{}"),))
            conn.commit()
        # With no sandbox id, as the pending ask was raised before one was relayed.
        answer = _tool_call(tool="issue_read", args={}, schema_digest=None,
                            sandbox=None)
        self.assertTrue(answer["joined"])
        self.assertEqual(answer["resume_token"], self._tokens()["p1"])

    def test_a_handle_from_before_the_upgrade_is_answered_as_unknown(self):
        # Fail closed: the approved, unclaimed ask's agent holds its id, and the id is
        # no longer a handle. It lapses at its grant window.
        self._v12_store("resume-token-fail-closed.db")
        cp.store._init_db()
        _register()
        _enable()
        resp = _claim_with("a1")
        self.assertEqual(resp.status_code, 404)
        self.assertIsNone(cp.holds._get_tool_ask("a1")["claimed_at"])

    def test_a_migrated_and_a_fresh_table_agree(self):
        self._v12_store("resume-token-agree-migrated.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            migrated = ([tuple(r) for r in conn.execute(
                "PRAGMA table_info(tool_approvals)")],
                [tuple(r)[1:] for r in conn.execute(
                    "PRAGMA index_list(tool_approvals)")])
        self._use_store("resume-token-agree-fresh.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = ([tuple(r) for r in conn.execute(
                "PRAGMA table_info(tool_approvals)")],
                [tuple(r)[1:] for r in conn.execute(
                    "PRAGMA index_list(tool_approvals)")])
        self.assertEqual(sorted(migrated[1]), sorted(fresh[1]))
        self.assertEqual(migrated[0], fresh[0])
        self.assertIn(("tool_approvals_resume_token", 1, "c", 0), fresh[1])

    def test_the_token_is_unique(self):
        self._use_store("resume-token-unique.db")
        cp.store._init_db()
        insert = ("INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                  "args_digest, status, deadline, resume_token) VALUES "
                  "(?, 0, 's', 't', '{}', 'd', 'pending', 0, ?)")
        with cp.store._connect() as conn:
            conn.execute(insert, ("one", "ab" * 16))
            conn.execute(insert, ("two", None))
            conn.execute(insert, ("three", None))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(insert, ("four", "ab" * 16))

    def test_v13_skips_a_store_without_the_table(self):
        self._use_store("resume-token-no-table.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            cp.store._step_13_resume_token(conn)
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())


class ResultFactsMigrationTests(_FreshStoreTestCase):
    """v14, which gives ``audit`` what a tool call returned: ``result_bytes``,
    ``result_sha256`` and ``duration``. Additive; every existing row keeps NULL."""

    def _v13_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        # The table as v13's DDL made it: today's, cut after `status`. Rebuilt rather
        # than DROP COLUMN, which cannot edit a definition holding comments.
        with cp.store._connect() as conn:
            ddl = conn.execute("SELECT sql FROM sqlite_master WHERE name='audit'"
                               ).fetchone()[0]
            v13 = re.sub(r"status(\s+)TEXT,.*\)\s*$", r"status\1TEXT\n            )",
                         ddl, flags=re.S)
            self.assertNotIn("result_bytes", _without_comments(v13))
            conn.execute("DROP TABLE audit")
            conn.execute(v13)
            conn.execute("INSERT INTO audit(ts, kind, stage, server, tool, status) "
                         "VALUES (1.0, 'outcome', 'tool-result', 'mcp-github', "
                         "'get_pr', 'ok')")
            conn.execute("INSERT INTO audit(ts, kind, host) "
                         "VALUES (2.0, 'allow', 'a.example')")
            conn.execute("PRAGMA user_version = 13")
            conn.commit()

    @staticmethod
    def _audit_columns():
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute("PRAGMA table_info(audit)")]

    def test_v14_is_the_fourteenth_step(self):
        self.assertEqual(cp.store._STEPS[13][:2],
                         (14, "tool result size, hash and duration"))

    def test_the_columns_are_added_as_null_and_the_rows_kept(self):
        self._v13_store("result-facts-migrate.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            rows = [dict(r) for r in conn.execute(
                "SELECT ts, kind, status, result_bytes, result_sha256, duration "
                "FROM audit ORDER BY ts")]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(version, cp.store.SCHEMA_VERSION)
        self.assertEqual(rows, [
            {"ts": 1.0, "kind": "outcome", "status": "ok", "result_bytes": None,
             "result_sha256": None, "duration": None},
            {"ts": 2.0, "kind": "allow", "status": None, "result_bytes": None,
             "result_sha256": None, "duration": None}])

    def test_a_migrated_and_a_fresh_table_agree(self):
        self._v13_store("result-facts-agree-migrated.db")
        cp.store._init_db()
        migrated = self._audit_columns()
        self._use_store("result-facts-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._audit_columns())
        self.assertEqual([(c[1], c[2]) for c in migrated
                          if c[1] in ("result_bytes", "result_sha256", "duration")],
                         [("result_bytes", "INTEGER"), ("result_sha256", "TEXT"),
                          ("duration", "REAL")])

    def test_v14_leaves_a_store_that_has_the_columns_alone(self):
        self._use_store("result-facts-again.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cp.store._step_14_result_facts(conn)
        self.assertEqual([c[1] for c in self._audit_columns()].count("duration"), 1)


class AskSandboxMigrationTests(_FreshStoreTestCase):
    """v15, which gives ``tool_approvals`` the id of the sandbox that raised an ask.
    Additive; every existing ask keeps NULL, which is an ask with no id."""

    _ASKS_V14 = ResumeTokenMigrationTests._ASKS_V12[:-1] + ", resume_token TEXT)"

    def _v14_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        now = time.time()
        with cp.store._connect() as conn:
            conn.execute("DROP INDEX IF EXISTS tool_approvals_resume_token")
            conn.execute("DROP TABLE tool_approvals")
            conn.execute(self._ASKS_V14)
            conn.execute(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, client, status, deadline, resume_token) VALUES "
                "('p1', ?, 'mcp-github', 'issue_read', '{}', 'd1', ?, 'pending', ?, ?)",
                (now, CLASS_IP, now + 3600, "cd" * 16))
            conn.execute("PRAGMA user_version = 14")
            conn.commit()

    @staticmethod
    def _shape():
        with cp.store._connect() as conn:
            return ([tuple(r) for r in conn.execute("PRAGMA table_info(tool_approvals)")],
                    sorted(tuple(r)[1:] for r in conn.execute(
                        "PRAGMA index_list(tool_approvals)")))

    def test_v15_is_the_fifteenth_step(self):
        self.assertEqual(cp.store._STEPS[14][:2], (15, "sandbox id on tool asks"))

    def test_the_column_is_added_as_null_and_the_ask_kept(self):
        self._v14_store("ask-sandbox-migrate.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            row = dict(conn.execute(
                "SELECT id, status, resume_token, sandbox FROM tool_approvals"
            ).fetchone())
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(version, cp.store.SCHEMA_VERSION)
        self.assertEqual(row, {"id": "p1", "status": "pending",
                               "resume_token": "cd" * 16, "sandbox": None})

    def test_a_migrated_and_a_fresh_table_agree(self):
        self._v14_store("ask-sandbox-agree-migrated.db")
        cp.store._init_db()
        migrated = self._shape()
        self._use_store("ask-sandbox-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._shape())
        self.assertIn(("sandbox", "TEXT"), [c[1:3] for c in migrated[0]])

    def test_v15_leaves_a_store_that_has_the_column_alone(self):
        self._use_store("ask-sandbox-again.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cp.store._step_15_ask_sandbox(conn)
        self.assertEqual([c[1] for c in self._shape()[0]].count("sandbox"), 1)

    def test_v15_skips_a_store_without_the_table(self):
        self._use_store("ask-sandbox-no-table.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            cp.store._step_15_ask_sandbox(conn)
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())


class ScopedPinMigrationTests(_FreshStoreTestCase):
    """v16, which scopes a timed pin to the sandbox its card came from by rebuilding
    ``tool_pins``, and rebuilds ``leases`` and ``tool_approvals`` for task 182's
    CHECK on their deadlines."""

    # The three tables as v15 left them: no `sandbox` on the pins and no CHECK on
    # either deadline.
    _PINS_V15 = SchemaDigestMigrationTests._PINS_V11.replace(
        "UNIQUE(", "schema_digest TEXT, UNIQUE(")
    _LEASES_V15 = """CREATE TABLE leases (
        id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL,
        client_class TEXT NOT NULL, approval_id TEXT NOT NULL,
        created_at REAL NOT NULL, expires_at REAL NOT NULL, granted_by TEXT NOT NULL)"""
    _ASKS_V15 = AskSandboxMigrationTests._ASKS_V14[:-1] + ", sandbox TEXT)"
    _PINS_V7 = SchemaVersionTests._PINS_V7
    _old_store = SchemaVersionTests._old_store
    _v7_store = SchemaVersionTests._v7_store
    _ASK_INDEXES_V15 = (
        "CREATE INDEX tool_approvals_status ON tool_approvals(status)",
        "CREATE INDEX tool_approvals_status_resolved "
        "ON tool_approvals(status, resolved_at)",
        "CREATE UNIQUE INDEX tool_approvals_resume_token "
        "ON tool_approvals(resume_token)")

    # Each pin: (id, pins_json, card, seconds from now or None, digest). Ids have gaps
    # and the highest of each table is deleted after, so the sequence is past every
    # row and a copy that took only the largest id copied would be seen.
    _PINS = ((2, '{"method":"get"}', "card-permanent", None, _SCHEMA),
             (3, '{"method":"create"}', "card-a", 3600, _MOVED),
             (5, '{"method":"update"}', "card-no-id", 3600, _SCHEMA),
             (6, '{"method":"close"}', "card-gone", 3600, _SCHEMA),
             (7, '{"method":"lock"}', "card-a", -60, _SCHEMA),
             (9, '{"method":"top"}', "card-a", None, _SCHEMA))

    def _v15_store(self, name, asks=True, pins=_PINS):
        self._use_store(name)
        cp.store._init_db()
        now = time.time()
        with cp.store._connect() as conn:
            for table in ("tool_pins", "leases", "tool_approvals"):
                conn.execute(f"DROP TABLE {table}")
            conn.execute(self._PINS_V15)
            conn.execute(self._LEASES_V15)
            conn.executemany(
                "INSERT INTO tool_pins(id, server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest) "
                "VALUES (?, 'mcp-github', 'issue_write', ?, ?, 0, 'g', ?, ?)",
                [(i, p, card, None if offset is None else now + offset, digest)
                 for i, p, card, offset, digest in pins])
            conn.execute("DELETE FROM tool_pins WHERE id=9")
            conn.executemany(
                "INSERT INTO leases(id, host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES (?, ?, ?, 'c', 0, ?, 'g')",
                [(1, "live.test", CLASS, now + 900),
                 (2, "prefix.test", CLASS, "9999999999abc"),
                 (3, "text.test", CLASS, "soon"),
                 (4, "top.test", CLASS, now + 900)])
            conn.execute("DELETE FROM leases WHERE id=4")
            if asks:
                conn.execute(self._ASKS_V15)
                for index in self._ASK_INDEXES_V15:
                    conn.execute(index)
                conn.executemany(
                    "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                    "args_digest, client, status, deadline, sandbox, resolved_at) "
                    "VALUES (?, ?, 'mcp-github', 'issue_write', '{}', ?, ?, ?, ?, ?, ?)",
                    [("card-a", now, "d1", CLASS_IP, "allowed", now + 60, _SBX, now),
                     ("card-no-id", now, "d2", CLASS_IP, "allowed", now + 60, None,
                      now),
                     ("card-permanent", now, "d3", CLASS_IP, "allowed", now + 60,
                      _SBX_B, "2026-11-20"),
                     ("text-deadline", now, "d4", CLASS_IP, "pending",
                      "9999999999abc", _SBX, None)])
            conn.execute("PRAGMA user_version = 15")
            conn.commit()

    @staticmethod
    def _rows(sql):
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(sql)]

    @staticmethod
    def _schema():
        """Every table and index of the three, as the store records them."""
        with cp.store._connect() as conn:
            return sorted(tuple(r) for r in conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE tbl_name "
                "IN ('tool_pins', 'leases', 'tool_approvals')"))

    def test_v16_is_the_sixteenth_step(self):
        self.assertEqual(cp.store._STEPS[15][:2], (16, "timed pins scoped to a sandbox"))

    def test_each_pin_is_copied_scoped_or_dropped(self):
        self._v15_store("scoped-pins-copy.db")
        cp.store._init_db()
        self.assertEqual(self._rows("PRAGMA user_version"), [(cp.store.SCHEMA_VERSION,)])
        self.assertEqual(
            self._rows("SELECT id, pins_json, approval_id, schema_digest, sandbox, "
                       "expires_at IS NULL FROM tool_pins ORDER BY id"),
            [(2, '{"method":"get"}', "card-permanent", _SCHEMA, "", 1),
             (3, '{"method":"create"}', "card-a", _MOVED, _SBX, 0)])
        # The card with no id and the one no longer in the store: dropped, audited
        # under their own cards. The lapsed pin goes unaudited.
        rows = self._rows("SELECT kind, stage, server, tool, approval_id, reason "
                          "FROM audit WHERE stage='tool-policy' ORDER BY id")
        self.assertEqual([r[:5] for r in rows],
                         [("revoke", "tool-policy", "mcp-github", "issue_write",
                           "card-no-id"),
                          ("revoke", "tool-policy", "mcp-github", "issue_write",
                           "card-gone")])
        self.assertTrue(rows[0][5].startswith("pin 5 dropped by schema v16"))
        self.assertTrue(rows[1][5].startswith("pin 6 dropped by schema v16"))
        self.assertEqual(self._rows(
            "SELECT name FROM sqlite_master WHERE name GLOB '*_v15'"), [])

    def test_a_copied_timed_pin_answers_only_its_cards_sandbox(self):
        self._v15_store("scoped-pins-answer.db")
        cp.store._init_db()
        _register()
        _enable()
        _tool_rule("issue_write", "ask")
        args = {"method": "create"}
        self.assertEqual(_tool_call(tool="issue_write", args=args,
                                    schema_digest=_MOVED)["decision"], "allow")
        self.assertEqual(_tool_call(tool="issue_write", args=args, schema_digest=_MOVED,
                                    sandbox=_SBX_B)["decision"], "ask")

    def test_text_deadlines_are_copied_as_long_past(self):
        # 0.0, not CAST: CAST would read '9999999999abc' as a live deadline.
        self._v15_store("scoped-pins-deadlines.db")
        cp.store._init_db()
        self.assertEqual(
            self._rows("SELECT id, host, expires_at, typeof(expires_at) FROM leases "
                       "ORDER BY id")[1:],
            [(2, "prefix.test", 0.0, "real"), (3, "text.test", 0.0, "real")])
        self.assertEqual(self._rows("SELECT expires_at FROM leases WHERE id=1")[0][0]
                         > time.time(), True)
        self.assertEqual(
            self._rows("SELECT deadline, typeof(deadline), sandbox, args_digest "
                       "FROM tool_approvals WHERE id='text-deadline'"),
            [(0.0, "real", _SBX, "d4")])
        # A text `resolved_at` would leave an approved grant claimable forever: it
        # becomes 0.0, lapsed. NULL, an ask nobody answered, stays NULL, and a number
        # is kept.
        self.assertEqual(
            self._rows("SELECT id, resolved_at, typeof(resolved_at) FROM "
                       "tool_approvals WHERE id IN ('card-permanent', 'text-deadline') "
                       "ORDER BY id"),
            [("card-permanent", 0.0, "real"), ("text-deadline", None, "null")])
        self.assertEqual(self._rows("SELECT typeof(resolved_at) FROM tool_approvals "
                                    "WHERE id='card-a'"), [("real",)])
        self.assertEqual(cp.policy._decide("prefix.test", CLASS)[0], "hold")
        self.assertEqual(cp.policy._decide("live.test", CLASS)[0], "allow")

    def test_new_ids_top_every_old_one_with_one_sequence_row_each(self):
        self._v15_store("scoped-pins-ids.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            pin = conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by) VALUES ('s', 't', '{\"a\":1}', 'b', 0, 'g')"
            ).lastrowid
            lease = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('n.test', ?, 'c', 0, 0, 'g')",
                (CLASS,)).lastrowid
            sequence = sorted(tuple(r) for r in conn.execute(
                "SELECT name, COUNT(*) FROM sqlite_sequence GROUP BY name"))
        # Past pin 9 and lease 4, deleted before the step; past the dropped pins 5-7.
        self.assertEqual((pin, lease), (10, 5))
        self.assertEqual([n for n, count in sequence if count != 1], [])
        self.assertIn(("tool_pins", 1), sequence)
        self.assertIn(("leases", 1), sequence)

    def test_with_nothing_copied_a_new_pin_tops_the_dropped_ones(self):
        # Every pin dropped, so the copy made no sequence row and the step inserts one.
        self._v15_store("scoped-pins-none-copied.db",
                        pins=[p for p in self._PINS if p[3] is not None
                              and p[2] != "card-a"])
        cp.store._init_db()
        self.assertEqual(self._rows("SELECT COUNT(*) FROM tool_pins"), [(0,)])
        self.assertEqual(self._rows(
            "SELECT seq FROM sqlite_sequence WHERE name='tool_pins'"), [(6,)])
        with cp.store._connect() as conn:
            pin = conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by) VALUES ('s', 't', '{\"a\":1}', 'b', 0, 'g')"
            ).lastrowid
        self.assertEqual(pin, 7)

    def test_an_empty_table_with_no_sequence_stays_without_one(self):
        self._v15_store("scoped-pins-empty.db", pins=())
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM sqlite_sequence WHERE name='tool_pins'")
            conn.commit()
        cp.store._init_db()
        self.assertEqual(self._rows(
            "SELECT COUNT(*) FROM sqlite_sequence WHERE name='tool_pins'"), [(0,)])

    def test_without_the_asks_table_every_timed_pin_is_dropped(self):
        self._v15_store("scoped-pins-no-asks.db", asks=False)
        with cp.store._connect() as conn:
            cp.store._step_16_scoped_pins(conn)
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())
            conn.commit()
        self.assertEqual(self._rows("SELECT id, sandbox FROM tool_pins ORDER BY id"),
                         [(2, "")])
        self.assertEqual(self._rows(
            "SELECT approval_id FROM audit WHERE reason LIKE "
            "'%dropped by schema v16%' ORDER BY id"),
            [("card-a",), ("card-no-id",), ("card-gone",)])

    def test_without_the_asks_table_the_store_boots(self):
        self._v15_store("scoped-pins-no-asks-boot.db", asks=False)
        cp.store._init_db()
        self.assertEqual(self._rows("PRAGMA user_version"), [(cp.store.SCHEMA_VERSION,)])
        self.assertEqual(self._rows("SELECT id FROM tool_pins"), [(2,)])

    def test_a_missing_sequence_row_is_made_from_the_largest_id(self):
        # A sequence behind the rows, as a hand edit could leave it: the step still
        # numbers past every id the old table held.
        self._v15_store("scoped-pins-no-sequence.db")
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM sqlite_sequence WHERE name='tool_pins'")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            pin = conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by) VALUES ('s', 't', '{\"a\":1}', 'b', 0, 'g')"
            ).lastrowid
        self.assertEqual(pin, 8)

    def test_the_step_skips_every_table_the_store_does_not_have(self):
        self._use_store("scoped-pins-no-tables.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            cp.store._step_16_scoped_pins(conn)
            for table in ("tool_pins", "leases", "tool_approvals"):
                self.assertEqual(cp.store._columns(conn, table), set(), table)

    def test_a_pins_table_that_has_the_column_is_left_alone(self):
        # What a store below v8 brings: the table v8 made from today's DDL.
        self._use_store("scoped-pins-has-column.db")
        cp.store._init_db()
        # Timed, from a card not in the store, so a rebuild would drop it.
        _pin({"method": "get"}, tool="issue_write", expires_at=time.time() + 600)
        before = self._schema()
        with cp.store._connect() as conn:
            cp.store._step_16_scoped_pins(conn)
            conn.commit()
        self.assertEqual(self._rows("SELECT COUNT(*) FROM tool_pins"), [(1,)])
        self.assertEqual(self._schema(), before)

    def test_the_indexes_exist_after_the_steps_alone(self):
        # Not left to the DDL after `_migrate`, which would make them anyway: the step
        # makes them again, since its aside table took the old ones with it.
        self._v15_store("scoped-pins-indexes.db")
        cp.store._migrate()
        self.assertEqual(
            sorted(r[0] for r in self._rows(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND tbl_name='tool_approvals' AND sql IS NOT NULL")),
            ["tool_approvals_resume_token", "tool_approvals_status",
             "tool_approvals_status_resolved"])

    def test_a_migrated_store_agrees_with_a_fresh_one_from_v15_and_from_v7(self):
        self._use_store("scoped-pins-fresh.db")
        cp.store._init_db()
        fresh = self._schema()
        self._v15_store("scoped-pins-from-v15.db")
        cp.store._init_db()
        self.assertEqual(self._schema(), fresh)
        self._v7_store("scoped-pins-from-v7.db", pins_table=True)
        cp.store._init_db()
        self.assertEqual(self._schema(), fresh)
        self.assertEqual(self._rows("PRAGMA user_version"), [(cp.store.SCHEMA_VERSION,)])


class CardOutcomeMigrationTests(_FreshStoreTestCase):
    """v17, what a tool card reads its call's ending from: ``audit.settled_by`` and
    ``tool_approvals.refused_at``. Additive; every existing row keeps NULL."""

    def _v16_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        # Each table as v16's DDL made it: today's, cut after its last v16 column.
        # Rebuilt rather than DROP COLUMN, which cannot edit a definition holding
        # comments.
        with cp.store._connect() as conn:
            for table, last in (("audit", r"duration(\s+)REAL"),
                                ("tool_approvals", r"sandbox(\s+)TEXT")):
                ddl = conn.execute("SELECT sql FROM sqlite_master WHERE name=?",
                                   (table,)).fetchone()[0]
                v16 = re.sub(last + r",.*\)\s*$",
                             last.replace(r"(\s+)", r"\1") + "\n            )",
                             ddl, flags=re.S)
                self.assertNotRegex(_without_comments(v16), "settled_by|refused_at")
                conn.execute(f"DROP TABLE {table}")
                conn.execute(v16)
            conn.execute("CREATE INDEX audit_ts ON audit(ts)")
            for index in cp.store._TOOL_APPROVALS_INDEXES:
                conn.execute(index)
            conn.execute(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, status, deadline, resolved_at, resolved_by) VALUES "
                "('a1', 0, 'mcp-github', 'get_me', '{}', 'd', 'allowed', 0.0, 1.0, "
                "'operator')")
            conn.execute("INSERT INTO audit(ts, kind, stage, server, tool, approval_id, "
                         "status) VALUES (2.0, 'outcome', 'tool-result', 'mcp-github', "
                         "'get_me', 'a1', 'ok')")
            conn.execute("PRAGMA user_version = 16")
            conn.commit()

    @staticmethod
    def _shape():
        with cp.store._connect() as conn:
            return {table: ([tuple(r) for r in conn.execute(f"PRAGMA table_info({table})")],
                            sorted(tuple(r)[1:] for r in conn.execute(
                                f"PRAGMA index_list({table})")))
                    for table in ("audit", "tool_approvals")}

    def test_v17_is_the_seventeenth_step(self):
        self.assertEqual(cp.store._STEPS[16][:2],
                         (17, "a tool card's outcome: settled_by and refused_at"))

    def test_the_columns_are_added_as_null_and_the_rows_kept(self):
        self._v16_store("card-outcome-migrate.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            outcome = tuple(conn.execute(
                "SELECT approval_id, status, settled_by FROM audit").fetchone())
            ask = tuple(conn.execute(
                "SELECT id, status, refused_at FROM tool_approvals").fetchone())
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual((outcome, ask, version),
                         (("a1", "ok", None), ("a1", "allowed", None),
                          cp.store.SCHEMA_VERSION))

    def test_a_migrated_and_a_fresh_store_agree(self):
        self._v16_store("card-outcome-agree-migrated.db")
        cp.store._init_db()
        migrated = self._shape()
        self._use_store("card-outcome-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._shape())
        # Then v18's `repo` after it, and v19's held result after `refused_at`.
        self.assertEqual(migrated["audit"][0][-2][1:3], ("settled_by", "TEXT"))
        self.assertEqual(migrated["tool_approvals"][0][-5][1:3], ("refused_at", "REAL"))
        self.assertIn(("audit_settled", 0, "c", 1), migrated["audit"][1])

    def test_v17_leaves_a_store_that_has_the_columns_alone(self):
        self._use_store("card-outcome-again.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            cp.store._step_17_card_outcome(conn)
        shape = self._shape()
        self.assertEqual([c[1] for c in shape["audit"][0]].count("settled_by"), 1)
        self.assertEqual([c[1] for c in shape["tool_approvals"][0]].count("refused_at"),
                         1)

    def test_v17_skips_a_store_without_the_asks_table(self):
        self._use_store("card-outcome-no-table.db")
        with cp.store._connect() as conn:
            for ddl in MigrationTests._OLD_SCHEMA:
                conn.execute(ddl)
            cp.store._step_17_card_outcome(conn)
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())
            self.assertIn("settled_by", cp.store._columns(conn, "audit"))


class CallTokenTableTests(_FreshStoreTestCase):
    """``tool_call_tokens`` is a new table, so ``_init_db`` creates it on a store from
    before it and no step does: the store keeps its rows and its version, and an older
    image can still open it."""

    def test_a_current_store_without_it_gains_it_empty_and_keeps_its_version(self):
        self._use_store("call-tokens-v14.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = conn.execute("SELECT sql FROM sqlite_master "
                                 "WHERE name='tool_call_tokens'").fetchone()[0]
            conn.execute("DROP TABLE tool_call_tokens")
            conn.execute("INSERT INTO audit(ts, kind, stage, server, tool, status) "
                         "VALUES (1.0, 'outcome', 'tool-result', 'mcp-github', "
                         "'get_pr', 'ok')")
            conn.execute(f"PRAGMA user_version = {cp.store.SCHEMA_VERSION}")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            ddl = conn.execute("SELECT sql FROM sqlite_master "
                               "WHERE name='tool_call_tokens'").fetchone()
            tokens = conn.execute("SELECT COUNT(*) FROM tool_call_tokens").fetchone()[0]
            audit = [tuple(r) for r in conn.execute("SELECT ts, kind, status FROM audit")]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual((ddl[0] if ddl else None, tokens, audit, version),
                         (fresh, 0, [(1.0, "outcome", "ok")], cp.store.SCHEMA_VERSION))


from test_sqlite_transaction_control import under_the_announced_default  # noqa: E402 (beside its users)


class AnnouncedAutocommitDefaultTests(_FreshStoreTestCase):
    """The store under the ``autocommit`` default Python's docs announce, ``False``:
    its connections state legacy transaction control, so its explicit transactions,
    its migrations and WAL on a fresh store work as they do today. Each fixture is built
    before the patch, as today."""

    _OLD_SCHEMA = MigrationTests._OLD_SCHEMA
    _old_store = MigrationTests._old_store

    def test_a_fresh_store_is_created_in_wal(self):
        self._use_store("announced-fresh.db")
        with under_the_announced_default():
            cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             cp.store.SCHEMA_VERSION)

    def test_an_old_store_is_migrated(self):
        self._old_store("announced-migrate.db")
        with under_the_announced_default():
            cp.store._init_db()
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             cp.store.SCHEMA_VERSION)
            self.assertEqual(
                [tuple(r) for r in conn.execute("SELECT pattern, client_class FROM rules")],
                [("example.com", cp.store.LEGACY_CLIENT_CLASS)])

    def test_a_resolve_writes_in_its_explicit_transaction(self):
        self._use_store("announced-resolve.db")
        cp.store._init_db()
        approval = _hold("announced.example")
        with mock.patch.object(cp.store, "_audit"), under_the_announced_default():
            resp = _resolve(approval, "allow_persist")
        self.assertTrue(resp.args[0]["ok"])
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT action, client_class FROM rules "
                             "WHERE pattern = 'announced.example'").fetchone()[:],
                ("allow", CLASS))
            self.assertEqual(conn.execute("SELECT status FROM approvals WHERE id = ?",
                                          (approval,)).fetchone()[0], "allowed")


class _MeetsALockAtVacuum:
    """A real connection whose ``VACUUM`` meets another's write lock and does not wait:
    a real failure of the rebuild, with nothing else in its way."""

    def __init__(self, conn):
        self._conn = conn

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def execute(self, sql, *args):
        if sql != "VACUUM":
            return self._conn.execute(sql, *args)
        other = sqlite3.connect(cp.store.DB_PATH)
        try:
            other.execute("BEGIN IMMEDIATE")
            self._conn.execute("PRAGMA busy_timeout = 0")
            return self._conn.execute(sql)
        finally:
            other.close()


class ReclaimableStoreTests(_FreshStoreTestCase):
    """``_init_db`` leaves the store in incremental auto-vacuum, which is what lets a
    live prune give space back without a ``VACUUM``."""

    def _init(self):
        """Run ``_init_db``: what it printed."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cp.store._init_db()
        return out.getvalue()

    def _modes(self):
        with cp.store._connect() as conn:
            return tuple(conn.execute(f"PRAGMA {name}").fetchone()[0]
                         for name in ("auto_vacuum", "journal_mode", "user_version"))

    READY = (cp.store.INCREMENTAL, "wal", cp.store.SCHEMA_VERSION)

    def _store_from_before(self, name):
        """A store in the default mode, NONE, holding a rule and an audit row."""
        self._use_store(name)
        self._init()
        _set_rules([("kept.example", "allow")])
        with cp.store._connect() as conn:
            conn.execute("INSERT INTO audit(ts, kind) VALUES (1.0, 'allow')")
            conn.commit()
            conn.execute("PRAGMA auto_vacuum = 0")
            conn.execute("VACUUM")
        self.assertEqual(self._modes(), (0, *self.READY[1:]))

    def _assert_rows_kept(self):
        self.assertEqual(_rules(), {("kept.example", "allow")})
        with cp.store._connect() as conn:
            self.assertEqual([tuple(r) for r in conn.execute("SELECT ts, kind FROM audit")],
                             [(1.0, "allow")])

    def test_a_new_store_is_created_in_it_without_a_rebuild(self):
        for name, default in (("today", contextlib.nullcontext),
                              ("announced", under_the_announced_default)):
            with self.subTest(default=name):
                self._use_store(f"reclaimable-new-{name}.db")
                with default():
                    self.assertEqual(self._init(), "")
                self.assertEqual(self._modes(), self.READY)

    def test_an_existing_store_is_rebuilt_into_it_once(self):
        for name, default in (("today", contextlib.nullcontext),
                              ("announced", under_the_announced_default)):
            with self.subTest(default=name):
                self._store_from_before(f"reclaimable-old-{name}.db")
                with default():
                    self.assertEqual(
                        self._init(),
                        "control-plane: rebuilding the store once, so make audit-prune "
                        "can return space while it is live; a large store takes a "
                        "while\n")
                self.assertEqual(self._modes(), self.READY)
                self._assert_rows_kept()
                self.assertEqual(self._init(), "")

    def test_a_failed_rebuild_is_said_and_the_store_still_decides(self):
        self._store_from_before("reclaimable-failed.db")
        real = cp.store._connect
        with mock.patch.object(cp.store, "_connect",
                               lambda: _MeetsALockAtVacuum(real())):
            printed = self._init()
        self.assertIn("control-plane: the rebuild failed (database is locked); going on "
                      "without it, and the next start tries again\n", printed)
        self.assertEqual(self._modes(), (0, *self.READY[1:]))
        self._assert_rows_kept()
        with mock.patch.object(cp.store, "_audit"):
            resp = cp.api_authorize.authorize(_auth_req("kept.example"))
        self.assertEqual(resp.decision, "allow")
        self._init()
        self.assertEqual(self._modes(), self.READY)


class DecisionUnderAWriteLockTests(_ToolBridgeTestCase):
    """A decision whose audit row meets another writer's lock waits for it rather than
    failing, which the enforcer would turn into a deny."""

    audits = True

    def _assert_waits(self, decide, stage):
        def rows():
            with cp.store._connect() as conn:
                return [r[0] for r in conn.execute(
                    "SELECT kind FROM audit WHERE stage = ?", (stage,))]

        answers = []
        asked = threading.Thread(target=lambda: answers.append(decide()), daemon=True)
        holder = sqlite3.connect(cp.store.DB_PATH)
        self.addCleanup(holder.close)
        holder.execute("BEGIN IMMEDIATE")
        asked.start()
        asked.join(0.5)
        self.assertTrue(asked.is_alive(), answers)
        self.assertEqual((answers, rows()), ([], []))
        holder.rollback()
        asked.join(10)
        self.assertEqual((answers, rows()), (["allow"], ["allow"]))

    def test_an_allowed_host_is_allowed_once_the_lock_is_released(self):
        _set_rules([("example.com", "allow")])
        self._assert_waits(lambda: cp.api_authorize.authorize(
            _auth_req("example.com", stage="connect")).decision, "connect")

    def test_an_allowed_tool_is_allowed_once_the_lock_is_released(self):
        _tool_rule("get_me", "allow")
        self._assert_waits(lambda: _tool_call()["decision"], "tool-call")


class LegacyClassNameTests(unittest.TestCase):
    """``store.LEGACY_CLIENT_CLASS`` and the class names in ``policy`` are two
    spellings of one thing, and nothing in the code ties them: ``store`` is the bottom
    of the dependency order and must not import ``policy``. If they drift, every rule
    a migration wrote becomes dead — matching a class no client is ever placed in —
    and the symptom is that the agent is suddenly held for hosts it has always
    reached. So the suite is the tie."""

    def test_the_backfill_class_is_one_the_default_map_can_produce(self):
        names = {name for name, _ in
                 cp.policy._parse_client_classes(cp.policy.CLIENT_CLASSES_DEFAULT)}
        self.assertIn(cp.store.LEGACY_CLIENT_CLASS, names)

    def test_the_backfill_class_is_the_one_the_sandbox_lands_in(self):
        # Stronger than membership: it must be the class the AGENT is placed in,
        # since that is whose approvals the backfilled rules were.
        self.assertEqual(cp.policy._client_class(CLASS_IP),
                         cp.store.LEGACY_CLIENT_CLASS)


class GithubSeedMigrationTests(_FreshStoreTestCase):
    """v21: the seed's GitHub rules leave the agent's class. Nothing else moves."""

    _GITHUB = ("github.com", ".github.com", "codeload.github.com",
               "objects.githubusercontent.com", "raw.githubusercontent.com")
    _SEED_KEPT = tuple((p, "allow", "seed", CLASS) for p in (
        "api.anthropic.com", "claude.ai", "platform.claude.com",
        "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"))
    # The operator's: under a GitHub host, and lookalikes that are not. The `git` seed
    # row is made up, so that the step's class clause can fail.
    _OTHERS_KEPT = (
        ("gist.github.com", "allow", "operator", CLASS),
        ("release-assets.githubusercontent.com", "deny", "operator", CLASS),
        # No route writes a newline into a pattern; one already stored must not forge a
        # line of the boot log.
        ("forged\nline.github.com", "allow", "operator", CLASS),
        ("notgithub.com", "allow", "operator", CLASS),
        ("github.com.example", "allow", "operator", CLASS),
        ("ghcr.github.com", "allow", "operator", "mcp"),
        ("github.com", "allow", "seed", "git"),
    )

    def _v20_store(self, name, rules):
        self._use_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.executemany(
                "INSERT INTO rules(pattern, action, source, created_at, client_class) "
                "VALUES (?,?,?,1.0,?)", rules)
            conn.execute("PRAGMA user_version = 20")
            conn.commit()

    def _full_store(self, name):
        self._v20_store(name, [(p, "allow", "seed", CLASS) for p in self._GITHUB]
                        + [*self._SEED_KEPT, *self._OTHERS_KEPT])

    @staticmethod
    def _rows(sql):
        with cp.store._connect() as conn:
            return [tuple(r) for r in conn.execute(sql)]

    def _rules(self):
        return self._rows("SELECT pattern, action, source, client_class FROM rules "
                          "ORDER BY id")

    def _migrate(self):
        """The step's own lines, without ``_migrate``'s."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cp.store._migrate()
        return [line for line in out.getvalue().splitlines() if "schema v" not in line]

    def test_v21_is_the_current_step(self):
        self.assertEqual(cp.store.SCHEMA_VERSION, 21)
        self.assertEqual(cp.store._STEPS[-1][:2], (21, "the seed's GitHub rules removed"))

    def test_only_the_agents_seeded_github_rules_go_each_audited(self):
        self._full_store("github-seed.db")
        before = time.time()
        printed = self._migrate()
        self.assertEqual(self._rules(), [*self._SEED_KEPT, *self._OTHERS_KEPT])
        self.assertEqual(
            self._rows("SELECT kind, stage, host, actor, client, client_class, reason "
                       "FROM audit ORDER BY id"),
            [("revoke", "policy", p, "schema=v21", None, None,
              f"allow rule revoked for client class sandbox: the policy seed no longer "
              f"allows {p}, and git fetches go through the git service")
             for p in self._GITHUB])
        for (ts,) in self._rows("SELECT ts FROM audit"):
            self.assertTrue(before <= ts <= time.time())
        kept = ("control-plane: kept the {} rule for {} ('sandbox'); revoke it in the "
                "rules view if it is no longer wanted")
        self.assertEqual(printed, [
            "control-plane: removed 5 seeded GitHub rule(s) from 'sandbox', each "
            "audited as revoked",
            kept.format("allow", "gist.github.com"),
            kept.format("deny", "release-assets.githubusercontent.com"),
            kept.format("allow", r"forged\nline.github.com")])

    def test_the_agent_is_held_on_every_host_no_operator_rule_covers(self):
        self._full_store("github-seed-decide.db")
        self.assertEqual(cp.policy._decide("GitHub.com", CLASS)[0], "allow")
        self._migrate()
        for host in ("github.com", "GitHub.com", "api.github.com", "codeload.github.com",
                     "raw.githubusercontent.com", "objects.githubusercontent.com"):
            with self.subTest(host=host):
                self.assertEqual(cp.policy._decide(host, CLASS)[0], "hold")
        self.assertEqual(cp.policy._decide("gist.github.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("github.com", "git")[0], "allow")

    def test_a_second_start_changes_nothing(self):
        self._full_store("github-seed-again.db")
        cp.store._init_db()
        everything = ("SELECT * FROM rules", "SELECT * FROM audit")
        first = [self._rows(sql) for sql in everything]
        cp.store._init_db()
        self.assertEqual([self._rows(sql) for sql in everything], first)
        self.assertEqual(self._rows("PRAGMA user_version"), [(cp.store.SCHEMA_VERSION,)])

    def test_an_operators_rule_for_a_seeded_host_is_kept_and_not_audited(self):
        # A store whose seed never loaded: the operator wrote what the seed would have.
        rule = ("codeload.github.com", "allow", "operator", CLASS)
        wide = (".githubusercontent.com", "allow", "operator", CLASS)
        apex = ("github.com", "allow", "operator", CLASS)
        self._v20_store("github-seed-operator.db", [rule, wide, apex])
        printed = self._migrate()
        self.assertEqual(self._rules(), [rule, wide, apex])
        self.assertEqual(self._rows("SELECT * FROM audit"), [])
        self.assertIn("removed 0 seeded", printed[0])
        self.assertEqual([line.split()[6] for line in printed[1:]],
                         [rule[0], wide[0], apex[0]])

    def test_a_migrated_and_a_fresh_store_have_one_schema(self):
        schema = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name"
        self._full_store("github-seed-schema-migrated.db")
        cp.store._init_db()
        migrated = self._rows(schema)
        self._use_store("github-seed-schema-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._rows(schema))


class CommittedSeedTests(_FreshStoreTestCase):
    """``policies/egress-allowlist.txt`` itself, loaded into a fresh store."""

    def test_a_fresh_store_allows_the_agent_no_github_host(self):
        self._use_store("committed-seed.db")
        # Also what fails `make test` on a committed line the boot would refuse.
        seed = cp.policy._seed_patterns(str(ROOT / "policies" / "egress-allowlist.txt"))
        cp.store._init_db()
        self.assertGreater(cp.store._seed_if_empty(seed), 0)
        with cp.store._connect() as conn:
            patterns = [r["pattern"] for r in conn.execute("SELECT pattern FROM rules")]
        self.assertEqual([p for p in patterns if "github" in p], [])
        self.assertEqual(cp.policy._decide("GitHub.com", CLASS)[0], "hold")
        self.assertEqual(cp.policy._decide("api.anthropic.com", CLASS)[0], "allow")


class SeedTests(_FreshStoreTestCase):
    """The seed file's way into the rules table: read and validated at every boot,
    written into an empty table only."""

    def setUp(self):
        self.db = self._use_store("seed.db")
        self.addCleanup(setattr, cp.store, "SEED_PATH", cp.store.SEED_PATH)
        cp.store.SEED_PATH = self.seed = os.path.join(_TMP, "seed.txt")

    def _write(self, text):
        Path(self.seed).write_text(text, encoding="utf-8")

    def _boot(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cp._bootstrap()
        return out.getvalue()

    def _rules(self):
        with cp.store._connect() as conn:
            return sorted(tuple(r) for r in conn.execute(
                "SELECT pattern, action, source, client_class FROM rules"))

    def _refusal(self, *lines):
        return "\n".join([
            f"control-plane: the policy seed {self.seed} has lines that cannot be allow "
            f"rules:",
            *lines,
            "Fix them in policies/egress-allowlist.txt and rebuild. Refusing to start "
            "(fail closed)."])

    def _rejected(self, number, line):
        return f"  line {number}, {line!r}: {cp.policy._rule_error(line, 'allow')}"

    def test_a_boot_seeds_normalized_allow_rules(self):
        self._write("# a comment\n\n  # an indented one\n Example.COM. \n.PyPI.org\n")
        self.assertIn(f"control-plane: seeded 2 allow rules from {self.seed}\n",
                      self._boot())
        self.assertEqual(self._rules(), [(".pypi.org", "allow", "seed", CLASS),
                                         ("example.com", "allow", "seed", CLASS)])

    def test_the_seed_is_written_into_an_empty_table_only(self):
        cp.store._init_db()
        self.assertEqual(cp.store._seed_if_empty(["a.example"]), 1)
        self.assertEqual(cp.store._seed_if_empty(["b.example"]), 0)
        self.assertEqual([r[0] for r in self._rules()], ["a.example"])

    def test_the_count_is_of_rows_written_not_of_lines(self):
        self._write("a.com\na.com.\n")
        patterns = cp.policy._seed_patterns(self.seed)
        cp.store._init_db()
        self.assertEqual(cp.store._seed_if_empty(patterns), 1)
        self.assertEqual([r[0] for r in self._rules()], ["a.com"])

    def test_a_tld_wide_line_refuses_the_boot_before_the_store_exists(self):
        self._write("# hosts\nexample.com\n.com\n")
        with self.assertRaises(SystemExit) as refused:
            self._boot()
        self.assertEqual(str(refused.exception),
                         self._refusal(self._rejected(3, ".com")))
        self.assertIn("a wildcard over a single label", str(refused.exception))
        self.assertFalse(os.path.exists(self.db))

    def test_a_line_that_would_match_addresses_refuses_the_boot(self):
        self._write("foo.3.4\n.3.4\n")
        with self.assertRaises(SystemExit) as refused:
            cp.policy._seed_patterns(self.seed)
        self.assertEqual(str(refused.exception),
                         self._refusal(self._rejected(2, ".3.4")))
        self.assertIn("last label is all digits", str(refused.exception))

    def test_every_bad_line_is_named_in_one_refusal(self):
        self._write(".com\nexample.com\nfoo$.com\n")
        with self.assertRaises(SystemExit) as refused:
            cp.policy._seed_patterns(self.seed)
        self.assertEqual(str(refused.exception),
                         self._refusal(self._rejected(1, ".com"),
                                       self._rejected(3, "foo$.com")))

    def test_a_store_holding_rules_still_has_its_seed_checked(self):
        cp.store._init_db()
        cp.store._seed_if_empty(["kept.example"])
        self._write(".com\n")
        with self.assertRaises(SystemExit):
            self._boot()
        self._write("late.example\n")
        self.assertNotIn("seeded", self._boot())
        self.assertEqual([r[0] for r in self._rules()], ["kept.example"])

    def test_a_missing_file_is_no_seed(self):
        cp.store.SEED_PATH = os.path.join(_TMP, "no-such-seed.txt")
        self.assertEqual(cp.policy._seed_patterns(cp.store.SEED_PATH), [])
        self.assertNotIn("seeded", self._boot())
        self.assertEqual(self._rules(), [])

    def _assert_unreadable(self, reason):
        with self.assertRaises(SystemExit) as refused:
            self._boot()
        self.assertEqual(
            str(refused.exception),
            f"control-plane: the policy seed {cp.store.SEED_PATH} cannot be read as "
            f"UTF-8 text: {reason}. Fix policies/egress-allowlist.txt and rebuild. "
            f"Refusing to start (fail closed).")
        self.assertFalse(os.path.exists(self.db))

    def test_a_seed_that_cannot_be_read_refuses_the_boot(self):
        # A directory: the suite may run as root, whom no file mode stops.
        cp.store.SEED_PATH = _TMP
        self._assert_unreadable(f"[Errno 21] Is a directory: {_TMP!r}")

    def test_a_seed_that_is_not_utf8_refuses_the_boot(self):
        Path(self.seed).write_bytes(b"\xff\n")
        self._assert_unreadable(
            "'utf-8' codec can't decode byte 0xff in position 0: invalid start byte")

    def test_a_seed_is_read_as_utf8_whatever_the_locale(self):
        self._write("# caf\u00e9\nexample.com\n")
        real = open

        def ascii_by_default(*args, **kwargs):
            return real(*args, **{"encoding": "ascii", **kwargs})

        with mock.patch("builtins.open", ascii_by_default):
            self.assertEqual(cp.policy._seed_patterns(self.seed), ["example.com"])


def _routes(fastapi_app) -> set:
    """(method, path) pairs the stub recorded for one app — see tests/_loader.py.
    Defaulting to empty rather than raising would let a stub regression read as
    'no dangerous routes', so an app that recorded nothing is an error here."""
    recorded = getattr(fastapi_app, "routes", None)
    if not recorded:
        raise AssertionError(
            "the FastAPI stub recorded no routes — route recording is broken, so "
            "the API-surface split below is not actually being asserted")
    return set(recorded)


class SqliteIntegerRangeTests(unittest.TestCase):
    """An integer a handler binds must fit SQLite's, or the bind raises OverflowError
    and the route answers 500 (``store.SQLITE_INTEGERS``)."""

    def test_the_range_is_sqlites_64_bit_integer(self):
        bindable = cp.store._bindable
        for value in (2**63 - 1, -2**63, 0, 1):
            with self.subTest(value=value):
                self.assertTrue(bindable(value))
        for value in _OUT_OF_RANGE:
            with self.subTest(value=value):
                self.assertFalse(bindable(value))
        # The same fact as sqlite3's, not a guess at it.
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("SELECT ?", (2**63 - 1,))
        conn.execute("SELECT ?", (-2**63,))
        for value in (2**63, -2**63 - 1):
            with self.subTest(value=value), self.assertRaises(OverflowError):
                conn.execute("SELECT ?", (value,))

    def test_only_an_int_is_bindable_and_the_answer_is_prompt(self):
        # A range's `in` walks every member for a non-int, which for this range never
        # finishes, in C, where neither a thread switch nor a signal handler can
        # interrupt it. So the check runs in a child process with a timeout, and one
        # that has gone back to `in` fails here instead of hanging the suite.
        values = (2.0, 0.5, True, False, "1", None)
        try:
            child = subprocess.run(  # noqa: S603 (this interpreter, the repo's own module)
                [sys.executable, "-I", "-c",
                 "import sys; sys.path.insert(0, sys.argv[1]); import store; "
                 f"print([store._bindable(v) for v in {values!r}])",
                 str(ROOT / "control-plane")],
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "CONTROL_DB": os.path.join(_TMP, "child.db")})
        except subprocess.TimeoutExpired:
            self.fail("store._bindable did not return for a non-int")
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(child.stdout.strip(), str([False] * len(values)))

    def test_the_cursor_bound_is_the_stores(self):
        # audit.py imports nothing, so it holds its own copy.
        self.assertEqual(cp.audit._CURSOR_IDS, cp.store.SQLITE_INTEGERS)

    def test_every_int_a_handler_takes_is_classed(self):
        """The route handlers' int parameters, each with what keeps it inside SQLite's
        range. A new one fails here until it is guarded and classed. Read as strings,
        since the modules use ``from __future__ import annotations``; any annotation
        naming int counts, ``int | None`` included."""
        classed = {
            ("api_egress", "edit_rule", "rule_id"): "guarded",
            ("api_egress", "revoke_rule", "rule_id"): "guarded",
            ("api_egress", "revoke_lease", "lease_id"): "guarded",
            ("api_mcp", "edit_mcp_rule", "rule_id"): "guarded",
            ("api_mcp", "revoke_mcp_rule", "rule_id"): "guarded",
            ("api_mcp", "revoke_mcp_pin", "pin_id"): "guarded",
            ("api_repos", "revoke_repo_rule", "rule_id"): "guarded",
            ("api_repos", "revoke_repo_lease", "lease_id"): "guarded",
            ("api_repos", "revoke_push_rule", "rule_id"): "guarded",
            # audit.clamp bounds it before any bind.
            ("api_views", "api_audit", "limit"): "clamped",
            ("api_views", "api_audit_events", "limit"): "clamped",
        }
        found = set()
        for path in sorted((ROOT / "control-plane").glob("api_*.py")):
            module = getattr(cp, path.stem)
            for name, fn in vars(module).items():
                if (name.startswith("_") or not callable(fn)
                        or getattr(fn, "__module__", None) != module.__name__
                        or isinstance(fn, type)):
                    continue
                for param, ann in fn.__annotations__.items():
                    if param != "return" and re.search(r"\bint\b", str(ann)):
                        found.add((path.stem, name, param))
        self.assertEqual(found, set(classed))
        # And each label is true of the handler's source, so none can be wrong.
        marks = {"guarded": "store._bindable(", "clamped": "audit.clamp("}
        for (module, name, param), how in classed.items():
            with self.subTest(handler=name, param=param):
                source = inspect.getsource(getattr(getattr(cp, module), name))
                self.assertIn(f"{marks[how]}{param}", source)


class ApiSurfaceSplitTests(unittest.TestCase):
    """The control plane serves separate listeners, and WHICH one a handler lands on
    is a security property rather than a layout choice.

    Each enforcer has a network route to its own bridge and none to the management
    listener or to any other enforcer's, and every listener refuses the peers it is
    not for even if a route existed. That topology is in
    docker-compose.yml, but
    it is only worth anything if the listeners an enforcer CAN reach stay harmless —
    so each roster below is asserted exactly, and adding to one has to be a deliberate
    act rather than the side effect of putting a new endpoint next to an existing one.

    The stakes are asymmetric: a management route missing from its app is a broken
    UI, noticed in seconds. A management route that also appears on an enforcer's
    app is a self-approval path, noticed never."""

    #: Everything the proxy-facing listener may serve. /authorize answers a policy
    #: question; /healthz is what the container's health gate probes.
    AUTHORIZE_ROUTES: ClassVar[set] = {("POST", "/authorize"),
                                       ("GET", "/healthz")}
    #: Everything the git service's bridge may serve. /git/authorize answers a
    #: fetch policy question and /git/push raises a push's card, granting nothing
    #: itself; /healthz is the shared probe. How a push ended is no route: ingest
    #: drains it from the service's own file.
    GIT_ROUTES: ClassVar[set] = {("POST", "/git/authorize"),
                                 ("POST", "/git/push"),
                                 ("GET", "/healthz")}
    #: Everything the gateway-facing listener may serve: decide a call, read the
    #: roster, claim an ask a human approved, withdraw one the agent no longer wants,
    #: report what the servers expose, report the result of a call run before its
    #: card. Six rather than one, and the criterion that keeps that width honest is
    #: unchanged — none of them GRANTS. The claim releases only what was already
    #: decided elsewhere, a withdrawal only retires an ask, the result report only
    #: puts a card in front of a human, and the inventory records a server's claim
    #: about itself, in memory, that `_decide_tool` never reads. A tool that arrives
    #: on it is denied exactly as it was before, until a human writes a rule naming it.
    #: Nor does any of them carry the policy export, whole or cut, toward the agent:
    #: the roster is the gateway's own configuration and never reaches it (`DESIGN.md`
    #: → "The agent gets no read on the policy export").
    TOOL_ROUTES: ClassVar[set] = {("POST", "/tool/authorize"),
                                  ("GET", "/tool/roster"),
                                  ("POST", "/tool/asks/{resume_token}/claim"),
                                  ("POST", "/tool/asks/{resume_token}/withdraw"),
                                  ("POST", "/tool/asks/{resume_token}/result"),
                                  ("POST", "/tool/inventory"),
                                  ("GET", "/healthz")}

    def test_the_authorize_listener_serves_exactly_two_routes(self):
        self.assertEqual(_routes(cp.authorize_app), self.AUTHORIZE_ROUTES)

    def test_the_tool_listener_serves_exactly_its_six_routes(self):
        self.assertEqual(_routes(cp.tool_app), self.TOOL_ROUTES)

    def test_the_git_listener_serves_exactly_three_routes(self):
        self.assertEqual(_routes(cp.git_app), self.GIT_ROUTES)

    def test_the_enforcer_bridges_share_nothing_but_healthz(self):
        # Separate nets AND separate sockets: no enforcer may reach another's bridge.
        bridges = (cp.authorize_app, cp.tool_app, cp.git_app)
        for i, a in enumerate(bridges):
            for b in bridges[i + 1:]:
                with self.subTest(pair=(a, b)):
                    self.assertEqual(_routes(a) & _routes(b), {("GET", "/healthz")})

    def test_nothing_but_healthz_is_served_on_both(self):
        shared = _routes(cp.app) & _routes(cp.authorize_app)
        self.assertEqual(shared, {("GET", "/healthz")})

    def test_the_management_app_shares_nothing_with_the_tool_bridge(self):
        shared = _routes(cp.app) & _routes(cp.tool_app)
        self.assertEqual(shared, {("GET", "/healthz")})

    def test_the_management_app_shares_nothing_with_the_git_bridge(self):
        shared = _routes(cp.app) & _routes(cp.git_app)
        self.assertEqual(shared, {("GET", "/healthz")})

    def test_the_endpoint_that_grants_egress_is_management_only(self):
        # resolve is THE privileged action — it is what turns a held request into
        # allowed egress, and a tool ask into an approved call. If any enforcer
        # can reach this, the governance plane is a formality, so it gets its own
        # assertion rather than relying on the roster tests above to catch it by
        # arithmetic.
        resolve = [r for r in _routes(cp.app) if r[1].endswith("/resolve")]
        self.assertEqual(len(resolve), 1, "resolve is not on the management app")
        self.assertNotIn(resolve[0], _routes(cp.authorize_app))
        self.assertNotIn(resolve[0], _routes(cp.tool_app))
        self.assertNotIn(resolve[0], _routes(cp.git_app))

    def test_the_endpoints_that_write_standing_policy_are_management_only(self):
        # The other way to grant egress, and the stronger one: a rule written here
        # decides future requests with no hold and no click, where `resolve` can only
        # answer a question something already asked. Asserted as its own roster rather
        # than by arithmetic, for the same reason as the test above — and by SUFFIX, so
        # a third mutation added later has to be named here or fail this.
        writes = {r for r in _routes(cp.app)
                  if r[0] == "POST" and "/api/egress/rules" in r[1]}
        self.assertEqual(writes, {("POST", "/api/egress/rules"),
                                  ("POST", "/api/egress/rules/{rule_id}/revoke"),
                                  ("POST", "/api/egress/rules/{rule_id}/edit")})
        self.assertEqual(writes & _routes(cp.authorize_app), set())
        self.assertEqual(writes & _routes(cp.tool_app), set())
        self.assertEqual(writes & _routes(cp.git_app), set())

    def test_the_endpoints_that_write_repo_policy_are_management_only(self):
        # The git surface's policy, held to the same roster. The git service asks
        # over git-authorize-net, and these writes must never appear on it.
        writes = {r for r in _routes(cp.app)
                  if r[0] == "POST" and "/api/git/" in r[1]}
        self.assertEqual(writes, {("POST", "/api/git/rules"),
                                  ("POST", "/api/git/rules/{rule_id}/revoke"),
                                  ("POST", "/api/git/leases/{lease_id}/revoke"),
                                  ("POST", "/api/git/push-rules"),
                                  ("POST", "/api/git/push-rules/{rule_id}/revoke")})
        self.assertEqual(writes & _routes(cp.authorize_app), set())
        self.assertEqual(writes & _routes(cp.tool_app), set())
        self.assertEqual(writes & _routes(cp.git_app), set())

    def test_the_endpoints_that_write_tool_policy_are_management_only(self):
        # The gateway's surface, held to the same roster as the egress one. The
        # gateway READS policy over a bridge of its own — a narrow one that cannot
        # grant — and these are the writes that must never appear on it, nor on any
        # other enforcer bridge.
        writes = {r for r in _routes(cp.app)
                  if r[0] == "POST" and "/api/mcp/" in r[1]}
        self.assertEqual(writes, {("POST", "/api/mcp/servers"),
                                  ("POST", "/api/mcp/servers/{server}/edit"),
                                  ("POST", "/api/mcp/servers/{server}/revoke"),
                                  ("POST", "/api/mcp/rules"),
                                  ("POST", "/api/mcp/rules/{rule_id}/edit"),
                                  ("POST", "/api/mcp/rules/{rule_id}/revoke"),
                                  ("POST", "/api/mcp/pins/{pin_id}/revoke")})
        self.assertEqual(writes & _routes(cp.authorize_app), set())
        self.assertEqual(writes & _routes(cp.tool_app), set())
        self.assertEqual(writes & _routes(cp.git_app), set())

    def test_the_views_that_read_the_store_are_management_only(self):
        # Not privileged, but they carry the record: pending hosts and clients,
        # the audit history, the standing policy. A bypassed relay guard must not
        # be able to read them either.
        for path in ("/approvals", "/approvals/stream", "/api/audit",
                     "/api/audit/events", "/api/egress/rules", "/api/mcp/servers",
                     "/api/mcp/rules", "/api/mcp/pins", "/api/policy/export",
                     "/api/git/rules", "/api/git/leases", "/api/git/push-rules",
                     "/api/config", "/status"):
            self.assertIn(("GET", path), _routes(cp.app), path)
            self.assertNotIn(("GET", path), _routes(cp.authorize_app), path)
            # Nor on the gateway's or git service's bridge.
            self.assertNotIn(("GET", path), _routes(cp.tool_app), path)
            self.assertNotIn(("GET", path), _routes(cp.git_app), path)
        for listener in (cp.app, cp.authorize_app, cp.tool_app, cp.git_app):
            self.assertNotIn(("GET", "/api/mcp/export"), _routes(listener))


class GitAuthorizeRouteTests(_CPTestCase):
    """``api_git.git_authorize`` — thin sync shell over ``holds._authorize_repo``."""

    audits = True

    def test_route_is_sync(self):
        self.assertFalse(inspect.iscoroutinefunction(cp.api_git.git_authorize))

    def test_passes_fields_and_returns_answer_unchanged(self):
        cases = (
            cp.holds.RepoAnswer("allow", "standing rule", None),
            cp.holds.RepoAnswer("deny", "blocked", "policy"),
            cp.holds.RepoAnswer("deny", "timed out", "unanswered"),
            cp.holds.RepoAnswer("deny", "at cap", "busy"),
        )
        for answer in cases:
            with self.subTest(answer=answer), \
                    mock.patch.object(cp.holds, "_authorize_repo",
                                      return_value=answer) as mocked:
                req = cp.api_git.GitAuthorizeRequest(
                    client="172.22.0.3", repo="github.com/acme/widgets.git",
                    service="git-upload-pack", stage="advertise")
                resp = cp.api_git.git_authorize(req)
                mocked.assert_called_once_with(
                    "172.22.0.3", "github.com/acme/widgets.git",
                    "git-upload-pack", "advertise")
                self.assertEqual((resp.decision, resp.reason, resp.refusal),
                                 (answer.decision, answer.reason, answer.refusal))
        # The route writes no audit row itself; holds._authorize_repo owns auditing.
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 0)

    def test_client_is_optional_and_defaults_to_none(self):
        req = cp.api_git.GitAuthorizeRequest(
            repo="github.com/acme/widgets.git",
            service="git-upload-pack", stage="upload")
        self.assertIsNone(req.client)

    def test_end_to_end_does_not_write_an_extra_audit_row(self):
        # Calling through holds._authorize_repo writes exactly one row (the deny for
        # receive-pack) and calls no ingest._expect_line.
        with mock.patch.object(cp.ingest, "_expect_line") as expect:
            req = cp.api_git.GitAuthorizeRequest(
                client="172.30.0.5", repo="github.com/acme/widgets.git",
                service="git-receive-pack", stage="advertise")
            resp = cp.api_git.git_authorize(req)
        self.assertEqual(resp.decision, "deny")
        self.assertEqual(resp.refusal, "policy")
        expect.assert_not_called()
        with cp.store._connect() as conn:
            rows = conn.execute("SELECT kind, stage FROM audit").fetchall()
        self.assertEqual([tuple(r) for r in rows], [("deny", "git-advertise")])


class ListenerSeparationTests(unittest.TestCase):
    """``_assert_listeners_separated`` — the startup fail-closed for a config that
    silently undoes the split. A wildcard management bind serves `resolve` on
    authorize-net while every healthcheck and every page in the UI keeps working,
    so nothing downstream can detect it."""

    # S104 (bind-all-interfaces) is suppressed throughout this class rather than
    # avoided: the wildcard IS the subject here. The default below mirrors the real
    # authorize listener, which binds the wildcard on purpose, and the literals in
    # the test are the spellings the guard has to reject.
    def _check(self, *, manage_bind, manage_port=8090,
               authorize_bind="0.0.0.0", authorize_port=8091,  # noqa: S104
               tool_bind="172.27.0.2", tool_port=8092,
               git_bind="172.23.0.2", git_port=8093):
        with mock.patch.multiple(cp, MANAGE_BIND=manage_bind,
                                 MANAGE_PORT=manage_port,
                                 AUTHORIZE_BIND=authorize_bind,
                                 AUTHORIZE_PORT=authorize_port,
                                 TOOL_BIND=tool_bind,
                                 TOOL_PORT=tool_port,
                                 GIT_BIND=git_bind,
                                 GIT_PORT=git_port):
            cp._assert_listeners_separated()

    def test_a_pinned_management_address_is_accepted(self):
        self._check(manage_bind="172.31.0.2")

    def test_a_concrete_ipv6_address_is_accepted_for_each_one_address_bind(self):
        # The wildcard check refuses the unspecified address, not IPv6.
        self._check(manage_bind="fd00::2")
        self._check(manage_bind="172.31.0.2", tool_bind="fd00::2")
        self._check(manage_bind="172.31.0.2", git_bind="fd00::2")

    def test_a_wildcard_tool_bind_is_refused(self):
        # The gateway's bridge carries the claim endpoint, which releases an approved
        # call. On the wildcard it would answer on authorize-net too, where the
        # egress proxy could spend an approval the agent is coming back for — the
        # lateral edge between two enforcers that the second bridge exists to prevent.
        for spelling in ("0.0.0.0", "::", "*", "", "::0", "0:0:0:0:0:0:0:0"):  # noqa: S104
            with self.assertRaises(SystemExit, msg=spelling) as caught:
                self._check(manage_bind="172.31.0.2", tool_bind=spelling)
            msg = str(caught.exception)
            self.assertIn("CONTROL_TOOL_BIND", msg, spelling)
            self.assertIn("is a wildcard", msg, spelling)

    def test_a_wildcard_git_bind_is_refused(self):
        for spelling in ("0.0.0.0", "::", "*", "", "::0", "0:0:0:0:0:0:0:0"):  # noqa: S104
            with self.assertRaises(SystemExit, msg=spelling) as caught:
                self._check(manage_bind="172.31.0.2", git_bind=spelling)
            msg = str(caught.exception)
            self.assertIn("CONTROL_GIT_BIND", msg, spelling)
            self.assertIn("is a wildcard", msg, spelling)

    def test_a_tool_bind_on_another_enforcers_network_is_refused(self):
        # The spelling a wildcard check misses, and the whole reason the assertion
        # lives in the app: naming authorize-net's address outright puts the claim
        # endpoint within the egress proxy's reach with every healthcheck green.
        # control-net and git-authorize-net are refused for the same reason — one
        # bridge per enforcer.
        for address in ("172.29.0.2", "172.31.0.2", "172.23.0.2"):
            with self.assertRaises(SystemExit, msg=address) as caught:
                self._check(manage_bind="172.31.0.2", tool_bind=address)
            self.assertIn("CONTROL_TOOL_BIND", str(caught.exception), address)

    def test_a_git_bind_on_another_listeners_network_is_refused(self):
        for address in ("172.31.0.2", "172.29.0.2", "172.27.0.2"):
            with self.assertRaises(SystemExit, msg=address) as caught:
                self._check(manage_bind="172.31.0.2", git_bind=address)
            msg = str(caught.exception)
            self.assertIn("CONTROL_GIT_BIND", msg, address)
            # Distinguish _GIT_BIND_FORBIDDEN from CONTROL_AUTHORIZE_FROM, which also
            # refuses 172.29.0.2.
            self.assertIn("is inside", msg, address)

    def test_a_management_bind_on_an_enforcers_network_is_refused(self):
        # The management listener is the one that GRANTS, and it had only the
        # wildcard check: CONTROL_MANAGE_BIND=172.29.0.2 — this container's own
        # authorize-net address — started cleanly and served `resolve` to the egress
        # proxy. Every enforcer's network is refused; control-net is the address it
        # is required to bind, so that one passes (asserted by the first test above).
        for address in ("172.29.0.2", "172.27.0.2", "172.23.0.2"):
            with self.assertRaises(SystemExit, msg=address) as caught:
                self._check(manage_bind=address)
            self.assertIn("CONTROL_MANAGE_BIND", str(caught.exception), address)
            self.assertIn("resolve", str(caught.exception), address)

    def test_the_management_forbidden_list_is_a_typo_away_from_nothing_and_says_so(self):
        with mock.patch.object(cp, "_MANAGE_BIND_FORBIDDEN",
                               "172.29.0.0/24,not-a-cidr"), \
                self.assertRaises(SystemExit) as caught:
            self._check(manage_bind="172.31.0.2")
        self.assertIn("CONTROL_MANAGE_BIND_FORBIDDEN", str(caught.exception))

    def test_the_forbidden_list_is_a_typo_away_from_nothing_and_says_so(self):
        # Fatal rather than tolerant: dropping any entry silently removes the guard.
        with mock.patch.object(cp, "_TOOL_BIND_FORBIDDEN",
                               "172.29.0.0/24,not-a-cidr"), \
                self.assertRaises(SystemExit) as caught:
            self._check(manage_bind="172.31.0.2")
        self.assertIn("CONTROL_TOOL_BIND_FORBIDDEN", str(caught.exception))

    def test_the_git_forbidden_list_is_a_typo_away_from_nothing_and_says_so(self):
        with mock.patch.object(cp, "_GIT_BIND_FORBIDDEN",
                               "172.29.0.0/24,not-a-cidr"), \
                self.assertRaises(SystemExit) as caught:
            self._check(manage_bind="172.31.0.2")
        self.assertIn("CONTROL_GIT_BIND_FORBIDDEN", str(caught.exception))

    def test_a_forbidden_entry_with_host_bits_is_refused(self):
        for name in ("MANAGE", "TOOL", "GIT"):
            with self.subTest(listener=name), \
                    mock.patch.object(cp, f"_{name}_BIND_FORBIDDEN",
                                      "172.29.0.0/24,172.28.0.1/24"):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn(f"CONTROL_{name}_BIND_FORBIDDEN entry '172.28.0.1/24' is "
                              f"not a CIDR", str(caught.exception))

    def test_an_empty_forbidden_list_is_refused(self):
        for name in ("MANAGE", "TOOL", "GIT"):
            for empty in ("", "   ", ", ,"):
                with self.subTest(listener=name, value=empty), \
                        mock.patch.object(cp, f"_{name}_BIND_FORBIDDEN", empty):
                    with self.assertRaises(SystemExit) as caught:
                        self._check(manage_bind="172.31.0.2")
                    self.assertIn(f"CONTROL_{name}_BIND_FORBIDDEN is empty",
                                  str(caught.exception))

    def test_a_hostname_bind_is_refused_and_not_resolved(self):
        # Resolving a name here would make the guard depend on DNS — the class of
        # check the relay guard exists because it cannot trust. Each of these can bind
        # ("0" as every interface), so letting one through would leave it unchecked.
        # The authorize listener is held to it too, though it has no forbidden list.
        for listener in ("manage", "tool", "git", "authorize"):
            for name in ("localhost", "control-plane", "0"):
                binds = {"manage_bind": "172.31.0.2", f"{listener}_bind": name}
                with self.subTest(listener=listener, bind=name):
                    with self.assertRaises(SystemExit) as caught:
                        self._check(**binds)
                    self.assertIn(f"CONTROL_{listener.upper()}_BIND={name!r} is not an "
                                  f"IP address", str(caught.exception))

    def test_the_authorize_bind_may_be_any_wildcard_or_an_address(self):
        for bind in ("0.0.0.0", "::", "*", "", "::0", "172.29.0.2", "fd00::2"):  # noqa: S104
            with self.subTest(bind=bind):
                self._check(manage_bind="172.31.0.2", authorize_bind=bind)

    def test_the_tool_listener_may_not_share_a_port_with_any_other(self):
        # Same port on different addresses is refused as well as the same socket:
        # with a wildcard in the mix — and the authorize listener is one — which app
        # answers depends on which bind is more specific for the address dialled,
        # which is not a property an operator reading a firewall rule can see.
        for port in (8090, 8091, 8093):
            with self.assertRaises(SystemExit, msg=str(port)):
                self._check(manage_bind="172.31.0.2", tool_port=port)

    def test_the_git_listener_may_not_share_a_port_with_any_other(self):
        for port in (8090, 8091, 8092):
            with self.assertRaises(SystemExit, msg=str(port)):
                self._check(manage_bind="172.31.0.2", git_port=port)

    def test_every_wildcard_spelling_is_refused(self):
        # Each reaches every interface, authorize-net included. Listing the
        # non-address spellings explicitly beats a substring test, which would also
        # reject a legitimate address that merely contains one of them; _is_wildcard
        # catches the unspecified address however it is spelled.
        for spelling in ("0.0.0.0", "::", "*", "", "::0", "0:0:0:0:0:0:0:0"):  # noqa: S104
            with self.assertRaises(SystemExit, msg=spelling) as caught:
                self._check(manage_bind=spelling)
            msg = str(caught.exception)
            self.assertIn("CONTROL_MANAGE_BIND", msg, spelling)
            self.assertIn("is a wildcard", msg, spelling)

    def test_the_two_listeners_may_not_be_the_same_socket(self):
        # Same address AND same port means one listener serving both apps' worth
        # of surface to whoever can reach it.
        with self.assertRaises(SystemExit):
            self._check(manage_bind="172.31.0.2", manage_port=9000,
                        authorize_bind="172.31.0.2", authorize_port=9000)

    def test_the_same_address_on_different_ports_is_fine(self):
        # This is a single-network deployment, not a wildcard: the split still
        # holds because the ports differ and only one is routed to the proxy.
        self._check(manage_bind="172.31.0.2", manage_port=8090,
                    authorize_bind="172.31.0.2", authorize_port=8091)

    def test_authorize_from_typo_is_refused(self):
        # Host bits set (172.29.0.2/24) is a typo too, not silently normalized.
        for bad in ("not-a-cidr", "172.29.0.0/24,not-a-cidr",
                    "172.29.0.0/33", "172.29.0.2/24"):
            with self.subTest(value=bad), \
                    mock.patch.object(cp, "_AUTHORIZE_FROM", bad):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn("CONTROL_AUTHORIZE_FROM", str(caught.exception))

    def test_authorize_from_empty_is_refused(self):
        for empty in ("", "   ", ", ,"):
            with self.subTest(value=empty), \
                    mock.patch.object(cp, "_AUTHORIZE_FROM", empty):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn("CONTROL_AUTHORIZE_FROM", str(caught.exception))
                self.assertIn("empty", str(caught.exception))

    def test_authorize_from_containing_another_listeners_bind_is_refused(self):
        # Catches 0.0.0.0/0, a widened /12, or naming any one-address listener's
        # subnet directly at runtime.
        cases = (
            ("0.0.0.0/0", "CONTROL_MANAGE_BIND"),
            ("172.16.0.0/12", "CONTROL_MANAGE_BIND"),
            ("172.31.0.0/24", "CONTROL_MANAGE_BIND"),
            ("172.27.0.0/24", "CONTROL_TOOL_BIND"),
            ("172.29.0.0/24,172.27.0.2/32", "CONTROL_TOOL_BIND"),
            ("172.23.0.0/24", "CONTROL_GIT_BIND"),
            ("172.29.0.0/24,172.23.0.2/32", "CONTROL_GIT_BIND"),
        )
        for value, expected_var in cases:
            with self.subTest(value=value), \
                    mock.patch.object(cp, "_AUTHORIZE_FROM", value):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                msg = str(caught.exception)
                self.assertIn("CONTROL_AUTHORIZE_FROM", msg)
                self.assertIn(expected_var, msg)

    def test_authorize_from_does_not_refuse_loopback_default_binds(self):
        # Only CONTROL_AUTHORIZE_FROM is checked against single-address binds, not
        # _LOOPBACK_NETS, so a bind left at its 127.0.0.1 default still fails as
        # today (the peer cannot connect) rather than here.
        self._check(manage_bind="127.0.0.1", tool_bind="172.27.0.2",
                    git_bind="172.23.0.2")
        self._check(manage_bind="172.31.0.2", tool_bind="127.0.0.1",
                    git_bind="172.23.0.2")
        self._check(manage_bind="172.31.0.2", tool_bind="172.27.0.2",
                    git_bind="127.0.0.1")


    def test_manage_from_typo_is_refused(self):
        # Host bits set (172.31.0.10/24) is a typo too, not silently widened.
        for bad in ("not-a-cidr", "172.31.0.10/32,not-a-cidr", "172.31.0.10/24"):
            with self.subTest(value=bad), mock.patch.object(cp, "_MANAGE_FROM", bad):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn("CONTROL_MANAGE_FROM entry", str(caught.exception))
                self.assertIn("is not a CIDR", str(caught.exception))
                self.assertIn("management peer guard", str(caught.exception))

    def test_manage_from_empty_is_refused(self):
        for empty in ("", "   ", ", ,"):
            with self.subTest(value=empty), \
                    mock.patch.object(cp, "_MANAGE_FROM", empty):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn("CONTROL_MANAGE_FROM is empty", str(caught.exception))

    def test_manage_from_overlapping_an_enforcers_network_is_refused(self):
        # Wider than an enforcer's network, equal to it, or one address inside it.
        for value in ("0.0.0.0/0", "172.16.0.0/12", "172.29.0.0/24", "172.29.0.5/32",
                      "172.27.0.3/32", "172.31.0.10/32,172.23.0.3/32"):
            with self.subTest(value=value), \
                    mock.patch.object(cp, "_MANAGE_FROM", value):
                with self.assertRaises(SystemExit) as caught:
                    self._check(manage_bind="172.31.0.2")
                self.assertIn("CONTROL_MANAGE_FROM", str(caught.exception))
                self.assertIn("overlaps", str(caught.exception))

    #: The enforcer listeners' lists, each with its default and the guard it names.
    ENFORCER_FROM: ClassVar = (
        ("_TOOL_FROM", "172.27.0.3/32", "tool peer guard"),
        ("_GIT_FROM", "172.23.0.3/32", "git peer guard"),
    )

    def test_the_shipped_enforcer_lists_are_accepted(self):
        for name, default, _guard in self.ENFORCER_FROM:
            self.assertEqual(getattr(cp, name), default)
        self._check(manage_bind="172.31.0.2")

    def test_an_enforcer_list_with_a_typo_is_refused(self):
        # Host bits set (172.27.0.3/24) is a typo too, not silently widened.
        for name, default, guard in self.ENFORCER_FROM:
            for bad in ("not-a-cidr", f"{default},not-a-cidr",
                        default.replace("/32", "/24")):
                with self.subTest(variable=name, value=bad), \
                        mock.patch.object(cp, name, bad):
                    with self.assertRaises(SystemExit) as caught:
                        self._check(manage_bind="172.31.0.2")
                    self.assertIn(f"CONTROL{name} entry", str(caught.exception))
                    self.assertIn("is not a CIDR", str(caught.exception))
                    self.assertIn(guard, str(caught.exception))

    def test_an_empty_enforcer_list_is_refused(self):
        for name, _default, guard in self.ENFORCER_FROM:
            for empty in ("", "   ", ", ,"):
                with self.subTest(variable=name, value=empty), \
                        mock.patch.object(cp, name, empty):
                    with self.assertRaises(SystemExit) as caught:
                        self._check(manage_bind="172.31.0.2")
                    self.assertIn(f"CONTROL{name} is empty", str(caught.exception))
                    self.assertIn(guard, str(caught.exception))

    def test_an_enforcer_list_overlapping_another_listeners_network_is_refused(self):
        # Wider than another control network, equal to one, or one address inside one.
        others = {
            "_TOOL_FROM": ("172.31.0.0/24", "172.31.0.10/32", "172.29.0.0/24",
                           "172.29.0.5/32", "172.23.0.0/24",
                           "172.27.0.3/32,172.23.0.3/32"),
            "_GIT_FROM": ("172.31.0.0/24", "172.31.0.10/32", "172.29.0.0/24",
                          "172.29.0.5/32", "172.27.0.0/24",
                          "172.23.0.3/32,172.27.0.3/32"),
        }
        for name, values in others.items():
            for value in ("0.0.0.0/0", "172.16.0.0/12", *values):
                with self.subTest(variable=name, value=value), \
                        mock.patch.object(cp, name, value):
                    with self.assertRaises(SystemExit) as caught:
                        self._check(manage_bind="172.31.0.2")
                    self.assertIn(f"CONTROL{name} entry", str(caught.exception))
                    self.assertIn("overlaps", str(caught.exception))


class ActorHeaderAgreementTests(unittest.TestCase):
    def test_actor_header_agrees_with_the_relay(self):
        """The backend reads ``ACTOR_HEADER`` as the relay's assertion about the
        browser; the relay (``control-plane-ui/app.py`` — a different image, no shared
        module) strips any client-supplied copy and re-adds it with the peer address. If
        the two names drift, provenance silently loses ``via-ui=`` AND the relay's
        spoof-strip stops covering the header the backend trusts, so a caller could
        self-report an actor the audit records as relay-asserted. Read the relay's
        SOURCE, the same arrangement as the fail-closed-marker test above."""
        ui_src = (ROOT / "control-plane-ui" / "app.py").read_text()
        m = re.search(r'^ACTOR_HEADER\s*=\s*"([^"]+)"', ui_src, re.MULTILINE)
        self.assertIsNotNone(m, "ACTOR_HEADER not found in control-plane-ui/app.py")
        self.assertEqual(m.group(1), cp.provenance.ACTOR_HEADER)


class BodyCapTests(unittest.TestCase):
    """The enforcer-facing listeners refuse an oversized body before FastAPI reads it.

    Each peer relays what the sandbox sent, and the request model materializes the
    whole body before any handler runs — so the cap has to sit in front of the app,
    as middleware, and decide from the header. These listeners require every POST to
    carry a numeric Content-Length and never chunk, so a POST without one is refused
    (411) rather than read to find out its size."""

    class _Request:
        def __init__(self, method="POST", headers=None, path="/"):
            self.method = method
            self._headers = {k.lower(): v for k, v in (headers or {}).items()}
            self.headers = types.SimpleNamespace(get=self._headers.get)
            self.url = types.SimpleNamespace(path=path)

    @staticmethod
    async def _reached(_request):
        return "REACHED-THE-APP"

    def _run(self, cap, paths=None, **kw):
        return asyncio.run(cp._body_cap(cap, paths)(self._Request(**kw), self._reached))

    def test_a_body_within_the_cap_reaches_the_app(self):
        self.assertEqual(self._run(100, headers={"content-length": "100"}),
                         "REACHED-THE-APP")

    def test_a_body_over_the_cap_is_refused_with_413(self):
        resp = self._run(100, headers={"content-length": "101"})
        self.assertEqual(resp.status_code, 413)
        self.assertIn("100-byte cap for this route", resp.body["detail"])

    def test_a_post_without_a_length_is_refused_with_411(self):
        for headers in ({}, {"content-length": "abc"}, {"content-length": "-1"}):
            with self.subTest(headers=headers):
                self.assertEqual(self._run(100, headers=headers).status_code, 411)

    def test_a_get_carries_no_body_and_passes(self):
        # The roster is fetched by GET, with no Content-Length at all.
        self.assertEqual(self._run(100, method="GET"), "REACHED-THE-APP")

    def test_the_caps_are_sized_to_their_peers(self):
        # An egress question is a host, a port and a URL; a git question is four
        # short strings; the tool bridge carries a tool call's complete arguments
        # behind the gateway's own megabyte cap; /tool/inventory carries a full
        # bounded roster across MAX_SERVERS.
        self.assertEqual(cp.AUTHORIZE_BODY_MAX, 64 * 1024)
        self.assertEqual(cp.GIT_BODY_MAX, 64 * 1024)
        self.assertEqual(cp.TOOL_BODY_MAX, 2 * 1024 * 1024)
        self.assertGreater(cp.TOOL_BODY_MAX, 1024 * 1024,
                           "the tool bridge must accept what the gateway lets through")
        self.assertEqual(cp.inventory.MAX_BODY_BYTES, 5 * 1024 * 1024)

    def test_every_enforcer_app_registers_body_cap_at_its_own_limit(self):
        # Load a fresh app module with distinct caps so swapping e.g.
        # AUTHORIZE_BODY_MAX and GIT_BODY_MAX (both 64 KiB by default) fails.
        env = {
            "CONTROL_AUTHORIZE_BODY_MAX": "111",
            "CONTROL_TOOL_BODY_MAX": "222",
            "CONTROL_GIT_BODY_MAX": "333",
        }
        name = "dockade_cp_body_cap_probe"
        spec = importlib.util.spec_from_file_location(
            name, ROOT / "control-plane" / "app.py")
        probe = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, env):
            sys.modules[name] = probe
            try:
                spec.loader.exec_module(probe)
            finally:
                sys.modules.pop(name, None)
        expected = (
            ("authorize_app", 111),
            ("tool_app", 222),
            ("git_app", 333),
        )
        for app_name, cap in expected:
            with self.subTest(app=app_name, cap=cap):
                recorded = getattr(probe, app_name).__dict__.get("middlewares", [])
                self.assertEqual(len(recorded), 1, recorded)
                kind, mw = recorded[0]
                self.assertEqual(kind, "http")
                self.assertEqual(
                    asyncio.run(mw(self._Request(headers={"content-length": str(cap)}),
                                   self._reached)),
                    "REACHED-THE-APP")
                self.assertEqual(
                    asyncio.run(mw(self._Request(headers={"content-length": str(cap + 1)}),
                                   self._reached)).status_code,
                    413)
                self.assertEqual(
                    asyncio.run(mw(self._Request(), self._reached)).status_code,
                    411)
        # /tool/inventory on tool_app takes inventory.MAX_BODY_BYTES; other paths
        # (and /tool/inventory/ with a trailing slash) stay capped at TOOL_BODY_MAX.
        [(_kind, tool_mw)] = probe.tool_app.__dict__["middlewares"]
        inv_cap = probe.inventory.MAX_BODY_BYTES
        self.assertEqual(
            asyncio.run(tool_mw(
                self._Request(path="/tool/inventory",
                              headers={"content-length": str(inv_cap)}),
                self._reached)),
            "REACHED-THE-APP")
        inv_over = asyncio.run(tool_mw(
            self._Request(path="/tool/inventory",
                          headers={"content-length": str(inv_cap + 1)}),
            self._reached))
        self.assertEqual(inv_over.status_code, 413)
        self.assertIn(f"{inv_cap}-byte cap for this route", inv_over.body["detail"])
        for other_path in ("/tool/authorize", "/tool/inventory/"):
            with self.subTest(path=other_path):
                over = asyncio.run(tool_mw(
                    self._Request(path=other_path,
                                  headers={"content-length": "223"}),
                    self._reached))
                self.assertEqual(over.status_code, 413)
                self.assertIn("222-byte cap for this route", over.body["detail"])
        self.assertEqual(probe.app.__dict__.get("middlewares", []), [])


class AuthorizeOnlyFromTests(unittest.TestCase):
    """``OnlyFrom`` wraps ``authorize_app`` outside FastAPI, refusing every peer
    outside authorize-net and loopback before any handler or middleware runs."""

    def _call(self, scope: dict) -> tuple[list[dict], list[dict]]:
        seen, sent = [], []

        async def inner(s, receive, send):
            seen.append(s)

        async def send(message):
            sent.append(message)

        admitted = (*cp._authorize_from_nets(), *cp._LOOPBACK_NETS)
        wrapped = cp.OnlyFrom(inner, admitted, cp._OFF_NETWORK)
        asyncio.run(wrapped(scope, None, send))
        return seen, sent

    def test_outside_peers_get_static_403_and_inner_app_never_runs(self):
        clients = (
            ("172.27.0.3", 40000),        # tool-authorize-net
            ("172.27.0.5", 40000),        # tool-authorize-net
            ("172.23.0.3", 40000),        # git-authorize-net
            ("172.31.0.10", 40000),       # control-net
            ("10.0.0.5", 40000),          # unrelated
            ("::ffff:172.27.0.5", 40000),  # IPv4-mapped tool-authorize-net
            ("::ffff:172.23.0.3", 40000),  # IPv4-mapped git-authorize-net
            ("not-an-ip", 40000),
            (),
            None,
        )
        expected_body = {
            "ok": False,
            "detail": "this listener answers authorize-net and loopback only",
        }
        for path in ("/authorize", "/healthz"):
            for client in clients:
                scope = {
                    "type": "http",
                    "path": path,
                    "query_string": b"client=probe-sentinel",
                    "client": client,
                }
                with self.subTest(path=path, client=client):
                    seen, sent = self._call(scope)
                    self.assertEqual(seen, [])
                    self.assertEqual(len(sent), 2)
                    self.assertEqual(sent[0]["type"], "http.response.start")
                    self.assertEqual(sent[0]["status"], 403)
                    self.assertEqual(sent[0]["headers"],
                                     [(b"content-type", b"application/json")])
                    self.assertEqual(sent[1]["type"], "http.response.body")
                    self.assertEqual(json.loads(sent[1]["body"]), expected_body)
            # Missing client key altogether.
            scope = {"type": "http", "path": path,
                     "query_string": b"client=probe-sentinel"}
            with self.subTest(path=path, client="<absent>"):
                seen, sent = self._call(scope)
                self.assertEqual(seen, [])
                self.assertEqual(sent[0]["status"], 403)
                self.assertEqual(json.loads(sent[1]["body"]), expected_body)

    def test_admitted_peers_reach_the_inner_app(self):
        clients = (
            ("172.29.0.10", 40000),        # authorize-net
            ("127.0.0.1", 40000),          # IPv4 loopback
            ("::1", 40000),                # IPv6 loopback
            ("::ffff:172.29.0.3", 40000),  # IPv4-mapped authorize-net
            ("::ffff:127.0.0.1", 40000),   # IPv4-mapped loopback
        )
        for path in ("/authorize", "/healthz"):
            for client in clients:
                scope = {"type": "http", "path": path, "client": client}
                with self.subTest(path=path, client=client):
                    self.assertEqual(self._call(scope), ([scope], []))

    def test_lifespan_scope_passes_without_client(self):
        scope = {"type": "lifespan"}
        self.assertEqual(self._call(scope), ([scope], []))

    def test_outside_websocket_is_closed_before_handshake(self):
        for client in (("172.27.0.3", 1), ("::ffff:172.27.0.5", 1), None):
            with self.subTest(client=client):
                seen, sent = self._call({"type": "websocket", "client": client})
                self.assertEqual((seen, sent), ([], [{"type": "websocket.close"}]))

    def test_admitted_websocket_reaches_the_inner_app(self):
        scope = {"type": "websocket", "client": ("172.29.0.10", 1)}
        self.assertEqual(self._call(scope), ([scope], []))


class ManagementOnlyFromTests(unittest.TestCase):
    """``OnlyFrom`` as ``main`` builds it for the management listener: control-plane-ui's
    address and the listener's own reach the app that grants, and no other peer does."""

    BODY: ClassVar = {
        "ok": False,
        "detail": "the management listener answers control-plane-ui and its own "
                  "address only",
    }

    def _call(self, scope: dict,
              manage_bind: str = "172.31.0.2") -> tuple[list[dict], list[dict]]:
        seen, sent = [], []

        async def inner(s, receive, send):
            seen.append(s)

        async def send(message):
            sent.append(message)

        with mock.patch.object(cp, "MANAGE_BIND", manage_bind):
            admitted = cp._manage_admitted()
        wrapped = cp.OnlyFrom(inner, admitted, cp._OFF_MANAGEMENT)
        asyncio.run(wrapped(scope, None, send))
        return seen, sent

    def test_the_relay_and_the_listeners_own_address_reach_the_app(self):
        for host in ("172.31.0.10", "::ffff:172.31.0.10", "172.31.0.2"):
            scope = {"type": "http", "path": "/approvals", "client": (host, 40000)}
            with self.subTest(host=host):
                self.assertEqual(self._call(scope), ([scope], []))

    def test_every_other_peer_gets_the_static_403_and_the_app_never_runs(self):
        clients = (
            ("172.31.0.1", 40000),   # the host's address on control-net, if it has one
            ("172.31.0.3", 40000),   # a later control-net tenant
            ("172.29.0.3", 40000),   # authorize-net
            ("172.27.0.3", 40000),   # tool-authorize-net
            ("172.23.0.3", 40000),   # git-authorize-net
            ("127.0.0.1", 40000),
            ("::1", 40000),
            None,
        )
        for client in clients:
            with self.subTest(client=client):
                seen, sent = self._call({"type": "http", "path": "/approvals",
                                         "query_string": b"q=probe-sentinel",
                                         "client": client})
                self.assertEqual(seen, [])
                self.assertEqual(sent[0], {
                    "type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json")]})
                self.assertEqual(len(sent), 2)
                self.assertEqual(sent[1]["type"], "http.response.body")
                self.assertEqual(json.loads(sent[1]["body"]), self.BODY)

    def test_an_outside_websocket_is_closed_before_handshake(self):
        self.assertEqual(self._call({"type": "websocket", "client": ("172.31.0.1", 1)}),
                         ([], [{"type": "websocket.close"}]))

    def test_the_listeners_own_address_is_admitted_as_one_address(self):
        relay = ipaddress.ip_network("172.31.0.10/32")
        cases = (
            ("172.31.0.2", (relay, ipaddress.ip_network("172.31.0.2/32"))),
            ("fd00::2", (relay, ipaddress.ip_network("fd00::2/128"))),
        )
        for bind, expected in cases:
            with self.subTest(bind=bind), mock.patch.object(cp, "MANAGE_BIND", bind):
                self.assertEqual(cp._manage_admitted(), expected)

    def test_a_name_for_the_listeners_own_address_is_refused(self):
        with mock.patch.object(cp, "MANAGE_BIND", "control-plane"), \
                self.assertRaises(SystemExit) as caught:
            cp._manage_admitted()
        self.assertIn("CONTROL_MANAGE_BIND='control-plane' is not an IP address",
                      str(caught.exception))


class EnforcerOnlyFromTests(unittest.TestCase):
    """``OnlyFrom`` as ``main`` serves the tool and git listeners: each enforcer's own
    address reaches its app, and no other peer does."""

    LISTENERS: ClassVar = (
        ("tool", "TOOL_PORT", "172.27.0.3", {
            "ok": False, "detail": "the tool listener answers the MCP gateway only"}),
        ("git", "GIT_PORT", "172.23.0.3", {
            "ok": False, "detail": "the git listener answers the git service only"}),
    )

    @classmethod
    def setUpClass(cls):
        # The wrappers main builds, not copies made here.
        configs, _, _ = AuthorizeMainWiringTests()._run()
        cls.served = {c.port: c.app for c in configs}

    def _call(self, port: str, scope: dict) -> tuple[list[dict], list[dict]]:
        seen, sent = [], []

        async def inner(s, receive, send):
            seen.append(s)

        async def send(message):
            sent.append(message)

        with mock.patch.object(self.served[getattr(cp, port)], "app", inner):
            asyncio.run(self.served[getattr(cp, port)](scope, None, send))
        return seen, sent

    def test_the_enforcer_reaches_its_app(self):
        for name, port, enforcer, _body in self.LISTENERS:
            for host in (enforcer, f"::ffff:{enforcer}"):
                for kind in ("http", "websocket"):
                    scope = {"type": kind, "path": "/healthz", "client": (host, 40000)}
                    with self.subTest(listener=name, host=host, type=kind):
                        self.assertEqual(self._call(port, scope), ([scope], []))

    def test_every_other_peer_gets_the_static_403_and_the_app_never_runs(self):
        for name, port, enforcer, body in self.LISTENERS:
            net = enforcer.rsplit(".", 1)[0]
            clients = (
                (f"{net}.1", 40000),   # the host's address on the bridge, if it has one
                (f"{net}.2", 40000),   # the listener's own
                (f"{net}.4", 40000),   # a later tenant
                (f"::ffff:{net}.1", 40000),
                *((host, 40000) for host in ("172.31.0.10", "172.29.0.3", "172.27.0.3",
                                             "172.23.0.3") if host != enforcer),
                ("127.0.0.1", 40000),
                ("::1", 40000),
                None,
            )
            for client in clients:
                with self.subTest(listener=name, client=client):
                    seen, sent = self._call(port, {
                        "type": "http", "path": "/healthz",
                        "query_string": b"q=probe-sentinel", "client": client})
                    self.assertEqual(seen, [])
                    self.assertEqual(sent[0], {
                        "type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"application/json")]})
                    self.assertEqual(len(sent), 2)
                    self.assertEqual(sent[1]["type"], "http.response.body")
                    self.assertEqual(json.loads(sent[1]["body"]), body)

    def test_an_outside_websocket_is_closed_before_handshake(self):
        for name, port, enforcer, _body in self.LISTENERS:
            host = enforcer.rsplit(".", 1)[0] + ".1"
            with self.subTest(listener=name):
                self.assertEqual(
                    self._call(port, {"type": "websocket", "client": (host, 1)}),
                    ([], [{"type": "websocket.close"}]))


class MainSupervisesIngestTests(unittest.TestCase):
    """``app.main`` starts the drain supervisor before serving and stops it however
    serving ends, and starts none when ingest is disabled. uvicorn is a stub: only the
    order of the calls is under test."""

    def run_main(self, serve, interval=2.0):
        events = []

        class Supervisor:
            def start(self):
                events.append("start")

            def stop(self):
                events.append("stop")

        class Server:
            def __init__(self, config):
                pass

            async def serve(self):
                events.append("serve")
                await serve()

        uvicorn = types.ModuleType("uvicorn")
        uvicorn.Server = Server
        uvicorn.Config = lambda *args, **kwargs: None
        with mock.patch.dict(sys.modules, {"uvicorn": uvicorn}), \
                mock.patch.object(cp, "_assert_listeners_separated"), \
                mock.patch.object(cp, "_bootstrap"), \
                mock.patch.object(cp.ingest, "_DrainSupervisor", Supervisor), \
                mock.patch.object(cp.ingest, "DRAIN_INTERVAL", interval), \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                asyncio.run(cp.main())
            finally:
                self.events = events

    async def _returns(self):
        return None

    async def _raises(self):
        raise OSError("address in use")

    def test_the_supervisor_runs_while_the_listeners_serve(self):
        self.run_main(self._returns)
        self.assertEqual(self.events,
                         ["start", "serve", "serve", "serve", "serve", "stop"])

    def test_the_supervisor_is_stopped_when_serving_fails(self):
        with self.assertRaises(OSError):
            self.run_main(self._raises)
        self.assertEqual(self.events[0], "start")
        self.assertEqual(self.events[-1], "stop")
        self.assertEqual(self.events.count("stop"), 1)

    def test_a_disabled_ingest_starts_no_supervisor(self):
        self.run_main(self._returns, interval=0)
        self.assertEqual(self.events, ["serve", "serve", "serve", "serve"])


class AuthorizeMainWiringTests(unittest.TestCase):
    """``app.main`` wraps every listener's app in ``OnlyFrom`` with
    ``proxy_headers=False`` and names the admitted networks in its boot line, and
    refuses a bad ``CONTROL_*_FROM`` list before bootstrapping or binding any
    listener."""

    def _run(self, **patches):
        configs = []

        class Config:
            def __init__(self, app, host, port, **kwargs):
                self.app, self.host, self.port, self.kwargs = app, host, port, kwargs

        class Server:
            def __init__(self, config):
                self.config = config

            async def serve(self):
                configs.append(self.config)

        uvicorn = types.ModuleType("uvicorn")
        uvicorn.Config = Config
        uvicorn.Server = Server
        bootstrapped = []
        out = io.StringIO()
        defaults = {
            "MANAGE_BIND": "172.31.0.2",
            "TOOL_BIND": "172.27.0.2",
            "GIT_BIND": "172.23.0.2",
            **patches,
        }
        with mock.patch.dict(sys.modules, {"uvicorn": uvicorn}), \
                mock.patch.multiple(cp, **defaults), \
                mock.patch.object(cp, "_bootstrap",
                                  side_effect=lambda: bootstrapped.append(True)), \
                mock.patch.object(cp.ingest, "DRAIN_INTERVAL", 0), \
                contextlib.redirect_stdout(out):
            asyncio.run(cp.main())
        return configs, bootstrapped, out.getvalue()

    def test_authorize_listener_is_wrapped_in_only_from_without_proxy_headers(self):
        configs, bootstrapped, output = self._run()
        self.assertEqual(bootstrapped, [True])
        self.assertEqual(len(configs), 4)
        by_port = {c.port: c for c in configs}
        self.assertEqual(
            set(by_port),
            {cp.AUTHORIZE_PORT, cp.TOOL_PORT, cp.GIT_PORT, cp.MANAGE_PORT})
        auth = by_port[cp.AUTHORIZE_PORT]
        self.assertEqual(auth.host, cp.AUTHORIZE_BIND)
        self.assertIs(auth.kwargs.get("proxy_headers"), False)
        self.assertIsInstance(auth.app, cp.OnlyFrom)
        self.assertIs(auth.app.app, cp.authorize_app)
        expected = (*cp._authorize_from_nets(), *cp._LOOPBACK_NETS)
        self.assertEqual(auth.app.networks, expected)
        self.assertEqual(auth.app.refusal, cp._OFF_NETWORK)
        # Boot line names the admitted networks.
        for net in ("172.29.0.0/24", "127.0.0.0/8", "::1/128"):
            self.assertIn(net, output)

    def test_enforcer_listeners_are_wrapped_in_only_from_without_proxy_headers(self):
        configs, _, output = self._run()
        by_port = {c.port: c for c in configs}
        cases = (
            (cp.TOOL_PORT, "172.27.0.2", cp.tool_app, "172.27.0.3/32", cp._OFF_TOOL),
            (cp.GIT_PORT, "172.23.0.2", cp.git_app, "172.23.0.3/32", cp._OFF_GIT),
        )
        for port, host, inner, admitted, refusal in cases:
            with self.subTest(host=host):
                served = by_port[port]
                self.assertEqual(served.host, host)
                self.assertIs(served.kwargs.get("proxy_headers"), False)
                self.assertIsInstance(served.app, cp.OnlyFrom)
                self.assertIs(served.app.app, inner)
                self.assertEqual(served.app.networks, (ipaddress.ip_network(admitted),))
                self.assertEqual(served.app.refusal, refusal)
        self.assertIn("tool on 172.27.0.2:8092 (from 172.27.0.3/32), "
                      "git on 172.23.0.2:8093 (from 172.23.0.3/32), ", output)

    def test_management_listener_is_wrapped_in_only_from_without_proxy_headers(self):
        configs, _, output = self._run()
        manage = {c.port: c for c in configs}[cp.MANAGE_PORT]
        self.assertEqual(manage.host, "172.31.0.2")
        self.assertIs(manage.kwargs.get("proxy_headers"), False)
        self.assertIsInstance(manage.app, cp.OnlyFrom)
        self.assertIs(manage.app.app, cp.app)
        self.assertEqual(manage.app.networks,
                         (*cp._manage_from_nets(), ipaddress.ip_network("172.31.0.2/32")))
        self.assertEqual(manage.app.refusal, cp._OFF_MANAGEMENT)
        self.assertIn("management on 172.31.0.2:8090 "
                      "(from 172.31.0.10/32, 172.31.0.2/32)", output)

    def test_a_bad_peer_list_fails_before_bootstrap_or_serving(self):
        for name in ("_AUTHORIZE_FROM", "_MANAGE_FROM", "_TOOL_FROM", "_GIT_FROM"):
            with self.subTest(variable=name):
                self._refuses(name)

    def _refuses(self, name):
        configs = []
        bootstrapped = []

        class Config:
            def __init__(self, app, host, port, **kwargs):
                configs.append((app, host, port, kwargs))

        class Server:
            def __init__(self, config):
                self.config = config

            async def serve(self):
                raise AssertionError("should not serve")

        uvicorn = types.ModuleType("uvicorn")
        uvicorn.Config = Config
        uvicorn.Server = Server
        with mock.patch.dict(sys.modules, {"uvicorn": uvicorn}), \
                mock.patch.multiple(cp, MANAGE_BIND="172.31.0.2",
                                    TOOL_BIND="172.27.0.2",
                                    GIT_BIND="172.23.0.2",
                                    **{name: "0.0.0.0/0"}), \
                mock.patch.object(cp, "_bootstrap",
                                  side_effect=lambda: bootstrapped.append(True)), \
                mock.patch.object(cp.ingest, "DRAIN_INTERVAL", 0), \
                contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            asyncio.run(cp.main())
        self.assertIn(f"CONTROL{name}", str(caught.exception))
        self.assertEqual(bootstrapped, [])
        self.assertEqual(configs, [])


class OwnStoreTests(unittest.TestCase):
    """While this module's tests run, the store is this module's own, in the suite as
    when run alone (tests/test_control_plane_store_isolation.py runs it beside the others)."""

    def test_the_store_is_this_modules_own(self):
        self.assertEqual(cp.store.DB_PATH, _DB)
        self.assertEqual(cp.store.SEED_PATH, _SEED)



# ── the repo surface ─────────────────────────────────────────────────────────

REPO = "github.com/acme/widgets"
OTHER_IP = "172.30.0.131"


def _set_repo_rules(rules):
    """(pattern, action) or (pattern, action, client_class) repo rules, replacing all."""
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM repo_rules")
        conn.executemany(
            "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?, 'test', 0, ?)",
            [r if len(r) == 3 else (*r, CLASS) for r in rules])
        conn.commit()


def _set_repo_lease(repo=REPO, seconds=600.0, client_class=CLASS, card="lease-card"):
    with cp.store._connect() as conn:
        lease_id = conn.execute(
            "INSERT INTO repo_leases(repo, client_class, approval_id, created_at, "
            "expires_at, granted_by) VALUES (?,?,?,?,?, 'test')",
            (repo, client_class, card, time.time(), time.time() + seconds)).lastrowid
        conn.commit()
    return lease_id


def _repo_cards():
    return [c for c in cp.holds._pending_payload()["holds"] if c["kind"] == "repo"]


def _repo_hold(approval_id="repo-1", repo=REPO, client=CLASS_IP, client_class=CLASS):
    """A pending repo card with no blocked fetch behind it, as ``_hold`` builds an
    egress one: the durable row and the slot ``resolve`` looks for, through the real
    ``_reserve_hold``."""
    with cp.store._connect() as conn:
        conn.execute(
            "INSERT INTO repo_approvals(id, ts, repo, client, client_class, status) "
            "VALUES (?,?,?,?,?, 'pending')",
            (approval_id, time.time(), repo, client, client_class))
        conn.commit()
    cp.holds._reserve_hold(approval_id, threading.Event(), client, repo, kind="repo")
    return approval_id


def _repo_rows(table):
    with cp.store._connect() as conn:
        return [dict(r) for r in conn.execute(f"SELECT * FROM {table} ORDER BY id")]  # noqa: S608


def _repo_card_status(approval_id):
    with cp.store._connect() as conn:
        return dict(conn.execute(
            "SELECT status, mode, pattern, resolved_by FROM repo_approvals WHERE id=?",
            (approval_id,)).fetchone())


_HELD_SHA = "ab" * 32


def _read_only(*tools, server="mcp-github"):
    """The gateway's report that ``server`` flags ``tools`` readOnlyHint, as
    ``inventory.record`` takes it, with one more tool that carries no hint."""
    cp.inventory.record({"servers": {server: {"tools": [
        *({"name": tool, "annotations": {"readOnlyHint": True}} for tool in tools),
        {"name": "create_issue", "annotations": {}}]}}})


def _run_first_rule(tool="get_message", run_first=True, action="ask"):
    return cp.api_mcp.create_mcp_rule(
        cp.api_mcp.ToolRuleCreateRequest(server="mcp-github", tool=tool, action=action,
                                         run_first=run_first),
        _FakeRequest())


def _report(token, client=CLASS_IP, **body):
    """The gateway's report of a held result, a whole one unless ``body`` says
    otherwise."""
    fields = {"held": True, "view": "From: acme", "cut": False, "size": 321,
              "sha256": _HELD_SHA, **body}
    return cp.api_tool.tool_result(
        token, cp.api_tool.ToolResultRequest(client=client, **fields))


def _ask_row(approval_id):
    with cp.store._connect() as conn:
        return dict(conn.execute(
            "SELECT status, result_view, result_view_cut, result_bytes, result_sha256 "
            "FROM tool_approvals WHERE id=?", (approval_id,)).fetchone())


class RunFirstDecisionTests(_ToolBridgeTestCase):
    """Run then ask at ``/tool/authorize``: the `run_first` answer, and only where the
    operator's flag and the server's readOnlyHint both say so, read at the call."""

    def setUp(self):
        super().setUp()
        _read_only("get_message")
        owed = mock.patch.object(cp.ingest, "_expect_line")
        self.owed = owed.start()
        self.addCleanup(owed.stop)

    def test_a_flagged_read_only_ask_runs_first(self):
        _run_first_rule()
        answer = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual(answer["decision"], "run_first")
        self.assertTrue(answer["run_first"])
        self.assertFalse(answer["joined"])
        self.assertRegex(answer["resume_token"], r"^[0-9a-f]{32}$")
        self.assertEqual(_ask_row(_ask_id(answer))["status"], "preparing")
        # The gateway writes how the call it makes now ended.
        self.owed.assert_called_once_with(cp.ingest.TOOL_STREAM.name)

    def test_without_the_flag_it_is_a_plain_ask(self):
        _run_first_rule(run_first=False)
        answer = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual((answer["decision"], answer["run_first"]), ("ask", False))
        self.assertEqual(_ask_row(_ask_id(answer))["status"], "pending")
        self.owed.assert_not_called()

    def test_without_the_hint_it_is_a_plain_ask_and_the_row_says_why(self):
        _run_first_rule(tool="create_issue")
        with mock.patch.object(cp.store, "_audit") as audit:
            answer = _tool_call(tool="create_issue", args={"id": "1a"})
        self.assertEqual((answer["decision"], answer["run_first"]), ("ask", False))
        self.assertIn("; run first is set, but mcp-github does not flag create_issue "
                      "readOnlyHint, so it is a plain ask — nothing is blocked",
                      audit.call_args.kwargs["reason"])
        self.owed.assert_not_called()

    def test_the_hint_is_read_at_the_call_not_when_the_flag_was_set(self):
        _run_first_rule()
        self.assertEqual(_tool_call(tool="get_message", args={"n": 1})["decision"],
                         "run_first")
        # The server drops the hint after the operator set the flag.
        cp.inventory.record({"servers": {"mcp-github": {"tools": [
            {"name": "get_message", "annotations": {}}]}}})
        self.assertEqual(_tool_call(tool="get_message", args={"n": 2})["decision"],
                         "ask")
        # And an inventory this process has not been told yet, as after a restart.
        cp.inventory._SEEN.clear()
        self.assertEqual(_tool_call(tool="get_message", args={"n": 3})["decision"],
                         "ask")

    def test_the_flag_is_read_only_as_exactly_one(self):
        _run_first_rule(run_first=False)
        for value in (2, -1, "on", 1.5):
            with self.subTest(value=value):
                with cp.store._connect() as conn:
                    conn.execute("UPDATE tool_rules SET run_first=?", (value,))
                    conn.commit()
                self.assertFalse(cp.policy._run_first_rule("mcp-github", "get_message"))
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_rules SET run_first=1")
            conn.commit()
        self.assertTrue(cp.policy._run_first_rule("mcp-github", "get_message"))

    def test_under_allow_or_deny_the_flag_changes_nothing(self):
        # No write sets it there; a hand edit can, and it is not read.
        for action in ("allow", "deny"):
            with self.subTest(action=action):
                _clear_all()
                _register()
                _enable()
                _read_only("get_message")
                _tool_rule("get_message", action)
                with cp.store._connect() as conn:
                    conn.execute("UPDATE tool_rules SET run_first=1")
                    conn.commit()
                answer = _tool_call(tool="get_message", args={"id": "1a"})
                self.assertEqual(answer["decision"], action)
                self.assertNotIn("run_first", answer)
                self.assertFalse(cp.policy._run_first_rule("mcp-github", "get_message"))

    def test_an_answering_pin_still_makes_a_plain_allow(self):
        _run_first_rule()
        first = _tool_call(tool="get_message", args={"id": "1a"})
        approval_id = _ask_id(first)
        _report(first["resume_token"], view="x")
        self.assertEqual(_resolve(approval_id, "allow_pinned", pins=["id"]).status_code,
                         200)
        answer = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual(answer["decision"], "allow")

    def test_an_identical_call_joins_runs_nothing_and_owes_no_line(self):
        _run_first_rule()
        first = _tool_call(tool="get_message", args={"id": "1a"})
        self.owed.reset_mock()
        joined = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual((joined["decision"], joined["joined"], joined["run_first"]),
                         ("ask", True, True))
        self.assertEqual(joined["resume_token"], first["resume_token"])
        self.owed.assert_not_called()
        # Still so once the card is up.
        _report(first["resume_token"])
        again = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual((again["decision"], again["joined"], again["run_first"]),
                         ("ask", True, True))
        self.owed.assert_not_called()

    def test_a_plain_ask_joined_after_the_flag_is_set_stays_plain(self):
        _run_first_rule(run_first=False)
        first = _tool_call(tool="get_message", args={"id": "1a"})
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        _edit_run_first(rule_id, True)
        joined = _tool_call(tool="get_message", args={"id": "1a"})
        self.assertEqual((joined["decision"], joined["joined"], joined["run_first"]),
                         ("ask", True, False))
        self.assertEqual(joined["resume_token"], first["resume_token"])


def _edit_run_first(rule_id, run_first, action="ask"):
    with cp.store._connect() as conn:
        row = conn.execute("SELECT server, tool, action FROM tool_rules WHERE id=?",
                           (rule_id,)).fetchone()
    return cp.api_mcp.edit_mcp_rule(
        rule_id, cp.api_mcp.ToolRuleEditRequest(
            action=action, run_first=run_first, expected_server=row["server"],
            expected_tool=row["tool"], expected_action=row["action"]),
        _FakeRequest())


class _RunFirstCase(_ToolBridgeTestCase):
    """A tool set to run first, read-only by its server's word, with one call to it
    `preparing`: ``self.token`` and ``self.ask``."""

    audits = True

    def setUp(self):
        super().setUp()
        _read_only("get_message")
        _run_first_rule()
        answer = _tool_call(tool="get_message", args={"id": "1a"})
        self.token, self.ask = answer["resume_token"], _ask_id(answer)

    def rows(self, stage=None):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, reason, result_bytes, result_sha256 FROM audit "
                "WHERE approval_id=? AND (? IS NULL OR stage=?) ORDER BY id",
                (self.ask, stage, stage))]


class PreparingAskTests(_RunFirstCase):
    """A `preparing` ask: raised, its call being made, its card not yet up."""

    def test_its_hold_row_precedes_everything_and_says_it_runs_first(self):
        rows = self.rows()
        self.assertEqual([(r["kind"], r["stage"]) for r in rows], [("hold", "tool-call")])
        self.assertTrue(rows[0]["reason"].endswith(
            " — the call runs first: the gateway makes it now and holds its result "
            "for the card, which appears once the result is reported, and releases "
            "it to the agent only on approval"))

    def test_it_is_in_no_listing(self):
        self.assertEqual(cp.holds._list_tool_asks(), [])
        self.assertEqual(cp.holds._pending_payload()["holds"], [])

    def test_it_cannot_be_resolved(self):
        for action in ("allow", "deny"):
            with self.subTest(action=action):
                response = _resolve(self.ask, action)
                self.assertEqual(response.status_code, 409)
                self.assertEqual(response.body["status"], "preparing")
        response = _resolve(self.ask, "allow_pinned", pins=["id"])
        self.assertEqual(response.status_code, 409)
        self.assertEqual(_ask_row(self.ask)["status"], "preparing")

    def test_it_counts_against_the_caps(self):
        with mock.patch.object(cp.holds, "MAX_TOOL_PENDING_PER_CLIENT", 1):
            answer = _tool_call(tool="get_message", args={"id": "other"})
        self.assertEqual(answer["decision"], "deny")
        self.assertEqual(answer["refusal"], "busy")
        self.assertEqual(answer["cap"], "client")
        self.assertIn("tool ask capacity exceeded", answer["reason"])

    def test_a_claim_answers_pending_marked_run_first(self):
        body = _claim_with(self.token).body
        self.assertEqual(body, {"ok": False, "detail": "not claimable (pending)",
                                "status": "pending", "lapsed": False, "spent": False,
                                "terminal": False, "run_first": True})

    def test_it_expires_after_its_own_bound(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts=? WHERE id=?",
                         (time.time() - cp.holds.TOOL_PREPARE_TIMEOUT - 3600, self.ask))
            conn.commit()
        self.assertEqual(cp.holds._expire_tool_asks(), 1)
        self.assertEqual(_ask_row(self.ask)["status"], "expired")
        self.assertEqual(self.rows("tool-ask")[-1]["reason"],
                         "the call to get_message on mcp-github was to run first, and "
                         "the gateway reported no held result within 2m00s; no card was "
                         "raised, and nothing will be released")
        self.assertEqual(_report(self.token).status_code, 409)

    def test_it_does_not_expire_inside_its_bound(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts=? WHERE id=?",
                         (time.time() - cp.holds.TOOL_PREPARE_TIMEOUT + 5, self.ask))
            conn.commit()
        self.assertEqual(cp.holds._expire_tool_asks(), 0)
        self.assertEqual(_ask_row(self.ask)["status"], "preparing")

    def test_withdrawal_closes_it_and_refuses_the_report(self):
        body = _withdraw_with(self.token).body
        self.assertEqual((body["ok"], body["was"], body["run_first"]),
                         (True, "preparing", True))
        self.assertEqual(_ask_row(self.ask)["status"], "withdrawn")
        response = _report(self.token)
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.body["status"], "withdrawn")
        self.assertIsNone(_ask_row(self.ask)["result_sha256"])

    def test_a_result_reported_after_the_read_is_what_was_withdrawn(self):
        # The report lands between the route's read of the ask and its write: the row
        # retired is the pending one, holding a result.
        with _after_the_ask_is_read(lambda: _report(self.token)) as answers:
            body = _withdraw_with(self.token).body
        self.assertEqual([a.status_code for a in answers], [200])
        self.assertEqual((body["ok"], body["was"], body["run_first"]),
                         (True, "pending", True))
        [row] = self.rows("tool-withdraw")
        self.assertEqual((row["result_bytes"], row["result_sha256"]), (321, _HELD_SHA))
        self.assertEqual(row["reason"],
                         f"tool ask {self.ask} withdrawn by the agent while pending; "
                         f"the result of the call to get_message on mcp-github it ran "
                         f"first will not be released")

    @contextlib.contextmanager
    def _reported_before(self, name):
        """Report the held result once, just before ``holds.<name>`` writes."""
        answers = []
        real = getattr(cp.holds, name)

        def report_then_write(*args, **kwargs):
            if not answers:
                answers.append(_report(self.token))
            return real(*args, **kwargs)
        with mock.patch.object(cp.holds, name, report_then_write):
            yield answers

    def test_a_result_reported_before_the_answer_is_audited(self):
        # The report lands after the route's reads and just before the write that
        # answers the ask: the audit row carries the reported size, hash and wording.
        cases = [
            ("allow", {}, "_resolve_tool_ask", "allow", "allowed",
             "tool ask allowed; get_message on mcp-github — the call ran first, "
             "and its held result is released only if the agent returns for it"),
            ("deny", {}, "_resolve_tool_ask", "deny", "denied",
             "tool ask denied; get_message on mcp-github ran first, and its held "
             "result is discarded"),
            ("allow_pinned", {"pins": ["id"]}, "_resolve_tool_ask_pinned", "allow",
             "allowed",
             "tool ask allowed and pinned on id (pin {pin_id}); get_message on "
             "mcp-github — the call ran first, and its held result is released only "
             "if the agent returns for it"),
        ]
        for action, extra, write, kind, status, reason in cases:
            with self.subTest(action=action):
                _clear_all()
                self.setUp()
                with self._reported_before(write) as answers:
                    response = _resolve(self.ask, action, **extra)
                self.assertEqual([a.status_code for a in answers], [200])
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.body["status"], status)
                [row] = self.rows("tool-ask")
                expected = (reason.format(pin_id=response.body["pin"]["id"])
                            if action == "allow_pinned" else reason)
                self.assertEqual((row["kind"], row["result_bytes"],
                                  row["result_sha256"], row["reason"]),
                                 (kind, 321, _HELD_SHA, expected))

    def test_a_claim_under_a_rule_that_now_denies_retires_it(self):
        _edit_run_first(cp.api_mcp.api_mcp_rules()[0]["id"], False, action="deny")
        body = _claim_with(self.token).body
        self.assertEqual((body["status"], body["terminal"], body["by_policy"],
                          body["run_first"]), ("expired", True, True, True))
        self.assertEqual(_ask_row(self.ask)["status"], "expired")


class HeldResultReportTests(_RunFirstCase):
    """``POST /tool/asks/{token}/result``: the report that raises the card."""

    def test_a_report_raises_the_card_with_its_view_size_and_hash(self):
        response = _report(self.token, view="From: acme\nSubject: widgets")
        self.assertEqual((response.status_code, response.body),
                         (200, {"ok": True, "status": "pending"}))
        self.assertEqual(_ask_row(self.ask),
                         {"status": "pending",
                          "result_view": "From: acme\nSubject: widgets",
                          "result_view_cut": 0, "result_bytes": 321,
                          "result_sha256": _HELD_SHA})
        [card] = cp.holds._list_tool_asks()
        self.assertEqual(card["result"], {"view": "From: acme\nSubject: widgets",
                                          "cut": False, "bytes": 321,
                                          "sha256": _HELD_SHA})
        self.assertNotIn("result_view", card)
        row = self.rows("tool-held")[-1]
        self.assertEqual((row["kind"], row["result_bytes"], row["result_sha256"]),
                         ("hold", 321, _HELD_SHA))
        self.assertEqual(row["reason"],
                         f"tool ask {self.ask} raised its card: its call to get_message "
                         f"on mcp-github ran first, and the gateway holds its 321-byte "
                         f"result until a human answers — Allow releases it to the "
                         f"agent, Deny discards it")

    def test_the_card_keys_its_result_on_the_hash(self):
        # A held result whose view is empty, or was never written, is still one.
        _report(self.token, view="")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET result_view=NULL WHERE id=?",
                         (self.ask,))
            conn.commit()
        [card] = cp.holds._list_tool_asks()
        self.assertEqual(card["result"], {"view": "", "cut": False, "bytes": 321,
                                          "sha256": _HELD_SHA})

    def test_a_plain_ask_has_no_result_on_its_card(self):
        _tool_rule("list_messages", "ask")
        _tool_call(tool="list_messages", args={})
        [plain] = [c for c in cp.holds._list_tool_asks() if c["tool"] == "list_messages"]
        self.assertIsNone(plain["result"])

    def test_a_long_view_is_cut_and_says_so(self):
        long = "x" * (cp.holds.TOOL_VIEW_MAX + 1)
        _report(self.token, view=long)
        row = _ask_row(self.ask)
        self.assertEqual((len(row["result_view"]), row["result_view_cut"]),
                         (cp.holds.TOOL_VIEW_MAX, 1))
        self.assertIs(cp.holds._list_tool_asks()[0]["result"]["cut"], True)
        whole = "y" * cp.holds.TOOL_VIEW_MAX
        _clear_all()
        self.setUp()
        _report(self.token, view=whole)
        self.assertEqual(_ask_row(self.ask)["result_view_cut"], 0)
        _clear_all()
        self.setUp()
        _report(self.token, view="short", cut=True)
        self.assertEqual(_ask_row(self.ask)["result_view_cut"], 1)

    def test_a_lone_surrogate_in_the_view_is_escaped(self):
        _report(self.token, view="a\ud800b")
        self.assertEqual(_ask_row(self.ask)["result_view"], "a\\ud800b")

    def test_another_clients_token_is_refused_as_unknown(self):
        response = _report(self.token, client="172.30.0.131")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(_ask_row(self.ask)["status"], "preparing")

    def _retired_by(self, change, words):
        change()
        response = _report(self.token)
        self.assertEqual(response.status_code, 409)
        body = response.body
        self.assertEqual((body["retired"], body["detail"]), (True, f"no card raised: "
                                                                   f"{words}"))
        row = _ask_row(self.ask)
        self.assertEqual((row["status"], row["result_sha256"]), ("expired", None))
        self.assertEqual(self.rows("tool-held")[-1]["reason"],
                         f"tool ask {self.ask} retired with no card for its call "
                         f"to get_message on mcp-github, set to run first: {words}; "
                         f"nothing will be released")
        self.assertEqual(cp.holds._list_tool_asks(), [])

    def test_a_rule_flipped_from_ask_retires_it(self):
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        self._retired_by(lambda: _edit_run_first(rule_id, False, action="allow"),
                         "policy now answers 'allow' ('allow' by rule (get_message on "
                         "mcp-github))")

    def test_a_cleared_flag_retires_it(self):
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        self._retired_by(lambda: _edit_run_first(rule_id, False),
                         "get_message on mcp-github is no longer set to run first")

    def test_a_dropped_hint_retires_it(self):
        self._retired_by(lambda: cp.inventory._SEEN.clear(),
                         "run first is set, but mcp-github does not flag get_message "
                         "readOnlyHint, so it is a plain ask")

    def test_a_disabled_server_retires_it(self):
        self._retired_by(
            lambda: cp.api_mcp.edit_mcp_server("mcp-github",
                                               _edit_request(enabled=False),
                                               _FakeRequest()),
            "policy now answers 'deny' (MCP server 'mcp-github' is registered but "
            "disabled — its tool rules do not decide while it is switched off)")

    def test_nothing_held_retires_it(self):
        response = _report(self.token, held=False, reason="the gateway's map was full")
        self.assertEqual(response.body["detail"],
                         "no card raised: the gateway holds no result of it (the "
                         "gateway's map was full)")
        self.assertEqual(_ask_row(self.ask)["status"], "expired")

    def test_a_malformed_report_retires_it(self):
        for body in ({"size": -1}, {"size": True}, {"size": 1 << 63}, {"size": None},
                     {"sha256": "AB" * 32}, {"sha256": "ab" * 31},
                     {"sha256": "ab" * 32 + "x"}, {"sha256": None}):
            with self.subTest(body=body):
                _clear_all()
                self.setUp()
                response = _report(self.token, **body)
                self.assertEqual(response.body["detail"],
                                 "no card raised: the gateway's report of the result "
                                 "was malformed")
                self.assertEqual(_ask_row(self.ask)["status"], "expired")

    def test_a_second_report_changes_nothing(self):
        _report(self.token, view="first")
        response = _report(self.token, view="second", size=1, sha256="cd" * 32)
        self.assertEqual((response.status_code, response.body["status"]),
                         (409, "pending"))
        row = _ask_row(self.ask)
        self.assertEqual((row["result_view"], row["result_bytes"],
                          row["result_sha256"]), ("first", 321, _HELD_SHA))

    def test_a_report_for_a_plain_ask_changes_nothing(self):
        _tool_rule("list_messages", "ask")
        token = _tool_call(tool="list_messages", args={})["resume_token"]
        response = _report(token)
        self.assertEqual((response.status_code, response.body["status"]),
                         (409, "pending"))
        with cp.store._connect() as conn:
            row = conn.execute("SELECT result_sha256 FROM tool_approvals "
                               "WHERE resume_token=?", (token,)).fetchone()
        self.assertIsNone(row["result_sha256"])

    def test_a_report_after_the_ask_closed_in_between_changes_nothing(self):
        # The window between the route's read and its write: `_held_result` is
        # conditional on `preparing` itself.
        with mock.patch.object(cp.holds, "_held_result", return_value=False):
            response = _report(self.token)
        self.assertEqual(response.status_code, 409)
        record = mock.Mock()
        self.assertFalse(
            cp.holds._held_result(self.ask + "x", "v", False, 1, _HELD_SHA, record))
        cp.holds._withdraw_tool_ask(self.ask)
        self.assertFalse(
            cp.holds._held_result(self.ask, "v", False, 1, _HELD_SHA, record))
        record.assert_not_called()
        self.assertIsNone(_ask_row(self.ask)["result_sha256"])

    def test_a_report_past_the_bound_changes_nothing(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts=? WHERE id=?",
                         (time.time() - cp.holds.TOOL_PREPARE_TIMEOUT - 3600, self.ask))
            conn.commit()
        record = mock.Mock()
        self.assertFalse(
            cp.holds._held_result(self.ask, "v", False, 1, _HELD_SHA, record))
        record.assert_not_called()


class HeldResultLifecycleTests(_RunFirstCase):
    """A card raised on a held result: what the claim hands back, and the view cleared
    by every write that closes the ask, its hash and size kept."""

    def setUp(self):
        super().setUp()
        _report(self.token, view="From: acme")

    def assert_closed(self, status):
        row = _ask_row(self.ask)
        self.assertEqual((row["status"], row["result_view"], row["result_bytes"],
                          row["result_sha256"]), (status, None, 321, _HELD_SHA))
        with cp.store._connect() as conn:
            leaked = conn.execute("SELECT COUNT(*) FROM audit WHERE reason LIKE ?",
                                  ("%From: acme%",)).fetchone()[0]
        self.assertEqual(leaked, 0)

    def test_an_ask_retired_by_policy_says_what_becomes_of_its_call(self):
        _tool_rule("create_pull_request", "ask")
        plain = _ask_id(_tool_call(tool="create_pull_request", args={"title": "x"}))
        _disable()
        for ask, says in (
                (self.ask, "the result of the call it ran first will not be released"),
                (plain, "its call will not run under it")):
            self.assertEqual(_claim(ask).status_code, 409)
            with cp.store._connect() as conn:
                [(reason,)] = conn.execute(
                    "SELECT reason FROM audit WHERE approval_id=? "
                    "AND stage='tool-resume'", (ask,)).fetchall()
            self.assertTrue(reason.endswith(f" — {says}"), reason)

    def test_the_claim_returns_the_hash_and_the_marker(self):
        _resolve(self.ask, "allow")
        body = _claim_with(self.token).body
        self.assertEqual((body["ok"], body["run_first"], body["result_sha256"]),
                         (True, True, _HELD_SHA))

    def test_a_plain_claim_carries_no_hash(self):
        _tool_rule("list_messages", "ask")
        answer = _tool_call(tool="list_messages", args={})
        _resolve(_ask_id(answer), "allow")
        body = _claim_with(answer["resume_token"]).body
        self.assertEqual((body["ok"], body["run_first"], body["result_sha256"]),
                         (True, False, None))

    def test_a_pending_claim_is_marked(self):
        body = _claim_with(self.token).body
        self.assertEqual((body["status"], body["terminal"], body["run_first"]),
                         ("pending", False, True))

    def test_allow_clears_the_view_and_its_row_carries_hash_and_size(self):
        _resolve(self.ask, "allow")
        self.assert_closed("allowed")
        row = self.rows("tool-ask")[-1]
        self.assertEqual((row["kind"], row["result_bytes"], row["result_sha256"]),
                         ("allow", 321, _HELD_SHA))
        self.assertEqual(row["reason"],
                         "tool ask allowed; get_message on mcp-github — the call ran "
                         "first, and its held result is released only if the agent "
                         "returns for it")

    def test_deny_clears_the_view_and_its_row_carries_hash_and_size(self):
        _resolve(self.ask, "deny")
        self.assert_closed("denied")
        row = self.rows("tool-ask")[-1]
        self.assertEqual((row["kind"], row["result_bytes"], row["result_sha256"]),
                         ("deny", 321, _HELD_SHA))
        self.assertEqual(row["reason"], "tool ask denied; get_message on mcp-github "
                                        "ran first, and its held result is discarded")

    def test_a_pinned_allow_clears_the_view(self):
        self.assertEqual(_resolve(self.ask, "allow_pinned", pins=["id"]).status_code,
                         200)
        self.assert_closed("allowed")
        row = [r for r in self.rows("tool-ask") if r["kind"] == "allow"][-1]
        self.assertEqual((row["result_bytes"], row["result_sha256"]), (321, _HELD_SHA))

    def test_expiry_clears_the_view(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=? WHERE id=?",
                         (time.time() - 3600, self.ask))
            conn.commit()
        cp.holds._expire_tool_asks()
        self.assert_closed("expired")
        row = self.rows("tool-ask")[-1]
        self.assertTrue(row["reason"].endswith(
            "; the result of the call it ran first is not released"))
        self.assertEqual((row["result_bytes"], row["result_sha256"]), (321, _HELD_SHA))

    def test_a_lapsed_grant_clears_the_view(self):
        _resolve(self.ask, "allow")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET result_view='again' WHERE id=?",
                         (self.ask,))
            conn.execute("UPDATE tool_approvals SET resolved_at=? WHERE id=?",
                         (time.time() - cp.holds.TOOL_GRANT_TIMEOUT - 3600, self.ask))
            conn.commit()
        cp.holds._expire_tool_asks()
        self.assertEqual(_ask_row(self.ask)["result_view"], None)

    def test_withdrawal_clears_the_view(self):
        _withdraw_with(self.token)
        self.assert_closed("withdrawn")
        row = self.rows("tool-withdraw")[-1]
        self.assertEqual((row["result_bytes"], row["result_sha256"]), (321, _HELD_SHA))
        self.assertEqual(row["reason"],
                         f"tool ask {self.ask} withdrawn by the agent while pending; "
                         f"the result of the call to get_message on mcp-github it ran "
                         f"first will not be released")

    def test_a_retire_clears_the_view(self):
        self.assertTrue(cp.holds._retire_tool_ask(self.ask))
        self.assert_closed("expired")


class RunFirstRuleApiTests(_CPTestCase):
    """The flag on ``/api/mcp/rules``: set beside `ask` only, cleared when the rule
    leaves `ask`, and audited."""

    audits = True

    def setUp(self):
        super().setUp()
        _register()

    def last_reason(self):
        with cp.store._connect() as conn:
            return conn.execute("SELECT reason FROM audit ORDER BY id DESC LIMIT 1"
                                ).fetchone()["reason"]

    def test_it_is_refused_beside_any_other_action(self):
        for action in ("allow", "deny"):
            with self.subTest(action=action):
                response = _run_first_rule(action=action)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(
                    response.body["detail"],
                    f"run first applies only to a rule that asks: a call is made "
                    f"before its card and released on approval, and a rule that is "
                    f"{action!r} raises no card")
        self.assertEqual(cp.api_mcp.api_mcp_rules(), [])

    def test_a_create_stores_and_lists_it_and_says_so(self):
        response = _run_first_rule()
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.body["run_first"])
        [rule] = cp.api_mcp.api_mcp_rules()
        self.assertIs(rule["run_first"], True)
        self.assertEqual(self.last_reason(), "tool rule created; get_message on "
                                             "mcp-github now asks, running the call "
                                             "first")

    def test_the_listing_reads_it_as_exactly_one(self):
        _run_first_rule()
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_rules SET run_first=2")
            conn.commit()
        self.assertIs(cp.api_mcp.api_mcp_rules()[0]["run_first"], False)

    def test_a_create_without_it_is_off(self):
        _tool_rule("get_message", "ask")
        self.assertIs(cp.api_mcp.api_mcp_rules()[0]["run_first"], False)
        self.assertEqual(self.last_reason(), "tool rule created; get_message on "
                                             "mcp-github now asks")

    def test_a_create_that_differs_only_in_the_flag_conflicts(self):
        _tool_rule("get_message", "ask")
        response = _run_first_rule()
        self.assertEqual(response.status_code, 409)
        body = response.body
        self.assertEqual(body["conflict"]["run_first"], False)
        self.assertIs(cp.api_mcp.api_mcp_rules()[0]["run_first"], False)

    def test_an_edit_sets_and_clears_it(self):
        _tool_rule("get_message", "ask")
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        body = _edit_run_first(rule_id, True).body
        self.assertEqual((body["changed"], body["run_first"], body["previous"]),
                         (True, True, {"action": "ask", "run_first": False}))
        self.assertEqual(self.last_reason(),
                         "tool rule edited; get_message on mcp-github was asks, now "
                         "asks, running the call first")
        body = _edit_run_first(rule_id, True).body
        self.assertEqual((body["changed"], body["run_first"]), (False, True))
        body = _edit_run_first(rule_id, False).body
        self.assertEqual((body["changed"], body["run_first"]), (True, False))

    def test_an_action_edit_that_leaves_ask_clears_it(self):
        _run_first_rule()
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        body = _edit_tool_rule(rule_id, "allow").body
        self.assertEqual((body["run_first"], body["previous"]),
                         (False, {"action": "ask", "run_first": True}))
        # Back to ask: it does not come back on its own.
        _edit_tool_rule(rule_id, "ask")
        self.assertIs(cp.api_mcp.api_mcp_rules()[0]["run_first"], False)

    def test_an_edit_that_keeps_ask_keeps_it_when_unsaid(self):
        _run_first_rule()
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        _edit_tool_rule(rule_id, "deny")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_rules SET action='ask', run_first=1")
            conn.commit()
        body = _edit_tool_rule(rule_id, "ask").body
        self.assertEqual((body["changed"], body["run_first"]), (False, True))

    def test_an_edit_setting_it_beside_another_action_is_refused(self):
        _tool_rule("get_message", "ask")
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        response = _edit_run_first(rule_id, True, action="allow")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(cp.api_mcp.api_mcp_rules()[0]["action"], "ask")

    def test_an_edit_racing_a_flag_change_is_stale(self):
        _tool_rule("get_message", "ask")
        rule_id = cp.api_mcp.api_mcp_rules()[0]["id"]
        with _write_after_the_read(
                "SELECT server, tool, action, run_first FROM tool_rules WHERE id=?",
                "UPDATE tool_rules SET run_first=1"):
            response = _edit_run_first(rule_id, False, action="deny")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(cp.api_mcp.api_mcp_rules()[0]["action"], "ask")

    def test_a_non_bool_is_refused(self):
        self.assertEqual(cp.api_mcp._run_first_error("ask", "yes"),
                         "run_first must be true or false")
        self.assertIsNone(cp.api_mcp._run_first_error("ask", None))
        self.assertIsNone(cp.api_mcp._run_first_error("allow", False))


class InventoryReadOnlyTests(_CPTestCase):
    """``inventory.read_only``: the server's half of run then ask."""

    def test_only_a_tool_the_server_flags_is_read_only(self):
        _read_only("get_message")
        self.assertTrue(cp.inventory.read_only("mcp-github", "get_message"))
        self.assertFalse(cp.inventory.read_only("mcp-github", "create_issue"))
        self.assertFalse(cp.inventory.read_only("mcp-github", "absent"))
        self.assertFalse(cp.inventory.read_only("mcp-other", "get_message"))


class RunFirstMigrationTests(_FreshStoreTestCase):
    """v19, run then ask: ``tool_rules.run_first``, off, and the held result's columns
    on ``tool_approvals``, NULL. Additive; every existing row is kept."""

    def _v18_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            def ddl(table):
                return conn.execute("SELECT sql FROM sqlite_master WHERE name=?",
                                    (table,)).fetchone()[0]
            # Each table as v18's DDL made it: today's, less what v19 added.
            v18 = {"tool_rules": re.sub(
                       r"\n\s*-- 1 to make the call.*?run_first\s+INTEGER NOT NULL "
                       r"DEFAULT 0,", "", ddl("tool_rules"), flags=re.S),
                   "tool_approvals": re.sub(
                       r"refused_at(\s+)REAL,.*\)\s*$", r"refused_at\1REAL\n    )",
                       ddl("tool_approvals"), flags=re.S)}
            for table, sql in v18.items():
                self.assertNotRegex(sql, "run_first|result_")
                conn.execute(f"DROP TABLE {table}")
                conn.execute(sql)
            for index in cp.store._TOOL_APPROVALS_INDEXES:
                conn.execute(index)
            conn.execute("INSERT INTO tool_rules(server, tool, action, source, "
                         "created_at) VALUES ('mcp-github', 'get_me', 'ask', "
                         "'operator', 1.0)")
            conn.execute(
                "INSERT INTO tool_approvals(id, ts, server, tool, args_json, "
                "args_digest, status, deadline) VALUES ('a1', 0, 'mcp-github', "
                "'get_me', '{}', 'd', 'pending', 9.0)")
            conn.execute("PRAGMA user_version = 18")
            conn.commit()

    @staticmethod
    def _shape():
        with cp.store._connect() as conn:
            return {table: ([tuple(r) for r in conn.execute(f"PRAGMA table_info({table})")],
                            sorted(tuple(r)[1:] for r in conn.execute(
                                f"PRAGMA index_list({table})")))
                    for table in ("tool_rules", "tool_approvals")}

    def test_v19_is_the_nineteenth_step(self):
        self.assertEqual(cp.store._STEPS[18][:2],
                         (19, "run then ask: run_first and the held result"))

    def test_the_flag_is_off_and_the_columns_null_and_the_rows_kept(self):
        self._v18_store("run-first-migrate.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            rule = tuple(conn.execute("SELECT tool, action, run_first FROM tool_rules"
                                      ).fetchone())
            ask = tuple(conn.execute(
                "SELECT id, status, result_view, result_view_cut, result_bytes, "
                "result_sha256 FROM tool_approvals").fetchone())
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual((rule, ask, version),
                         (("get_me", "ask", 0),
                          ("a1", "pending", None, None, None, None),
                          cp.store.SCHEMA_VERSION))

    def test_a_migrated_and_a_fresh_store_agree(self):
        self._v18_store("run-first-agree-migrated.db")
        cp.store._init_db()
        migrated = self._shape()
        self._use_store("run-first-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._shape())
        self.assertEqual(migrated["tool_rules"][0][-1][1:5],
                         ("run_first", "INTEGER", 1, "0"))
        self.assertEqual([c[1] for c in migrated["tool_approvals"][0][-4:]],
                         ["result_view", "result_view_cut", "result_bytes",
                          "result_sha256"])

    def test_v19_leaves_a_store_that_has_the_columns_alone(self):
        self._use_store("run-first-again.db")
        cp.store._init_db()
        before = self._shape()
        with cp.store._connect() as conn:
            cp.store._step_19_run_first(conn)
        self.assertEqual(self._shape(), before)

    def test_v19_skips_a_store_without_the_tables(self):
        self._use_store("run-first-no-table.db")
        with cp.store._connect() as conn:
            cp.store._step_19_run_first(conn)
            self.assertEqual(cp.store._columns(conn, "tool_rules"), set())
            self.assertEqual(cp.store._columns(conn, "tool_approvals"), set())


class _RepoHoldCase(_CPTestCase):
    """Real audit rows, and real fetches blocked in ``holds._authorize_repo``, called
    as ``api_git.git_authorize`` calls it."""

    audits = True

    def setUp(self):
        super().setUp()
        for name in ("HOLD_TIMEOUT", "MAX_PENDING", "MAX_PENDING_PER_CLIENT",
                     "MAX_WAITERS", "MAX_WAITERS_PER_CLIENT"):
            self.addCleanup(setattr, cp.holds, name, getattr(cp.holds, name))
        cp.holds.HOLD_TIMEOUT = 10.0

    @staticmethod
    def _fetch(repo=REPO, client=CLASS_IP, stage="advertise",
               service="git-upload-pack"):
        return cp.holds._authorize_repo(client, repo, service, stage)

    def _held(self, *clients, repo=REPO):
        """One blocked advertisement per client given; the threads and their
        results, which fill in as each returns."""
        results = [None] * len(clients)

        def worker(i, client):
            results[i] = self._fetch(repo, client)

        threads = [threading.Thread(target=worker, args=(i, c))
                   for i, c in enumerate(clients)]
        for t in threads:
            t.start()
        return threads, results

    def _await_cards(self, count, waiters):
        """The repo cards, once there are ``count`` of them holding ``waiters``."""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            cards = _repo_cards()
            if len(cards) == count and sum(c["requests"] for c in cards) == waiters:
                return cards
            time.sleep(0.01)
        raise AssertionError(f"never saw {count} repo card(s) holding {waiters}")

    def _join(self, threads):
        for t in threads:
            t.join(5)
            self.assertFalse(t.is_alive())

    @staticmethod
    def _audit():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, repo, client, client_class, actor, "
                "approval_id, reason FROM audit WHERE repo IS NOT NULL ORDER BY id")]


class RepoHoldTests(_RepoHoldCase):
    """``holds._authorize_repo`` on an advertisement: decided by the repo tables,
    held when they leave it open, and refused at once for everything it cannot serve."""

    def test_an_allowed_repo_is_audited_with_its_repo(self):
        _set_repo_rules([(REPO, "allow")])
        self.assertEqual(self._fetch(), ("allow", f"allowed by rule ({REPO} for "
                                                  f"{CLASS})", None))
        [row] = self._audit()
        self.assertEqual(
            {k: row[k] for k in ("kind", "stage", "host", "repo", "client",
                                 "client_class", "approval_id")},
            {"kind": "allow", "stage": "git-advertise", "host": "github.com",
             "repo": REPO, "client": CLASS_IP, "client_class": CLASS,
             "approval_id": None})

    def test_a_blocked_repo_is_denied_as_policy(self):
        _set_repo_rules([("github.com/acme/*", "block")])
        answer = self._fetch()
        self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))
        self.assertEqual([r["kind"] for r in self._audit()], ["deny"])
        self.assertEqual(_repo_rows("repo_approvals"), [])

    def test_the_repo_is_normalised_before_it_is_decided(self):
        _set_repo_rules([(REPO, "block")])
        self.assertEqual(self._fetch("GitHub.com/Acme/Widgets.git").decision, "deny")
        self.assertEqual(self._audit()[0]["repo"], REPO)

    def test_a_lease_allows_and_names_its_card(self):
        _set_repo_lease()
        self.assertEqual(self._fetch().decision, "allow")
        self.assertEqual(self._audit()[0]["approval_id"], "lease-card")

    def test_an_unknown_advertisement_waits_for_each_of_the_four_answers(self):
        cases = (("allow_lease", "allow", None, "lease written"),
                 ("allow_persist", "allow", None, f"standing rule written: {REPO}"),
                 ("deny_once", "deny", "policy", "this fetch only"),
                 ("deny_persist", "deny", "policy", f"standing rule written: {REPO}"))
        for action, decision, refusal, scope in cases:
            with self.subTest(action=action):
                _clear_all()
                threads, results = self._held(CLASS_IP)
                [card] = self._await_cards(1, 1)
                self.assertIsNone(results[0])
                self.assertEqual(_resolve(card["id"], action).status_code, 200)
                self._join(threads)
                self.assertEqual((results[0].decision, results[0].refusal),
                                 (decision, refusal))
                self.assertIn(scope, results[0].reason)
                # The click's own row, for an answer that outlives this fetch.
                granted = ([] if action == "deny_once"
                           else [("create", "git-policy", card["id"])])
                rows = self._audit()
                self.assertEqual([(r["kind"], r["stage"], r["approval_id"])
                                  for r in rows],
                                 [("hold", "git-advertise", card["id"]), *granted,
                                  (decision, "git-advertise", card["id"])])
                self.assertEqual(rows[-1]["actor"],
                                 cp.provenance._actor(_FakeRequest()))
                self.assertEqual(_repo_cards(), [])

    def test_the_waiter_that_wins_the_expiry_closes_the_card_to_joiners(self):
        # Before its own slot is given back: with the release held off, as when other
        # waiters are still on the card, nothing may join a card already decided.
        cp.holds.HOLD_TIMEOUT = 0.05
        with mock.patch.object(cp.holds, "_release_hold"):
            self.assertEqual(self._fetch().refusal, "unanswered")
        [row] = _repo_rows_by_ts()
        self.assertNotIn(row["id"], cp.holds._GROUPS.values())

    def test_an_unanswered_hold_default_denies(self):
        cp.holds.HOLD_TIMEOUT = 0.05
        answer = self._fetch()
        self.assertEqual((answer.decision, answer.refusal), ("deny", "unanswered"))
        [row] = _repo_rows_by_ts()
        self.assertEqual(row["status"], "expired")
        self.assertEqual([r["kind"] for r in self._audit()], ["hold", "deny"])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})

    def test_a_wait_runs_to_the_cards_deadline_whatever_the_wall_clock_does(self):
        for passed, step, left in CLOCK_CASES:
            with self.subTest(passed=passed, step=step):
                _clear_all()

                def join(passed=passed, step=step):
                    clock.pass_time(passed, step)
                    self._fetch()

                with _clocked_holds(join) as (clock, waits):
                    opened = clock.wall
                    self._fetch()
                self.assertEqual(waits, [120.0, left])
                [row] = _repo_rows_by_ts()
                self.assertEqual((row["status"], row["ts"], row["resolved_at"]),
                                 ("expired", opened, opened + passed + step))

    def test_a_waiter_that_loses_the_expiry_is_unanswered_too(self):
        # The joiner runs out first and expires the card; the other reads it expired,
        # which is no human's rejection.
        joined = []
        with _clocked_holds(lambda: joined.append(self._fetch())):
            answers = [self._fetch(), *joined]
        self.assertEqual([(a.decision, a.refusal) for a in answers],
                         [("deny", "unanswered")] * 2)
        self.assertEqual([(r["kind"], r["actor"], r["reason"])
                          for r in self._audit() if r["kind"] == "deny"],
                         [("deny", None, answers[0].reason)] * 2)

    def _assert_retired(self):
        [row] = _repo_rows_by_ts()
        self.assertEqual(row["status"], "expired")
        self.assertIsNotNone(row["resolved_at"])
        self.assertEqual([r for r in self._audit() if r["kind"] == "deny"], [
            {"kind": "deny", "stage": "git-advertise", "host": "github.com",
             "repo": REPO, "client": CLASS_IP, "client_class": CLASS, "actor": None,
             "approval_id": row["id"], "reason": ABANDONED}])
        self.assertEqual(_repo_cards(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})

    def test_a_failed_hold_audit_leaves_no_card(self):
        with _hold_audit_fails(), self.assertRaises(sqlite3.OperationalError):
            self._fetch()
        self.assertEqual(_repo_rows_by_ts(), [])
        self.assertEqual(self._audit(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})

    def test_a_failed_expiry_retires_the_card(self):
        cp.holds.HOLD_TIMEOUT = 0.05
        with _one_expiry_fails("repo_approvals"), \
                self.assertRaises(sqlite3.OperationalError):
            self._fetch()
        self._assert_retired()

    def test_a_joiner_that_fails_leaves_the_card_to_the_fetch_still_waiting(self):
        threads, results = self._held(CLASS_IP)
        [card] = self._await_cards(1, 1)
        with _hold_audit_fails("joined hold"), \
                self.assertRaises(sqlite3.OperationalError):
            self._fetch()
        self.assertEqual([c["id"] for c in self._await_cards(1, 1)], [card["id"]])
        self.assertEqual(_resolve(card["id"], "allow_lease").status_code, 200)
        self._join(threads)
        self.assertEqual(results[0].decision, "allow")
        self.assertNotIn(ABANDONED, [r["reason"] for r in self._audit()])

    def test_a_hold_that_ends_normally_retires_nothing(self):
        with mock.patch.object(cp.holds, "_retire_abandoned_card") as retire:
            threads, _ = self._held(CLASS_IP)
            [card] = self._await_cards(1, 1)
            _resolve(card["id"], "deny_once")
            self._join(threads)
            cp.holds.HOLD_TIMEOUT = 0.05
            self.assertEqual(self._fetch().refusal, "unanswered")
        retire.assert_not_called()

    def test_over_a_cap_it_is_refused_as_busy_with_no_card(self):
        _repo_hold(repo=f"{REPO}-2")
        cp.holds.MAX_PENDING = 1
        answer = self._fetch()
        self.assertEqual((answer.decision, answer.refusal), ("deny", "busy"))
        self.assertEqual([r["id"] for r in _repo_rows_by_ts()], ["repo-1"])
        self.assertEqual([r["kind"] for r in self._audit()], ["deny"])
        # The one saturation account, its subject the repo.
        self.assertEqual(cp.holds._SATURATION["last_host"], REPO)
        self.assertEqual(cp.holds._SATURATION["count"], 1)

    def test_a_global_cap_of_zero_is_refused_as_policy_with_no_card(self):
        cp.holds.MAX_PENDING = 0
        answer = self._fetch()
        self.assertEqual(answer, ("deny", "hold capacity exceeded (global cards, 0 at "
                                          "once; refuses every hold) — fail-closed",
                                  "policy"))
        self.assertEqual(_repo_rows_by_ts(), [])
        self.assertEqual([(r["kind"], r["reason"]) for r in self._audit()],
                         [("deny", answer.reason)])

    def test_the_route_answers_a_global_cap_of_zero_as_policy(self):
        cp.holds.MAX_WAITERS = 0
        resp = cp.api_git.git_authorize(cp.api_git.GitAuthorizeRequest(
            client=CLASS_IP, repo=REPO, service="git-upload-pack", stage="advertise"))
        self.assertEqual((resp.decision, resp.refusal), ("deny", "policy"))
        self.assertIn("global waiters, 0 at once; refuses every hold", resp.reason)

    def test_identical_fetches_share_one_card(self):
        threads, results = self._held(CLASS_IP, CLASS_IP)
        [card] = self._await_cards(1, 2)
        self.assertEqual(card["requests"], 2)
        _resolve(card["id"], "deny_once")
        self._join(threads)
        self.assertEqual([r.decision for r in results], ["deny", "deny"])

    def test_two_clients_on_one_repo_never_join(self):
        threads, _ = self._held(CLASS_IP, OTHER_IP)
        cards = self._await_cards(2, 2)
        self.assertEqual({c["client"] for c in cards}, {CLASS_IP, OTHER_IP})
        for card in cards:
            _resolve(card["id"], "deny_once")
        self._join(threads)

    def test_an_egress_hold_on_a_repo_shaped_host_never_joins_a_repo_card(self):
        # The egress request has no port and no proto (AuthorizeRequest's defaults),
        # so its key differs from the repo hold's in the surface tag alone.
        egress = threading.Thread(
            target=cp.api_authorize.authorize, args=(_auth_req(REPO),))
        egress.start()
        deadline = time.monotonic() + 5
        while not cp.holds._list_pending() and time.monotonic() < deadline:
            time.sleep(0.01)
        threads, results = self._held(CLASS_IP)
        [card] = self._await_cards(1, 1)
        [egress_card] = cp.holds._list_pending()
        self.assertNotEqual(card["id"], egress_card["id"])
        _resolve(egress_card["id"], "allow_once")
        egress.join(5)
        self.assertIsNone(results[0])
        _resolve(card["id"], "deny_once")
        self._join(threads)
        self.assertEqual(results[0].decision, "deny")

    def test_an_unclassified_client_is_denied_with_no_card(self):
        for client in ("10.9.9.9", "not-an-address"):
            with self.subTest(client=client):
                answer = self._fetch(client=client)
                self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))
                self.assertIn("CONTROL_CLIENT_CLASSES", answer.reason)
        self.assertEqual(_repo_rows_by_ts(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual({r["client_class"] for r in self._audit()},
                         {cp.policy.UNCLASSIFIED})

    def test_only_upload_pack_is_served_whatever_the_rules_say(self):
        _set_repo_rules([(REPO, "allow")])
        for service in ("git-receive-pack", "git-lfs", "none", "", "git-upload-pack ",
                        "GIT-UPLOAD-PACK"):
            with self.subTest(service=service):
                answer = self._fetch(service=service)
                self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))
                self.assertIn("is refused", answer.reason)
                self.assertIn("serves git-upload-pack, a fetch, only", answer.reason)
                self.assertNotIn("MCP gateway", answer.reason)
                # Only a push is told the git service refused it: git-lfs and the git
                # service's `none` are not pushes.
                self.assertEqual("; the git service refused this push before its own "
                                 "question" in answer.reason,
                                 service == "git-receive-pack")
        self.assertEqual({r["stage"] for r in self._audit()}, {"git-advertise"})

    def test_an_unknown_stage_is_refused_whatever_the_rules_say(self):
        _set_repo_rules([(REPO, "allow")])
        for stage in ("push", "", "Advertise"):
            with self.subTest(stage=stage):
                self.assertEqual(self._fetch(stage=stage).decision, "deny")
        self.assertEqual({r["stage"] for r in self._audit()}, {"git"})

    def test_an_upload_is_audited_under_its_own_stage(self):
        _set_repo_rules([(REPO, "allow")])
        self._fetch(stage="upload")
        self.assertEqual(self._audit()[0]["stage"], "git-upload")

    def test_a_repo_it_cannot_normalise_is_refused_and_recorded_as_sent(self):
        _set_repo_rules([("github.com/acme/*", "allow")])
        for repo in ("gitlab.com/acme/widgets", "github.com/acme/../widgets"):
            with self.subTest(repo=repo):
                answer = self._fetch(repo)
                self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))
        self.assertEqual([r["repo"] for r in self._audit()],
                         ["gitlab.com/acme/widgets", "github.com/acme/../widgets"])
        self.assertEqual(_repo_rows_by_ts(), [])

    def test_a_lone_surrogate_in_any_field_is_refused(self):
        _set_repo_rules([(REPO, "allow")])
        for field in ("client", "repo", "service", "stage"):
            with self.subTest(field=field):
                kw = {"repo": REPO, "client": CLASS_IP, "stage": "advertise",
                      "service": "git-upload-pack"}
                kw[field] += "\ud800"
                answer = self._fetch(**kw)
                self.assertEqual((answer.decision, answer.reason),
                                 ("deny", cp.store.UNENCODABLE))
        self.assertEqual(len(self._audit()), 4)


def _repo_rows_by_ts():
    with cp.store._connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM repo_approvals ORDER BY ts")]


class RepoUploadTests(_RepoHoldCase):
    """The upload-pack POSTs: decided as an advertisement is, and never held."""

    def test_an_upload_with_no_grant_is_denied_at_once_with_no_card(self):
        started = time.monotonic()
        answer = self._fetch(stage="upload")
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))
        self.assertIn("never held", answer.reason)
        self.assertEqual(_repo_rows_by_ts(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})

    def test_a_rule_or_a_lease_allows_an_upload(self):
        _set_repo_rules([("github.com/acme/*", "allow")])
        self.assertEqual(self._fetch(stage="upload").decision, "allow")
        _set_repo_rules([])
        _set_repo_lease()
        self.assertEqual(self._fetch(stage="upload").decision, "allow")

    def test_a_block_written_during_a_lease_denies_the_upload(self):
        _set_repo_lease()
        self.assertEqual(self._fetch(stage="upload").decision, "allow")
        _set_repo_rules([(REPO, "block")])
        self.assertEqual(self._fetch(stage="upload").decision, "deny")

    def test_after_deny_once_the_next_advertisement_is_held_anew(self):
        threads, _ = self._held(CLASS_IP)
        [first] = self._await_cards(1, 1)
        _resolve(first["id"], "deny_once")
        self._join(threads)
        self.assertEqual(self._fetch(stage="upload").decision, "deny")
        threads, _ = self._held(CLASS_IP)
        [second] = self._await_cards(1, 1)
        self.assertNotEqual(second["id"], first["id"])
        _resolve(second["id"], "deny_once")
        self._join(threads)


class RepoCardTests(_CPTestCase):
    """A repo card in the one queue: its exact fields, and its place by age."""

    def test_a_repo_card_carries_exactly_its_fields(self):
        _set_repo_rules([("github.com/acme/*", "allow", "mcp"),
                         ("github.com/acme/*", "block")])
        _repo_hold()
        [card] = cp.holds._pending_payload()["holds"]
        ts = card.pop("ts")
        self.assertIsInstance(ts, float)
        self.assertEqual(card, {
            "id": "repo-1", "kind": "repo", "repo": REPO, "client": CLASS_IP,
            "client_class": CLASS, "requests": 1, "persistable": True,
            "leasable": True,
            "persist_options": [
                {"pattern": REPO, "scope": "exact repo", "existing": None},
                {"pattern": "github.com/acme/*", "scope": "every repo of the owner",
                 "existing": "block"}]})

    def test_the_queue_is_ordered_by_age_across_every_surface(self):
        ask = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET ts=? WHERE id=?",
                         (time.time() - 300, ask.approval_id))
            conn.commit()
        _repo_hold()
        with cp.store._connect() as conn:
            conn.execute("UPDATE repo_approvals SET ts=? WHERE id='repo-1'",
                         (time.time() - 600,))
            conn.commit()
        _hold("example.com", "hold-1")
        self.assertEqual([c["id"] for c in cp.holds._pending_payload()["holds"]],
                         ["repo-1", ask.approval_id, "hold-1"])


class RepoResolveTests(_CPTestCase):
    """``resolve`` on a repo card: the operator's four answers, each writing exactly
    what it says, and every other answer refused with the card still pending."""

    def setUp(self):
        super().setUp()
        _repo_hold()

    def _pending(self):
        return _repo_card_status("repo-1")["status"] == "pending"

    def test_a_lease_writes_exactly_one_repo_lease(self):
        before = time.time()
        resp = _resolve("repo-1", "allow_lease")
        self.assertEqual(resp.status_code, 200)
        [lease] = _repo_rows("repo_leases")
        self.assertEqual({k: lease[k] for k in ("repo", "client_class", "approval_id",
                                                "granted_by")},
                         {"repo": REPO, "client_class": CLASS, "approval_id": "repo-1",
                          "granted_by": cp.provenance._actor(_FakeRequest())})
        self.assertAlmostEqual(lease["expires_at"],
                               before + cp.policy.LEASE_SECONDS, delta=5)
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("leases"),
                          _repo_rows("rules")), ([], [], []))
        self.assertEqual(_repo_card_status("repo-1")["mode"], "lease")
        body = resp.body
        self.assertEqual((body["kind"], body["outcome"], body["leased"],
                          body["persisted"], body["client_class"]),
                         ("repo", "allow", True, False, CLASS))

    def test_a_lapsed_repo_lease_is_swept_by_the_next_grant(self):
        _set_repo_lease(seconds=-5, card="old")
        _resolve("repo-1", "allow_lease")
        self.assertEqual([r["approval_id"] for r in _repo_rows("repo_leases")],
                         ["repo-1"])

    def test_a_persist_writes_exactly_the_chosen_rule(self):
        for action, pattern, wanted in (
                ("allow_persist", None, (REPO, "allow")),
                ("allow_persist", "github.com/acme/*", ("github.com/acme/*", "allow")),
                ("deny_persist", "GitHub.com/ACME/* ", ("github.com/acme/*", "block")),
                ("deny_persist", REPO, (REPO, "block"))):
            with self.subTest(action=action, pattern=pattern):
                _clear_all()
                _repo_hold()
                fields = {} if pattern is None else {"pattern": pattern}
                resp = _resolve("repo-1", action, **fields)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual([(r["pattern"], r["action"], r["client_class"],
                                   r["source"]) for r in _repo_rows("repo_rules")],
                                 [(*wanted, CLASS, "operator")])
                self.assertEqual((_repo_rows("repo_leases"), _repo_rows("rules")),
                                 ([], []))
                self.assertEqual(_repo_card_status("repo-1")["pattern"], wanted[0])
                self.assertEqual(resp.body["pattern"], wanted[0])

    def test_a_pattern_outside_the_candidates_is_refused_and_nothing_written(self):
        for pattern in ("github.com/other/*", ".github.com", "github.com/acme/gadgets",
                        "github.com/*/*", "github.com", "github.com/acme"):
            with self.subTest(pattern=pattern):
                resp = _resolve("repo-1", "allow_persist", pattern=pattern)
                self.assertEqual(resp.status_code, 400)
                self.assertTrue(self._pending())
        self.assertEqual(_repo_rows("repo_rules"), [])

    def test_an_opposite_rule_is_a_409_and_the_card_stays(self):
        _set_repo_rules([(REPO, "block")])
        resp = _resolve("repo-1", "allow_persist")
        self.assertEqual(resp.status_code, 409)
        self.assertEqual(resp.body["conflict"]["action"], "block")
        self.assertTrue(self._pending())
        self.assertEqual([r["action"] for r in _repo_rows("repo_rules")], ["block"])

    def test_the_same_rule_in_force_is_recorded_as_present(self):
        _set_repo_rules([(REPO, "allow"), (REPO, "block", "mcp")])
        resp = _resolve("repo-1", "allow_persist")
        body = resp.body
        self.assertEqual((body["persisted"], body["already_present"]), (False, True))
        self.assertEqual(_repo_card_status("repo-1")["mode"], "present")
        self.assertEqual(len(_repo_rows("repo_rules")), 2)

    def test_a_rule_in_another_class_is_no_conflict(self):
        _set_repo_rules([(REPO, "block", "mcp")])
        self.assertEqual(_resolve("repo-1", "allow_persist").status_code, 200)

    def test_an_action_not_for_a_repo_card_is_a_400_and_the_card_stays(self):
        for action in ("allow_once", "allow_pinned", "allow_pinned_lease", "allow",
                       "deny", "deny_lease", ""):
            with self.subTest(action=action):
                resp = _resolve("repo-1", action)
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.body["actions"],
                                 list(cp.api_approvals.REPO_ACTIONS))
                self.assertTrue(self._pending())
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("repo_leases")), ([], []))

    def test_the_action_is_read_as_the_egress_half_reads_it(self):
        self.assertEqual(_resolve("repo-1", " Deny_Once ").status_code, 200)

    def test_pins_are_refused(self):
        resp = _resolve("repo-1", "allow_lease", pins=["repo"])
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(self._pending())

    def test_a_resolved_card_is_final(self):
        self.assertEqual(_resolve("repo-1", "deny_once").status_code, 200)
        self.assertEqual(_repo_card_status("repo-1")["mode"], "once")
        for action in ("allow_lease", "deny_once"):
            with self.subTest(action=action):
                self.assertEqual(_resolve("repo-1", action).status_code, 409)
        self.assertEqual(_repo_card_status("repo-1")["status"], "denied")
        self.assertEqual(_repo_rows("repo_leases"), [])

    def test_a_card_whose_slot_is_gone_is_a_409(self):
        cp.holds._release_hold("repo-1")
        self.assertEqual(_resolve("repo-1", "allow_lease").status_code, 409)

    def test_a_card_with_no_class_takes_no_grant_but_can_be_denied(self):
        for client_class in (None, cp.policy.UNCLASSIFIED):
            with self.subTest(client_class=client_class):
                _clear_all()
                _repo_hold(client_class=client_class)
                [card] = _repo_cards()
                self.assertEqual((card["persistable"], card["leasable"]), (False, False))
                for action in ("allow_lease", "allow_persist", "deny_persist"):
                    self.assertEqual(_resolve("repo-1", action).status_code, 400)
                self.assertTrue(self._pending())
                self.assertEqual(_resolve("repo-1", "deny_once").status_code, 200)
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("repo_leases")), ([], []))

    def test_a_decided_card_stops_accepting_joiners_at_the_click(self):
        # As the egress test of the same name: the window closes with the decision,
        # asserted while the waiter is still registered.
        before = cp.holds._reserve_hold("dup", threading.Event(), CLASS_IP, REPO,
                                        kind="repo")
        self.assertTrue(before.joined, "joinable while pending")
        self.assertEqual(_resolve("repo-1", "deny_once").status_code, 200)
        self.assertIn("repo-1", cp.holds._PENDING_EVENTS, "waiters not drained yet")
        self.assertNotIn("repo-1", cp.holds._GROUPS.values())
        after = cp.holds._reserve_hold("late", threading.Event(), CLASS_IP, REPO,
                                       kind="repo")
        self.assertFalse(after.joined)

    def test_a_card_its_waiter_expired_writes_nothing(self):
        # The waiter's expiry won the row while the slot is still registered: the
        # click is the race's loser, and its grant must not land.
        with cp.store._connect() as conn:
            conn.execute("UPDATE repo_approvals SET status='expired' WHERE id='repo-1'")
            conn.commit()
        for action in ("allow_persist", "deny_persist", "allow_lease"):
            with self.subTest(action=action):
                self.assertEqual(_resolve("repo-1", action).status_code, 409)
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("repo_leases")), ([], []))

    def test_an_egress_card_is_still_answered_by_the_egress_half(self):
        _hold("example.com", "hold-1")
        self.assertEqual(_resolve("hold-1", "allow_once").status_code, 200)


def _create_repo_rule(pattern, action="allow", client_class=CLASS):
    return cp.api_repos.create_repo_rule(
        cp.api_repos.RepoRuleCreateRequest(pattern=pattern, action=action,
                                           client_class=client_class),
        _FakeRequest())


class RepoRulesApiTests(_CPTestCase):
    """``/api/git/rules``: created and revoked by the operator, each write audited."""

    audits = True

    @staticmethod
    def _audit():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, repo, actor, reason FROM audit ORDER BY id")]

    def test_create_validates_the_pattern_the_action_and_the_class(self):
        for pattern, action, client_class in (
                ("gitlab.com/acme/*", "allow", CLASS),
                ("github.com/*/*", "allow", CLASS),
                ("github.com/acme", "allow", CLASS),
                (REPO, "deny", CLASS),
                (REPO, "allow", "sandox"),
                (REPO, "allow", cp.policy.UNCLASSIFIED)):
            with self.subTest(pattern=pattern, action=action, cls=client_class):
                resp = _create_repo_rule(pattern, action, client_class)
                self.assertEqual(resp.status_code, 400)
        self.assertEqual((_repo_rows("repo_rules"), self._audit()), ([], []))
        self.assertIn("client_classes", 
            _create_repo_rule(REPO, "allow", "sandox").body)

    def test_create_writes_the_normalised_rule_and_audits_its_actor(self):
        resp = _create_repo_rule(" GitHub.com/ACME/* ", "block")
        self.assertEqual(resp.status_code, 201)
        [rule] = _repo_rows("repo_rules")
        self.assertEqual((rule["pattern"], rule["action"], rule["client_class"],
                          rule["source"]),
                         ("github.com/acme/*", "block", CLASS, "operator"))
        [row] = self._audit()
        self.assertEqual({k: row[k] for k in ("kind", "stage", "host", "repo", "actor")},
                         {"kind": "create", "stage": "git-policy", "host": "github.com",
                          "repo": "github.com/acme/*",
                          "actor": cp.provenance._actor(_FakeRequest())})
        self.assertIn("blocked by rule", row["reason"])

    def test_the_reason_and_the_response_say_where_the_repo_lands(self):
        """The decision read after the write, not assumed from the action: an exact
        allow under the owner's block is still denied, and the page marks its notice
        by ``landing_decisions`` rather than parsing the words."""
        owner_block = "blocked by rule (github.com/acme/*"
        cases = (
            ("allow alone", [], "allow", "allow", "allowed by rule"),
            ("allow under the owner's block", [("github.com/acme/*", "block")],
             "allow", "deny", owner_block),
            ("allow beside another class's block",
             [("github.com/acme/*", "block", "mcp")], "allow", "allow",
             "allowed by rule"),
            ("block", [], "block", "deny", "blocked by rule"),
        )
        for name, standing, action, decision, words in cases:
            with self.subTest(case=name):
                _set_repo_rules(standing)
                resp = _create_repo_rule(REPO, action)
                self.assertEqual(resp.status_code, 201)
                after = cp.policy._repo_ruling(REPO, CLASS)
                self.assertEqual(resp.body["landing_decisions"], [decision])
                self.assertEqual(after[0], decision)
                self.assertIn(words, resp.body["landing"])
                self.assertIn(after[1], resp.body["landing"])
                self.assertIn(resp.body["landing"], self._audit()[-1]["reason"])

    def test_an_owner_rule_lands_as_a_repo_no_other_rule_names(self):
        # The exact rules under the owner decide their own repos, not the answer.
        for action, decision, exact in (("allow", "allow", "block"),
                                        ("block", "deny", "allow")):
            with self.subTest(action=action):
                _set_repo_rules([(REPO, exact)])
                resp = _create_repo_rule("github.com/acme/*", action)
                self.assertEqual(resp.body["landing_decisions"], [decision])
                self.assertIn("that no exact rule or lease names", resp.body["landing"])
                self.assertEqual(
                    cp.policy._repo_ruling("github.com/acme/unnamed", CLASS)[0],
                    decision)

    def test_the_action_and_the_class_are_trimmed_and_case_folded(self):
        resp = _create_repo_rule(REPO, " Allow ", f" {CLASS.upper()} ")
        self.assertEqual(resp.status_code, 201)
        self.assertEqual([(r["action"], r["client_class"])
                          for r in _repo_rows("repo_rules")], [("allow", CLASS)])

    def test_the_same_rule_twice_writes_once_and_the_opposite_is_a_409(self):
        _create_repo_rule(REPO, "allow")
        again = _create_repo_rule(REPO, "allow").body
        self.assertEqual((again["created"], again["already_present"]), (False, True))
        self.assertEqual(_create_repo_rule(REPO, "block").status_code, 409)
        self.assertEqual(_create_repo_rule(REPO, "block", "mcp").status_code, 201)
        self.assertEqual(len(_repo_rows("repo_rules")), 2)
        self.assertEqual(len(self._audit()), 2)

    def test_revoke_deletes_the_rule_and_audits_its_actor(self):
        rule_id = _create_repo_rule("github.com/acme/*").body["id"]
        resp = cp.api_repos.revoke_repo_rule(rule_id, _FakeRequest(peer="172.31.0.9"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(_repo_rows("repo_rules"), [])
        row = self._audit()[-1]
        self.assertEqual((row["kind"], row["stage"], row["repo"], row["actor"]),
                         ("revoke", "git-policy", "github.com/acme/*",
                          cp.provenance._actor(_FakeRequest(peer="172.31.0.9"))))
        self.assertIn("held for approval", row["reason"])

    def test_revoking_an_exact_rule_says_where_the_repo_lands(self):
        _set_repo_rules([("github.com/acme/*", "allow")])
        rule_id = _create_repo_rule(REPO, "block").body["id"]
        cp.api_repos.revoke_repo_rule(rule_id, _FakeRequest())
        reason = cp.policy._repo_ruling(REPO, CLASS)[1]
        self.assertIn("allowed by rule (github.com/acme/*", reason)
        self.assertEqual(
            self._audit()[-1]["reason"],
            f"block repo rule revoked; for client class {CLASS}, {REPO}: {reason}")

    def test_revoking_an_unknown_rule_is_a_404(self):
        for rule_id in (999, 2**63, -2**63 - 1):
            with self.subTest(rule_id=rule_id):
                resp = cp.api_repos.revoke_repo_rule(rule_id, _FakeRequest())
                self.assertEqual(resp.status_code, 404)
        self.assertEqual(self._audit(), [])

    def test_the_rules_are_listed_by_class_blocks_first_with_their_scope(self):
        _set_repo_rules([(REPO, "allow"), ("github.com/acme/*", "block"),
                         ("github.com/zeta/*", "allow", "mcp")])
        self.assertEqual(
            [(r["client_class"], r["action"], r["pattern"], r["scope"])
             for r in cp.api_repos.api_repo_rules()],
            [("mcp", "allow", "github.com/zeta/*", "every repo of the owner"),
             (CLASS, "block", "github.com/acme/*", "every repo of the owner"),
             (CLASS, "allow", REPO, "exact repo")])


class RepoLeasesApiTests(_CPTestCase):
    """``/api/git/leases``: the live ones listed, any one revoked, each revoke
    audited with its actor."""

    audits = True

    def test_only_live_leases_are_listed_soonest_first(self):
        _set_repo_lease(seconds=-5, card="lapsed")
        _set_repo_lease(seconds=900, card="later")
        _set_repo_lease(seconds=300, card="sooner")
        self.assertEqual([r["approval_id"] for r in cp.api_repos.api_repo_leases()],
                         ["sooner", "later"])

    def test_a_revoked_lease_allows_nothing_and_its_revoke_is_audited(self):
        lease_id = _set_repo_lease()
        self.assertEqual(cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack",
                                                  "upload").decision, "allow")
        resp = cp.api_repos.revoke_repo_lease(lease_id, _FakeRequest())
        self.assertTrue(resp.body["was_live"])
        self.assertEqual(cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack",
                                                  "upload").decision, "deny")
        with cp.store._connect() as conn:
            row = dict(conn.execute(
                "SELECT kind, stage, repo, actor, approval_id, reason FROM audit "
                "WHERE kind='revoke'").fetchone())
        self.assertEqual({k: row[k] for k in ("stage", "repo", "actor", "approval_id")},
                         {"stage": "git-policy", "repo": REPO,
                          "actor": cp.provenance._actor(_FakeRequest()),
                          "approval_id": "lease-card"})
        self.assertIn("repo lease revoked", row["reason"])

    def test_an_expired_lease_is_removed_and_reported_so(self):
        lease_id = _set_repo_lease(seconds=-5)
        body = cp.api_repos.revoke_repo_lease(lease_id, _FakeRequest()).body
        self.assertFalse(body["was_live"])
        self.assertEqual(_repo_rows("repo_leases"), [])

    def test_revoking_an_unknown_lease_is_a_404(self):
        for lease_id in (999, 2**63):
            with self.subTest(lease_id=lease_id):
                self.assertEqual(cp.api_repos.revoke_repo_lease(
                    lease_id, _FakeRequest()).status_code, 404)


class RepoAuditViewTests(_CPTestCase):
    """A repo row in the two audit views: its repo served, searchable and folded on."""

    audits = True

    def test_a_repo_row_carries_its_repo_in_both_views(self):
        _set_repo_rules([(REPO, "allow")])
        cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack", "advertise")
        self.assertEqual(cp.api_views.api_audit()["rows"][0]["repo"], REPO)
        self.assertEqual(cp.api_views.api_audit_events()["rows"][0]["repo"], REPO)

    def test_the_live_feed_line_names_the_repo(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cp.store._audit("deny", stage="git-advertise", host="github.com", repo=REPO,
                            reason="r")
        self.assertIn(f"repo={REPO}", out.getvalue())

    def test_search_finds_a_repo_row_by_its_repo_in_both_views(self):
        cp.store._audit("deny", stage="git-advertise", host="github.com",
                        repo="github.com/acme/gizmo", reason="no reason given")
        cp.store._audit("deny", host="other.example", reason="no reason given")
        for view in (cp.api_views.api_audit, cp.api_views.api_audit_events):
            with self.subTest(view=view.__name__):
                self.assertEqual([r["repo"] for r in view(q="acme/gizmo")["rows"]],
                                 ["github.com/acme/gizmo"])

    def test_two_repos_under_one_owner_rule_never_fold(self):
        _set_repo_rules([("github.com/acme/*", "allow")])
        for repo in (REPO, "github.com/acme/gadgets", REPO):
            cp.holds._authorize_repo(CLASS_IP, repo, "git-upload-pack", "advertise")
        rows = cp.api_views.api_audit()["rows"]
        self.assertEqual(sorted((r["repo"], r["n"]) for r in rows),
                         [("github.com/acme/gadgets", 1), (REPO, 2)])


class RepoStatusAndConfigTests(_CPTestCase):
    """/status counts the repo surface; /api/config gains nothing, since a repo card's
    one timed answer is a lease at the egress lease's length."""

    def test_status_counts_repo_rules_and_cards(self):
        _set_repo_rules([(REPO, "allow"), ("github.com/acme/*", "block")])
        _repo_hold()
        # A decided card is not pending, so it is not counted.
        _repo_hold("repo-2", client=OTHER_IP)
        _resolve("repo-2", "deny_once")
        self.assertIn("2 repo rules", cp.api_views.status())
        self.assertIn("1 pending repo approvals", cp.api_views.status())

    def test_config_serves_the_same_keys(self):
        self.assertEqual(set(cp.api_views.api_config()),
                         {"hold_timeout", "lease_seconds", "pin_lease_seconds",
                          "tool_outcome_wait", "client_classes"})


class RepoSurfaceMigrationTests(_FreshStoreTestCase):
    """v18: the repo tables, created empty, and ``audit.repo``, which existing rows
    keep NULL."""

    _TABLES = ("repo_rules", "repo_leases", "repo_approvals")

    def _v17_store(self, name):
        """The store v17 left: today's, without the repo tables, and with ``audit``
        cut after v17's ``settled_by``, its indexes made again as v17 made them."""
        self._use_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            for table in self._TABLES:
                conn.execute(f"DROP TABLE {table}")
            ddl = conn.execute("SELECT sql FROM sqlite_master WHERE name='audit'"
                               ).fetchone()[0]
            v17 = re.sub(r"settled_by(\s+)TEXT,.*\)\s*$",
                         r"settled_by\1TEXT\n            )", ddl, flags=re.S)
            self.assertNotIn("repo ", _without_comments(v17))
            self.assertIn("settled_by", _without_comments(v17))
            conn.execute("DROP TABLE audit")
            conn.execute(v17)
            conn.execute("CREATE INDEX audit_ts ON audit(ts)")
            conn.execute(cp.store._AUDIT_SETTLED_INDEX)
            conn.execute("INSERT INTO audit(ts, kind, host, settled_by) VALUES "
                         "(1.0, 'allow', 'a.example', 'resume')")
            conn.execute("PRAGMA user_version = 17")
            conn.commit()

    @staticmethod
    def _shape():
        with cp.store._connect() as conn:
            return (sorted(tuple(r) for r in conn.execute(
                        "SELECT type, name, tbl_name, sql FROM sqlite_master "
                        "WHERE tbl_name LIKE 'repo_%'")),
                    [tuple(r) for r in conn.execute("PRAGMA table_info(audit)")],
                    sorted(tuple(r)[1:] for r in conn.execute("PRAGMA index_list(audit)")))

    def test_v18_is_the_eighteenth_step(self):
        self.assertEqual(cp.store._STEPS[17][:2], (18, "the repo surface"))

    def test_the_tables_are_made_empty_and_the_rows_kept(self):
        self._v17_store("repo-surface-migrate.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            for table in self._TABLES:
                self.assertEqual(
                    conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)  # noqa: S608
            rows = [tuple(r) for r in conn.execute(
                "SELECT kind, host, settled_by, repo FROM audit")]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(rows, [("allow", "a.example", "resume", None)])
        self.assertEqual(version, cp.store.SCHEMA_VERSION)

    def test_the_tables_exist_after_the_steps_alone(self):
        self._v17_store("repo-surface-steps-only.db")
        cp.store._migrate()
        with cp.store._connect() as conn:
            for table in self._TABLES:
                self.assertTrue(cp.store._columns(conn, table), table)
            self.assertIn("repo", cp.store._columns(conn, "audit"))
            self.assertIsNotNone(conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='index' "
                "AND name='repo_approvals_status'").fetchone())

    def test_a_migrated_and_a_fresh_store_agree(self):
        self._v17_store("repo-surface-agree-migrated.db")
        cp.store._init_db()
        migrated = self._shape()
        self._use_store("repo-surface-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._shape())
        self.assertEqual([c[1:3] for c in migrated[1][-2:]],
                         [("settled_by", "TEXT"), ("repo", "TEXT")])

    def test_v17_leaves_a_store_that_has_the_column_alone(self):
        self._use_store("repo-surface-again.db")
        cp.store._init_db()
        before = self._shape()
        with cp.store._connect() as conn:
            cp.store._step_18_repo_surface(conn)
            conn.commit()
        self.assertEqual(self._shape(), before)

    def test_a_repo_lease_refuses_a_text_deadline(self):
        self._use_store("repo-surface-check.db")
        cp.store._init_db()
        with cp.store._connect() as conn, self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO repo_leases(repo, client_class, approval_id, "
                         "created_at, expires_at, granted_by) VALUES "
                         "('github.com/a/b', 'sandbox', 'c', 0, 'soon', 'g')")


# ── the push surface ─────────────────────────────────────────────────────────

BRANCH = "refs/heads/task-1-widgets"
OLD, NEW, NEWER, ZERO = "a" * 40, "b" * 40, "c" * 40, "0" * 40
#: Two code units no UTF-8 string has, and a character that costs JSON the most.
LONE, ASTRAL = "\ud800", "\U0001f600"


def _push(**over):
    """The body of a well-formed ``POST /git/push``, as the git service would send it;
    ``ref``, ``old`` and ``new`` go on its one update."""
    update = {"ref": BRANCH, "old": OLD, "new": NEW}
    update.update({k: over.pop(k) for k in ("ref", "old", "new") if k in over})
    return {"client": CLASS_IP, "repo": REPO, "updates": [update],
            "default_branch": "trunk", "force": False, "commits": 3,
            "subjects": ["Add the widget", "Test it"],
            "diffstat": {"files": 4, "insertions": 10, "deletions": 2,
                         "paths": [{"path": "widget.py", "insertions": 9,
                                    "deletions": 2},
                                   {"path": "logo.png", "insertions": None,
                                    "deletions": None}]},
            **over}


def _push_rows():
    with cp.store._connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM push_approvals ORDER BY ts")]


def _set_push_rule(repo=REPO, client_class=CLASS):
    with cp.store._connect() as conn:
        rule_id = conn.execute(
            "INSERT INTO push_rules(repo, client_class, created_at) VALUES (?,?,0)",
            (repo, client_class)).lastrowid
        conn.commit()
    return rule_id


def _push_cards():
    return [c for c in cp.holds._pending_payload()["holds"] if c["kind"] == "push"]


class _PushCase(_CPTestCase):
    audits = True

    def setUp(self):
        super().setUp()
        saved = cp.holds.HOLD_TIMEOUT
        self.addCleanup(setattr, cp.holds, "HOLD_TIMEOUT", saved)
        for cap in ("MAX_PENDING", "MAX_WAITERS", "MAX_PENDING_PER_CLIENT"):
            self.addCleanup(setattr, cp.holds, cap, getattr(cp.holds, cap))
        cp.holds.HOLD_TIMEOUT = 5.0
        name = cp.ingest.GIT_PUSH_STREAM.name
        cp.ingest._owed.pop(name, None)
        self.addCleanup(cp.ingest._owed.pop, name, None)

    @staticmethod
    def _ask(**over):
        return cp.api_git.git_push(cp.api_git.GitPushRequest(**_push(**over)))

    @staticmethod
    def _owed():
        return cp.ingest._owed.get(cp.ingest.GIT_PUSH_STREAM.name, 0)

    @contextlib.contextmanager
    def _held(self, **over):
        """A push waiting on its card: yields (card, answers), once the card and its
        hold row are written; ``answers`` fills once it returns. Whatever is still
        pending at the end is denied."""
        before = {c["id"] for c in _push_cards()}
        answers = []
        thread = threading.Thread(target=lambda: answers.append(self._ask(**over)))
        thread.start()
        try:
            deadline = time.monotonic() + 5
            new = []
            while not new and time.monotonic() < deadline and thread.is_alive():
                audited = {r["approval_id"] for r in self._audit()}
                new = [c for c in _push_cards()
                       if c["id"] not in before and c["id"] in audited]
                time.sleep(0.01)
            self.assertEqual(len(new), 1, answers)
            yield new[0], answers
        finally:
            for card in _push_cards():
                if card["id"] not in before:
                    _resolve(card["id"], "deny_once")
            thread.join(5)
        self.assertFalse(thread.is_alive())

    @staticmethod
    def _audit():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, repo, client, client_class, actor, "
                "approval_id, reason FROM audit ORDER BY id")]

    def _refused(self, why, **over):
        """Ask, and hold the answer to a refusal at once: no card, no owed line, and
        one audited deny whose reason is the answer's. Returns the row."""
        before = len(self._audit())
        started = time.monotonic()
        answer = self._ask(**over)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual((answer.decision, answer.refusal, answer.result_token),
                         ("deny", "policy", None))
        self.assertIn(why, answer.reason)
        self.assertEqual(self._owed(), 0)
        rows = self._audit()[before:]
        self.assertEqual([(r["kind"], r["stage"], r["host"], r["reason"])
                          for r in rows],
                         [("deny", "git-push", "github.com", answer.reason)])
        return rows[0]


class PushHoldTests(_PushCase):
    """``POST /git/push`` with no push rule: every push held, for one answer that covers
    it alone."""

    WORDS = f"{BRANCH} {OLD}..{NEW} (fast-forward)"

    def test_each_answer_releases_the_push_and_is_audited(self):
        for action, decision, refusal, why in (
                ("allow_once", "allow", None, "human approval (this push only)"),
                ("deny_once", "deny", "policy", "human rejection (this push only)")):
            with self.subTest(action=action):
                _clear_all()
                with self._held() as (card, answers):
                    self.assertEqual(answers, [])
                    self.assertEqual(_resolve(card["id"], action).body,
                                     {"ok": True, "kind": "push", "outcome": decision,
                                      "repo": REPO, "ref": BRANCH})
                [answer] = answers
                self.assertEqual((answer.decision, answer.refusal, answer.id,
                                  answer.reason),
                                 (decision, refusal, card["id"], f"{self.WORDS}: {why}"))
                where = {"stage": "git-push", "host": "github.com", "repo": REPO,
                         "client": CLASS_IP, "client_class": CLASS,
                         "approval_id": card["id"]}
                self.assertEqual(self._audit(), [
                    {**where, "kind": "hold", "actor": None,
                     "reason": f"{self.WORDS}: held for approval"},
                    {**where, "kind": decision, "reason": answer.reason,
                     "actor": cp.provenance._actor(_FakeRequest())}])
                self.assertEqual(cp.holds._PENDING_EVENTS, {})
                self.assertEqual(cp.holds._GROUPS, {})
                self.assertEqual(_push_cards(), [])
                [row] = _push_rows()
                # Minted by the allow and handed over with it; a deny mints none.
                if decision == "allow":
                    self.assertRegex(answer.result_token, r"^[0-9a-f]{32}$")
                self.assertEqual(row["result_token"], answer.result_token)
                self.assertEqual(answer.result_token is not None, decision == "allow")

    def test_only_an_allow_owes_a_result_line(self):
        for action, owed in (("deny_once", 0), ("allow_once", 1)):
            with self.subTest(action=action):
                with self._held() as (card, _):
                    _resolve(card["id"], action)
                self.assertEqual(self._owed(), owed)

    def test_an_unanswered_push_default_denies(self):
        cp.holds.HOLD_TIMEOUT = 0.05
        answer = self._ask()
        self.assertEqual((answer.decision, answer.refusal, answer.result_token),
                         ("deny", "unanswered", None))
        [row] = _push_rows()
        self.assertEqual((row["status"], row["id"]), ("expired", answer.id))
        self.assertIsNotNone(row["resolved_at"])
        self.assertEqual(_push_cards(), [])
        self.assertEqual([(r["kind"], r["approval_id"], r["reason"])
                          for r in self._audit()],
                         [("hold", row["id"], f"{self.WORDS}: held for approval"),
                          ("deny", row["id"], f"{self.WORDS}: no decision within hold "
                                              f"timeout — default-deny")])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(self._owed(), 0)

    def test_the_waiter_that_wins_the_expiry_closes_the_card(self):
        # Before its slot is given back, so an identical push meanwhile raises a card of
        # its own rather than being refused by one already decided.
        cp.holds.HOLD_TIMEOUT = 0.05
        with mock.patch.object(cp.holds, "_release_hold"):
            self._ask()
        self.assertEqual(cp.holds._GROUPS, {})

    def test_a_wait_runs_to_the_cards_deadline_whatever_the_wall_clock_does(self):
        # Nothing joins a push, so the step comes between its own reservation and wait.
        reserve = cp.holds._reserve_hold
        for passed, step, left in CLOCK_CASES:
            with self.subTest(passed=passed, step=step):
                _clear_all()

                def reserve_then_step(*args, passed=passed, step=step, **kw):
                    slot = reserve(*args, **kw)
                    clock.pass_time(passed, step)
                    return slot

                with _clocked_holds() as (clock, waits), \
                        mock.patch.object(cp.holds, "_reserve_hold", reserve_then_step):
                    self._ask()
                    now = clock.wall
                self.assertEqual(waits, [left])
                [row] = _push_rows()
                self.assertEqual((row["status"], row["ts"], row["resolved_at"]),
                                 ("expired", now, now))

    def _assert_retired(self):
        [row] = _push_rows()
        self.assertEqual(row["status"], "expired")
        self.assertIsNotNone(row["resolved_at"])
        self.assertEqual([r for r in self._audit() if r["kind"] == "deny"], [
            {"kind": "deny", "stage": "git-push", "host": "github.com", "repo": REPO,
             "client": CLASS_IP, "client_class": CLASS, "actor": None,
             "approval_id": row["id"], "reason": f"{self.WORDS}: {ABANDONED}"}])
        self.assertEqual(_push_cards(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(cp.holds._GROUPS, {})
        self.assertEqual(self._owed(), 0)

    def test_a_failed_hold_audit_leaves_no_card(self):
        with _hold_audit_fails(), self.assertRaises(sqlite3.OperationalError):
            self._ask()
        self.assertEqual(_push_rows(), [])
        self.assertEqual(self._audit(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(cp.holds._GROUPS, {})

    def test_a_failed_expiry_retires_the_card(self):
        cp.holds.HOLD_TIMEOUT = 0.05
        with _one_expiry_fails("push_approvals"), \
                self.assertRaises(sqlite3.OperationalError):
            self._ask()
        self._assert_retired()

    def test_a_failed_push_gives_its_slot_back_before_its_card_is_retired(self):
        # So a retiring write that fails too cannot leak the slot.
        registered = []

        def retire(*args, **fields):
            registered.append(dict(cp.holds._PENDING_EVENTS))

        with mock.patch.object(cp.holds, "_retire_abandoned_card", retire), \
                _hold_audit_fails(), self.assertRaises(sqlite3.OperationalError):
            self._ask()
        self.assertEqual(registered, [{}])

    def test_a_push_allowed_before_the_failure_keeps_its_answer(self):
        cp.holds.HOLD_TIMEOUT = 0.05
        with _one_expiry_fails("push_approvals",
                               "UPDATE push_approvals SET status='allowed'"), \
                self.assertRaises(sqlite3.OperationalError):
            self._ask()
        self.assertEqual([r["status"] for r in _push_rows()], ["allowed"])
        self.assertEqual([r["kind"] for r in self._audit()], ["hold"])

    def test_a_push_that_ends_normally_retires_nothing(self):
        with mock.patch.object(cp.holds, "_retire_abandoned_card") as retire:
            for action in cp.api_approvals.PUSH_ACTIONS:
                with self._held() as (card, _):
                    _resolve(card["id"], action)
            cp.holds.HOLD_TIMEOUT = 0.05
            self.assertEqual(self._ask().refusal, "unanswered")
        self.assertEqual(sorted(r["status"] for r in _push_rows()),
                         ["allowed", "denied", "expired"])
        retire.assert_not_called()

    def test_the_answer_closes_the_card_before_its_waiter_wakes(self):
        for action in cp.api_approvals.PUSH_ACTIONS:
            with (self.subTest(action=action),
                  mock.patch.object(cp.holds, "_release_hold"),
                  self._held() as (card, _)):
                self.assertIn(card["id"], cp.holds._GROUPS.values())
                _resolve(card["id"], action)
                self.assertNotIn(card["id"], cp.holds._GROUPS.values())

    def test_the_glance_splits_answered_pushes_and_folds_retried_ones(self):
        # Two allows of one update are two grants, and so are their results. The holds
        # and denies fold: a retrying agent raises a card per try.
        allowed = []
        for action in ("allow_once", "allow_once", "deny_once", "deny_once"):
            with self._held() as (card, _):
                _resolve(card["id"], action)
            if action == "allow_once":
                allowed.append(card["id"])
        with cp.store._connect() as conn:
            for card_id in (*allowed, None, None):
                conn.execute(
                    "INSERT INTO audit(ts, kind, stage, host, status, approval_id) "
                    "VALUES (?, 'outcome', 'git-push-result', 'github.com', 'pushed', ?)",
                    (time.time(), card_id))
                # A fetch allowed under a card of its own is no push, and folds.
                conn.execute(
                    "INSERT INTO audit(ts, kind, stage, host, repo, approval_id) "
                    "VALUES (?, 'allow', 'git-advertise', 'github.com', ?, ?)",
                    (time.time(), REPO, card_id))
            conn.commit()
            rows = cp.audit.grouped(conn, 50, cp.audit.parse(), 500)
        fetches = [r["n"] for r in rows if r["stage"] == "git-advertise"]
        self.assertEqual(fetches, [4])
        self.assertEqual(sorted((r["kind"], r["n"]) for r in rows
                                if r["stage"] != "git-advertise"),
                         [("allow", 1), ("allow", 1), ("deny", 2), ("hold", 4),
                          ("outcome", 1), ("outcome", 1), ("outcome", 2)])

    def test_every_kind_of_update_gets_a_card(self):
        for name, over, words in (
                ("new branch", {"old": ZERO}, f"{BRANCH} {ZERO}..{NEW} (new branch)"),
                ("forced", {"force": True}, f"{BRANCH} {OLD}..{NEW} (force)"),
                ("sha256", {"old": "a" * 64, "new": "b" * 64},
                 f"{BRANCH} {'a' * 64}..{'b' * 64} (fast-forward)"),
                ("sha256, new branch", {"old": "0" * 64, "new": "b" * 64},
                 f"{BRANCH} {'0' * 64}..{'b' * 64} (new branch)"),
                ("near main", {"ref": "refs/heads/maintenance"}, "refs/heads/maintenance"),
                ("main as a last part", {"ref": "refs/heads/x/main"}, "refs/heads/x/main"),
                ("near the default", {"ref": "refs/heads/task-1-trunk"},
                 "refs/heads/task-1-trunk")):
            with self.subTest(name), self._held(**over) as (card, _):
                self.assertTrue(self._audit()[-1]["reason"].startswith(words))
                self.assertEqual((card["force"], card["new_branch"]),
                                 (name == "forced", "new branch" in name))

    def test_an_unclassified_client_gets_a_card_it_can_be_allowed_on(self):
        # Unlike a fetch's: allow-once needs no class to scope a grant to.
        for client in ("10.9.9.9", "not-an-address"):
            with self.subTest(client=client):
                with self._held(client=client) as (card, answers):
                    self.assertEqual((card["client"], card["client_class"]),
                                     (client, cp.policy.UNCLASSIFIED))
                    _resolve(card["id"], "allow_once")
                self.assertEqual(answers[0].decision, "allow")

    def test_a_push_already_waiting_is_refused_naming_its_card(self):
        # One card, one result: the second waiter of a joined card would push the same
        # commit again.
        with self._held() as (card, answers):
            row = self._refused(card["id"])
            self.assertEqual(row["approval_id"], card["id"])
            self.assertTrue(row["reason"].startswith(f"{self.WORDS}: "))
            self.assertEqual(self._ask().id, card["id"])
            # It took no worker, is no cap's refusal, and left the first one waiting.
            self.assertEqual(cp.holds._PENDING_WAITERS, {card["id"]: 1})
            self.assertEqual(cp.holds._SATURATION["count"], 0)
            self.assertEqual(answers, [])
            self.assertEqual(len(_push_rows()), 1)
        # Answered, the card no longer stands in the way.
        with self._held() as (again, _):
            self.assertNotEqual(again["id"], card["id"])

    def test_any_other_push_gets_a_card_of_its_own(self):
        others = ({"new": NEWER}, {"old": NEWER},
                  {"ref": "refs/heads/Task-1-widgets"}, {"repo": f"{REPO}-2"},
                  {"client": OTHER_IP})
        cp.holds.MAX_PENDING_PER_CLIENT = 0
        with self._held() as (first, _):
            for over in others:
                with self.subTest(over), self._held(**over) as (card, _):
                    self.assertNotEqual(card["id"], first["id"])

    def test_a_global_cap_of_zero_is_refused_as_policy_with_no_card(self):
        cp.holds.MAX_PENDING = 0
        self._refused("hold capacity exceeded (global cards, 0 at once; refuses every "
                      "hold) — fail-closed")
        self.assertEqual(_push_rows(), [])

    def test_over_a_cap_it_is_busy_and_audited_with_no_card(self):
        _repo_hold()
        cp.holds.MAX_PENDING = 1
        answer = self._ask()
        self.assertEqual((answer.decision, answer.refusal, answer.id),
                         ("deny", "busy", None))
        self.assertEqual(_push_rows(), [])
        [row] = self._audit()
        self.assertEqual((row["kind"], row["stage"], row["approval_id"], row["reason"]),
                         ("deny", "git-push", None, answer.reason))
        self.assertTrue(row["reason"].startswith(
            f"{self.WORDS}: hold capacity exceeded (global cards)"))
        self.assertEqual(cp.holds._SATURATION["last_host"], REPO)

    def test_a_repo_card_on_the_same_repo_is_never_met(self):
        _repo_hold()
        with self._held() as (card, _):
            self.assertNotEqual(card["id"], "repo-1")


class PushNoWideningTests(_PushCase):
    """No grant to fetch is one to push, nor a push rule one to fetch, and a push card
    grants nothing standing."""

    def test_a_fetch_allow_and_a_lease_leave_a_new_task_branch_held(self):
        # The one push a rule of its own could allow.
        _set_repo_rules([(REPO, "allow"), ("github.com/acme/*", "allow")])
        _set_repo_lease()
        with self._held(old=ZERO):
            pass

    def test_a_push_rule_leaves_a_fetch_held_and_an_upload_denied(self):
        _set_push_rule()
        upload = cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack", "upload")
        self.assertEqual((upload.decision, upload.refusal), ("deny", "policy"))
        cp.holds.HOLD_TIMEOUT = 0.05
        advertise = cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack",
                                             "advertise")
        self.assertEqual((advertise.decision, advertise.refusal), ("deny", "unanswered"))
        self.assertEqual([r["repo"] for r in _repo_rows("repo_approvals")], [REPO])

    def test_an_allow_rule_and_a_live_lease_leave_a_push_held(self):
        _set_repo_rules([(REPO, "allow"), ("github.com/acme/*", "allow")])
        _set_repo_lease()
        with self._held() as (card, answers):
            time.sleep(0.05)
            self.assertEqual(answers, [])
            self.assertEqual([c["id"] for c in _push_cards()], [card["id"]])

    def test_no_other_answer_is_taken_and_the_card_stays_pending(self):
        with self._held() as (card, _):
            for action, fields in (
                    ("allow_lease", {}), ("allow_persist", {}), ("deny_persist", {}),
                    ("allow", {}), ("deny", {}), ("allow_pinned", {"pins": ["ref"]}),
                    ("", {}), (None, {}),
                    ("allow_once", {"pattern": REPO}), ("allow_once", {"pins": ["ref"]}),
                    ("deny_once", {"pattern": REPO})):
                with self.subTest(action=action, **fields):
                    resp = _resolve(card["id"], action, **fields)
                    self.assertEqual(resp.status_code, 400)
                    if not fields:
                        self.assertEqual(resp.body["actions"],
                                         ["allow_once", "deny_once"])
                        self.assertTrue(resp.body["detail"].endswith(
                            "; the answer covers this push only and writes no rule"))
                    self.assertEqual(_push_rows()[0]["status"], "pending")
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("repo_leases")), ([], []))

    def test_an_answer_writes_no_rule_and_no_lease(self):
        with self._held(old=ZERO) as (card, _):
            self.assertTrue(_resolve(card["id"], " Allow_Once ").body["ok"])
        self.assertEqual(_repo_rows("push_rules"), [])
        self.assertEqual((_repo_rows("repo_rules"), _repo_rows("repo_leases")), ([], []))
        self.assertEqual(cp.holds._authorize_repo(
            CLASS_IP, REPO, "git-upload-pack", "upload").decision, "deny")

    def test_a_card_is_answered_once(self):
        with self._held() as (card, _):
            _resolve(card["id"], "allow_once")
        [before] = _push_rows()
        self.assertEqual(_resolve(card["id"], "deny_once").status_code, 409)
        self.assertEqual(_push_rows(), [before])

    def test_an_answer_that_loses_the_race_changes_nothing(self):
        # The waiter's expiry committed between the event lookup and the write.
        with self._held() as (card, _):
            with cp.store._connect() as conn:
                conn.execute("UPDATE push_approvals SET status='expired'")
                conn.commit()
            resp = _resolve(card["id"], "allow_once")
            self.assertEqual((resp.status_code, resp.body["detail"]),
                             (409, "raced — no longer pending"))
            [row] = _push_rows()
            self.assertEqual((row["status"], row["result_token"]), ("expired", None))
            cp.holds._PENDING_EVENTS[card["id"]].set()


def _write_at(test, moment, statement):
    """Until ``test`` ends, the first execution of a statement starting with ``moment``,
    on any connection the store opens, is preceded by ``statement`` on a connection of its
    own. Returns the list its outcome is put on: "landed", or "locked out"."""
    real, outcomes = cp.store._connect, []

    class Hooked:
        def __init__(self):
            self.conn = real()

        def __getattr__(self, name):
            return getattr(self.conn, name)

        def __enter__(self):
            self.conn.__enter__()
            return self

        def __exit__(self, *exc):
            return self.conn.__exit__(*exc)

        def execute(self, sql, *args):
            if sql.startswith(moment) and not outcomes:
                other = real()
                other.execute("PRAGMA busy_timeout = 50")
                try:
                    other.execute(statement)
                    other.commit()
                    outcomes.append("landed")
                except sqlite3.OperationalError:
                    outcomes.append("locked out")
                finally:
                    other.close()
            return self.conn.execute(sql, *args)

    patch = mock.patch.object(cp.store, "_connect", Hooked)
    patch.start()
    test.addCleanup(patch.stop)
    return outcomes


class PushRuleTests(_PushCase):
    """A push rule: a new task branch of its repo and class is allowed with no card, and
    every other push is answered as it is without the rule."""

    WORDS = f"{BRANCH} {ZERO}..{NEW} (new branch)"

    def setUp(self):
        super().setUp()
        self.rule = _set_push_rule()

    def _allowed(self, **over):
        """Ask, and hold the answer to an allow at once with no card."""
        before = len(self._audit())
        with mock.patch.object(cp.holds, "_reserve_hold",
                               side_effect=AssertionError("a hold slot was drawn")):
            answer = self._ask(**{"old": ZERO, **over})
        self.assertEqual((answer.decision, answer.refusal), ("allow", None))
        self.assertEqual(_push_cards(), [])
        self.assertEqual([r["kind"] for r in self._audit()[before:]], ["allow"])
        return answer

    def test_a_new_task_branch_is_allowed_with_no_card_and_names_the_rule(self):
        answer = self._allowed()
        reason = (f"{self.WORDS}: allowed by push rule {self.rule} (new task branch of "
                  f"{REPO} for {CLASS})")
        self.assertEqual(answer.reason, reason)
        self.assertEqual(self._audit(), [
            {"kind": "allow", "stage": "git-push", "host": "github.com", "repo": REPO,
             "client": CLASS_IP, "client_class": CLASS, "actor": None,
             "approval_id": answer.id, "reason": reason}])
        self.assertEqual(self._owed(), 1)
        [row] = _push_rows()
        body = _push()
        self.assertRegex(row["result_token"], r"^[0-9a-f]{32}$")
        self.assertEqual(row["resolved_at"], row["ts"])
        self.assertAlmostEqual(row.pop("ts"), time.time(), delta=30)
        row.pop("resolved_at")
        self.assertEqual(row, {
            "id": answer.id, "repo": REPO, "client": CLASS_IP, "client_class": CLASS,
            "ref": BRANCH, "old_sha": ZERO, "new_sha": NEW, "force": 0,
            "default_branch": "trunk", "commits": 3,
            "subjects": json.dumps(body["subjects"]), "files": 4, "insertions": 10,
            "deletions": 2, "paths": json.dumps(body["diffstat"]["paths"]),
            "status": "allowed", "resolved_by": None,
            "result_token": answer.result_token, "result_status": None,
            "result_reason": None})

    def test_what_counts_as_a_new_task_branch(self):
        for over in ({}, {"old": "0" * 64, "new": "b" * 64},
                     {"ref": "refs/heads/task-779-push-rule"}, {"ref": "refs/heads/task-x"},
                     {"ref": "refs/heads/task-7"}, {"ref": "refs/heads/task--"},
                     {"repo": "GitHub.com/Acme/Widgets.git"}):
            with self.subTest(over):
                self._allowed(**over)

    def test_any_other_push_still_gets_a_card(self):
        # Every one is a new task branch the rule covers, but for the one thing named.
        cp.holds.MAX_PENDING_PER_CLIENT = 0
        mcp = "172.28.0.9"
        self.assertEqual(cp.policy._client_class(mcp), "mcp")
        for name, over in (
                ("a fast-forward", {"old": OLD}),
                ("a force", {"old": OLD, "force": True}),
                ("a forced new branch", {"force": True}),
                ("another name", {"ref": "refs/heads/topic"}),
                ("an upper-case letter", {"ref": "refs/heads/Task-1-x"}),
                ("an upper-case letter in the slug", {"ref": "refs/heads/task-1-X"}),
                ("nothing after the prefix", {"ref": "refs/heads/task-"}),
                ("no hyphen", {"ref": "refs/heads/task1"}),
                ("a slash", {"ref": "refs/heads/task-1/x"}),
                ("a slash before", {"ref": "refs/heads/x/task-1-x"}),
                ("a dot", {"ref": "refs/heads/task-1.x"}),
                ("an underscore", {"ref": "refs/heads/task-1_x"}),
                ("a non-ASCII digit", {"ref": "refs/heads/task-\u0661"}),
                ("another repo", {"repo": f"{REPO}-2"}),
                ("another repo of the owner", {"repo": "github.com/acme/gadgets"}),
                ("another class", {"client": mcp}),
                ("an unclassified client", {"client": "10.9.9.9"}),
                ("a client that is no address", {"client": "not-an-address"})):
            with self.subTest(name), self._held(**{"old": ZERO, **over}):
                pass

    def test_what_is_refused_is_refused_under_a_rule_too(self):
        for name, why, over in (
                ("main", "main and the default branch", {"ref": "refs/heads/main"}),
                ("a default branch with a task's name", "main and the default branch",
                 {"default_branch": "task-1-widgets"}),
                ("a tag", "only a branch", {"ref": "refs/tags/task-1-x"}),
                ("a deletion", "may not delete a branch", {"new": ZERO}),
                ("an unreadable card", "the commit count is not", {"commits": None})):
            with self.subTest(name):
                self._refused(why, **{"old": ZERO, **over})
        self.assertEqual(_push_rows(), [])

    def test_a_rule_for_another_class_or_repo_answers_neither(self):
        cp.api_repos.revoke_push_rule(self.rule, _FakeRequest())
        _set_push_rule(client_class="mcp")
        _set_push_rule(repo=f"{REPO}-2")
        with self._held(old=ZERO):
            pass

    def test_a_revoked_rule_stops_the_next_push(self):
        self._allowed()
        self.assertEqual(cp.api_repos.revoke_push_rule(
            self.rule, _FakeRequest()).status_code, 200)
        with self._held(old=ZERO, new=NEWER):
            pass

    def test_a_revoke_before_the_decisions_transaction_stops_the_push(self):
        # The question has arrived; the rule goes before the decision reads it.
        outcomes = _write_at(self, "BEGIN IMMEDIATE", "DELETE FROM push_rules")
        with self._held(old=ZERO):
            self.assertEqual(outcomes, ["landed"])

    def test_no_revoke_lands_between_the_rules_read_and_the_allow(self):
        outcomes = _write_at(self, "INSERT INTO push_approvals", "DELETE FROM push_rules")
        self.assertEqual(self._ask(old=ZERO).decision, "allow")
        self.assertEqual(outcomes, ["locked out"])

    def test_a_push_the_rule_does_not_cover_leaves_no_transaction_open(self):
        with self._held(old=ZERO, repo=f"{REPO}-2"):
            _set_push_rule(repo=f"{REPO}-3")

    def test_two_identical_pushes_are_two_grants(self):
        first, second = self._allowed(), self._allowed()
        self.assertNotEqual(first.id, second.id)
        self.assertNotEqual(first.result_token, second.result_token)
        self.assertEqual({r["id"]: r["result_token"] for r in _push_rows()},
                         {first.id: first.result_token, second.id: second.result_token})
        with cp.store._connect() as conn:
            rows = cp.audit.grouped(conn, 50, cp.audit.parse(), 500)
        self.assertEqual([(r["kind"], r["n"]) for r in rows], [("allow", 1), ("allow", 1)])

    def test_a_cap_that_refuses_every_hold_does_not_stop_a_push_nothing_holds(self):
        cp.holds.MAX_PENDING = cp.holds.MAX_WAITERS = 0
        self._allowed()

    def test_a_card_already_waiting_is_left_to_its_answer(self):
        cp.api_repos.revoke_push_rule(self.rule, _FakeRequest())
        with self._held(old=ZERO) as (card, answers):
            self.assertEqual(_create_push_rule(REPO).status_code, 201)
            self.assertEqual([c["id"] for c in _push_cards()], [card["id"]])
            self.assertEqual(answers, [])


def _create_push_rule(repo, client_class=CLASS):
    return cp.api_repos.create_push_rule(
        cp.api_repos.PushRuleCreateRequest(repo=repo, client_class=client_class),
        _FakeRequest())


class PushRulesApiTests(_CPTestCase):
    """``/api/git/push-rules``: created, listed and revoked, each write audited."""

    audits = True

    @staticmethod
    def _audit():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, repo, actor, reason FROM audit ORDER BY id")]

    def test_create_writes_the_normalised_rule_and_audits_its_actor(self):
        resp = _create_push_rule(" GitHub.com/ACME/Widgets.git ", f" {CLASS.upper()} ")
        [rule] = _repo_rows("push_rules")
        self.assertEqual((resp.status_code, resp.body), (201, {
            "ok": True, "created": True, "already_present": False, "id": rule["id"],
            "repo": REPO, "client_class": CLASS}))
        self.assertAlmostEqual(rule.pop("created_at"), time.time(), delta=30)
        self.assertEqual(rule, {"id": rule["id"], "repo": REPO, "client_class": CLASS})
        self.assertEqual(self._audit(), [
            {"kind": "create", "stage": "git-policy", "host": "github.com", "repo": REPO,
             "actor": cp.provenance._actor(_FakeRequest()),
             "reason": f"push rule {rule['id']} created; for client class {CLASS}, a push "
                       f"that creates a task branch of {REPO} needs no card"}])

    def test_the_same_rule_twice_writes_once(self):
        first = _create_push_rule(REPO)
        [rule] = _repo_rows("push_rules")
        again = _create_push_rule(REPO)
        self.assertEqual((again.status_code, again.body), (200, {
            "ok": True, "created": False, "already_present": True,
            "id": first.body["id"], "repo": REPO, "client_class": CLASS}))
        self.assertEqual(_repo_rows("push_rules"), [rule])
        self.assertEqual(len(self._audit()), 1)
        # Another class, or another repo, is another rule.
        self.assertEqual(_create_push_rule(REPO, "mcp").status_code, 201)
        self.assertEqual(_create_push_rule(f"{REPO}-2").status_code, 201)

    def test_a_second_create_cannot_land_between_the_look_and_the_write(self):
        # It would take the UNIQUE key, and this create would answer a 500.
        outcomes = _write_at(
            self, "INSERT INTO push_rules",
            f"INSERT INTO push_rules(repo, client_class, created_at) "  # noqa: S608
            f"VALUES ('{REPO}', '{CLASS}', 0)")
        self.assertEqual(_create_push_rule(REPO).status_code, 201)
        self.assertEqual(outcomes, ["locked out"])
        self.assertEqual(len(_repo_rows("push_rules")), 1)

    def test_create_refuses_what_names_no_one_repo_or_no_class(self):
        for repo in ("github.com/acme/*", "github.com/*/*", "github.com/acme",
                     "gitlab.com/acme/widgets", "", None, 5, "github.com/acme/w\ud800"):
            with self.subTest(repo=repo):
                resp = _create_push_rule(repo)
                self.assertEqual(resp.status_code, 400)
                self.assertFalse(resp.body["ok"])
        for client_class in ("sandox", "", None, cp.policy.UNCLASSIFIED):
            with self.subTest(client_class=client_class):
                resp = _create_push_rule(REPO, client_class)
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(resp.body["client_classes"],
                                 list(cp.policy._class_names()))
                self.assertIn("push rules can be scoped to", resp.body["detail"])
        self.assertEqual((_repo_rows("push_rules"), self._audit()), ([], []))

    def test_the_rules_are_listed_by_class_then_repo(self):
        for repo, client_class in ((f"{REPO}-2", CLASS), (REPO, CLASS), (REPO, "mcp")):
            _set_push_rule(repo, client_class)
        rows = cp.api_repos.api_push_rules()
        self.assertEqual([(r["client_class"], r["repo"]) for r in rows],
                         [("mcp", REPO), (CLASS, REPO), (CLASS, f"{REPO}-2")])
        self.assertEqual({frozenset(r) for r in rows},
                         {frozenset(("id", "repo", "client_class", "created_at"))})

    def test_revoke_deletes_that_rule_and_audits_its_actor(self):
        rule_id = _create_push_rule(REPO).body["id"]
        _create_push_rule(f"{REPO}-2")
        resp = cp.api_repos.revoke_push_rule(rule_id, _FakeRequest(peer="172.31.0.9"))
        self.assertEqual((resp.status_code, resp.body),
                         (200, {"ok": True, "repo": REPO, "client_class": CLASS}))
        self.assertEqual([r["repo"] for r in _repo_rows("push_rules")], [f"{REPO}-2"])
        self.assertEqual(self._audit()[-1], {
            "kind": "revoke", "stage": "git-policy", "host": "github.com", "repo": REPO,
            "actor": cp.provenance._actor(_FakeRequest(peer="172.31.0.9")),
            "reason": f"push rule {rule_id} revoked; for client class {CLASS}, a push "
                      f"that creates a task branch of {REPO} is held for approval"})

    def test_revoking_an_unknown_rule_is_a_404(self):
        _set_push_rule()
        for rule_id in (999, 2**63, -2**63 - 1):
            with self.subTest(rule_id=rule_id):
                resp = cp.api_repos.revoke_push_rule(rule_id, _FakeRequest())
                self.assertEqual(resp.status_code, 404)
        self.assertEqual((len(_repo_rows("push_rules")), self._audit()), (1, []))

    def test_a_revoked_id_is_never_given_to_a_later_rule(self):
        # A stale page's revoke, or an old audit row, would then name the wrong rule.
        first = _create_push_rule(REPO).body["id"]
        cp.api_repos.revoke_push_rule(first, _FakeRequest())
        second = _create_push_rule(f"{REPO}-2").body["id"]
        self.assertNotEqual(first, second)
        self.assertEqual(cp.api_repos.revoke_push_rule(
            first, _FakeRequest()).status_code, 404)


class PushRulesTableTests(_FreshStoreTestCase):
    """``push_rules`` is a new table, so ``_init_db`` creates it on a store from before it
    and no step does: the version stays, and an older image can still open the store."""

    def test_a_current_store_without_it_gains_it_empty_and_keeps_its_version(self):
        self._use_store("push-rules.db")
        cp.store._init_db()
        with cp.store._connect() as conn:
            fresh = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='push_rules'").fetchone()[0]
            conn.execute("DROP TABLE push_rules")
            conn.commit()
        cp.store._init_db()
        with cp.store._connect() as conn:
            ddl = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='push_rules'").fetchone()
            count = conn.execute("SELECT COUNT(*) FROM push_rules").fetchone()[0]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual((ddl[0] if ddl else None, count, version),
                         (fresh, 0, cp.store.SCHEMA_VERSION))
        self.assertEqual(cp.store._STEPS[-1][0], cp.store.SCHEMA_VERSION)
        self.assertFalse(any("push_rules" in label for _, label, _ in cp.store._STEPS))

    def test_a_class_has_one_rule_per_repo(self):
        self._use_store("push-rules-unique.db")
        cp.store._init_db()
        sql = "INSERT INTO push_rules(repo, client_class, created_at) VALUES (?,?,0)"
        with cp.store._connect() as conn:
            conn.execute(sql, (REPO, "a"))
            conn.execute(sql, (REPO, "b"))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(sql, (REPO, "a"))


class PushRefusalTests(_PushCase):
    """What is refused whatever the push claims about itself, with no card."""

    def tearDown(self):
        self.assertEqual(_push_rows(), [])
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        super().tearDown()

    def test_a_protected_ref_is_never_held(self):
        protected = "main and the default branch are never pushed to"
        for ref, default in (("refs/heads/main", "trunk"), ("refs/heads/MAIN", "trunk"),
                             ("refs/heads/trunk", "trunk"), ("refs/heads/Trunk", "trunk"),
                             ("refs/heads/trunk", "Trunk"), ("refs/heads/main", "main"),
                             # KELVIN SIGN, which case-folds to `k`.
                             ("refs/heads/trun\u212a", "trunk")):
            with self.subTest(ref=ref, default=default):
                row = self._refused(protected, ref=ref, default_branch=default)
                self.assertTrue(row["reason"].startswith(f"{ref} {OLD}..{NEW} (fast-"))
                self.assertIsNone(row["approval_id"])

    def test_anything_but_a_branch_is_refused(self):
        for ref in ("refs/tags/v1", "refs/notes/x", "refs/head/x", "HEAD", "main",
                    "Refs/Heads/x", "", " refs/heads/x"):
            with self.subTest(ref=ref):
                self._refused("only a branch", ref=ref)

    def test_a_deletion_is_refused(self):
        for new in (ZERO, "0" * 64):
            with self.subTest(new=new):
                self._refused("may not delete a branch", new=new)
        self._refused("may not delete a branch", old=ZERO, new=ZERO)

    def test_one_update_and_only_one(self):
        one = {"ref": BRANCH, "old": OLD, "new": NEW}
        two = [one, {**one, "ref": "refs/heads/other"}]
        row = self._refused("one ref update, not 2", updates=two)
        self.assertTrue(row["reason"].startswith(
            f"{BRANCH} {OLD}..{NEW} (fast-forward) and 1 more: "))
        self._refused("one ref update, not 0", updates=[])
        for updates in (None, one, "x", [one, "x"], ["x"], 5):
            with self.subTest(updates=updates):
                self._refused("not a list of objects", updates=updates)
        for update in ({"ref": BRANCH, "old": OLD}, {**one, "extra": 1}, {}):
            with self.subTest(update=update):
                self._refused("exactly ref, old and new", updates=[update])

    def test_a_name_git_would_not_take_is_refused(self):
        for name in ("", "a b", "a..b", "a~1", "a^", "a:b", "a?", "a*", "a[b", "a\\b",
                     "a@{b", "/a", "a/", "a//b", ".a", "a/.b", "a.", "a.lock",
                     "a.lock/b", "-a", "a\tb", "a\x7f", "a\u202eb", "a\u2028b"):
            with self.subTest(name=name):
                self._refused("not a well-formed branch name", ref=f"refs/heads/{name}")
                if name:
                    self._refused("default branch is missing or is not",
                                  default_branch=name)

    def test_a_name_git_takes_is_not(self):
        for name in ("a", "a.b", "a-b", "a/b.c", "@", "a@b", "a{b", "a.locks", "caf\u00e9"):
            with self.subTest(name=name):
                self.assertTrue(cp.holds._is_branch(name))

    def test_without_a_usable_default_branch_nothing_is_held(self):
        for default in (None, "", "refs/heads/trunk", "REFS/heads/trunk", 5, ["trunk"],
                        "t" * 256):
            with self.subTest(default=default):
                self._refused("default branch is missing or is not a short",
                              default_branch=default)

    def test_a_malformed_sha_is_refused(self):
        for bad in ("A" * 40, "a" * 39, "a" * 41, "a" * 63, "g" * 40, "", "a" * 40 + "\n"):
            for end in ("old", "new"):
                with self.subTest(end=end, bad=bad):
                    self._refused("the SHAs are not two of 40", **{end: bad})
                    # Both ends alike, so no difference in length gives it away.
                    self._refused("the SHAs are not two of 40", old=bad, new=bad)
        # A SHA-1 with a tail that is not hex, as long as the SHA-256 beside it.
        for end, other in (("old", "new"), ("new", "old")):
            with self.subTest(end=end):
                self._refused("the SHAs are not two of 40",
                              **{end: "a" * 40 + "z" * 24, other: "b" * 64})
        # One repo has one hash.
        self._refused("the SHAs are not two of 40", old="a" * 64)
        self._refused("the SHAs are not two of 40", old=ZERO, new="b" * 64)
        for bad in (None, 5, [NEW]):
            for end in ("old", "new"):
                with self.subTest(end=end, bad=bad):
                    self._refused("a SHA is not a string", **{end: bad})

    def test_a_wrongly_typed_field_is_an_audited_deny(self):
        for bad in ("yes", None, 1, 0):
            with self.subTest(force=bad):
                self._refused("force is not true or false", force=bad)
        for bad in (True, "3", None, -1, 1.0, 1 << 63):
            with self.subTest(commits=bad):
                self._refused("the commit count is not", commits=bad)
        for bad in (None, "Add", "", {"a": 1}, {}, [5], [None], ["Add", 5]):
            with self.subTest(subjects=bad):
                self._refused("the subjects are not", subjects=bad)
        for bad in (5, ["x"], {}):
            with self.subTest(client=bad):
                self.assertIsNone(self._refused("the client is not", client=bad)["client"])
        for bad in (None, 5, "gitlab.com/acme/widgets", "github.com/acme/../widgets"):
            with self.subTest(repo=bad):
                row = self._refused("", repo=bad)
                self.assertEqual(row["repo"], bad if isinstance(bad, str) else None)

    def test_a_malformed_diffstat_is_refused(self):
        good = _push()["diffstat"]
        for name, bad in (("not an object", [good]), ("missing", None),
                          ("a key short", {k: good[k] for k in good if k != "paths"}),
                          ("a key more", {**good, "x": 1}),
                          *((f"{k} {v!r}", {**good, k: v})
                            for k in ("files", "insertions", "deletions")
                            for v in (True, "3", None, -1))):
            with self.subTest(name):
                self._refused("the diffstat is not", diffstat=bad)
        path = {"path": "a", "insertions": 1, "deletions": 1}
        for name, bad in (("not a list", path), ("an empty object", {}), ("a number", 5),
                          ("not objects", ["a"]), ("numbers", [5]),
                          ("a key short", [{"path": "a", "insertions": 1}]),
                          ("a key more", [{**path, "x": 1}]),
                          ("path no string", [{**path, "path": None}]),
                          ("one of two bad", [path, {**path, "deletions": True}]),
                          ("insertions", [{**path, "insertions": "1"}]),
                          ("deletions", [{**path, "deletions": -1}])):
            with self.subTest(name):
                self._refused("the diffstat's paths are not",
                              diffstat={**good, "paths": bad})

    def test_over_a_cap_is_malformed(self):
        good, h = _push()["diffstat"], cp.holds
        path = {"path": "a", "insertions": 1, "deletions": 1}
        self._refused("the client is not", client="1" * (h.PUSH_CLIENT_MAX + 1))
        self._refused("the ref is not a string of at most",
                      ref="refs/heads/" + "a" * (h.PUSH_REF_MAX - 10))
        self._refused("the ref is not a string", ref=None)
        self._refused("the subjects are not", subjects=["s"] * (h.PUSH_SUBJECTS_MAX + 1))
        self._refused("the subjects are not", subjects=["s" * (h.PUSH_SUBJECT_MAX + 1)])
        self._refused("the diffstat's paths are not",
                      diffstat={**good, "paths": [path] * (h.PUSH_PATHS_MAX + 1)})
        self._refused("the diffstat's paths are not", diffstat={
            **good, "paths": [{**path, "path": "p" * (h.PUSH_PATH_MAX + 1)}]})

    def test_a_lone_surrogate_anywhere_is_refused(self):
        good = _push()["diffstat"]
        path = {"path": f"a{LONE}", "insertions": 1, "deletions": 1}
        for name, over in (("client", {"client": LONE}), ("repo", {"repo": REPO + LONE}),
                           ("ref", {"ref": BRANCH + LONE}), ("old", {"old": LONE}),
                           ("new", {"new": LONE}), ("default", {"default_branch": LONE}),
                           ("force", {"force": LONE}), ("commits", {"commits": LONE}),
                           ("subject", {"subjects": ["ok", LONE]}),
                           ("path", {"diffstat": {**good, "paths": [path]}}),
                           ("a key", {"diffstat": {**good, LONE: 1}})):
            with self.subTest(name):
                self._refused(cp.store.UNENCODABLE, **over)

    def test_a_value_nested_past_any_recursion_is_an_audited_deny(self):
        deep = []
        for _ in range(100_000):
            deep = [deep]
        for over in ({"ref": deep}, {"old": deep}, {"force": deep}, {"updates": deep},
                     {"client": deep}, {"repo": deep}, {"subjects": deep},
                     {"diffstat": deep}, {"commits": 10 ** 5000}):
            with self.subTest(field=next(iter(over))):
                self._refused("", **over)

    def test_a_reason_quotes_and_cuts_what_it_cannot_read(self):
        row = self._refused("only a branch", ref="refs/tags/v 1\nAUDIT allow", force=True)
        self.assertTrue(row["reason"].startswith(
            f"'refs/tags/v 1\\nAUDIT allow' '{OLD}'..'{NEW}' (force: true): "))
        row = self._refused("the ref is not a string", ref="r" * 9000)
        self.assertLess(len(row["reason"]), 600)
        row = self._refused("a SHA is not a string", old=None, new=[1], force=None)
        self.assertTrue(row["reason"].startswith(
            f"'{BRANCH}' null..a value of type list (force: null): "))
        # An update that reads well is still quoted when its force does not.
        row = self._refused("force is not true or false", force=1)
        self.assertTrue(row["reason"].startswith(
            f"'{BRANCH}' '{OLD}'..'{NEW}' (force: a value of type int): "))
        row = self._refused("not a list of objects", updates="x")
        self.assertTrue(row["reason"].startswith("a push with no readable ref update: "))


class PushRouteTests(_PushCase):
    """The route's own part: what it passes on, and what its models admit."""

    def test_every_field_reaches_the_card(self):
        with self._held(force=True) as (card, _):
            [listed] = _push_cards()
            ts = listed.pop("ts")
            self.assertIsInstance(ts, float)
            body = _push()
            self.assertEqual(listed, {
                "id": card["id"], "kind": "push", "requests": 1, "repo": REPO,
                "client": CLASS_IP, "client_class": CLASS, "ref": BRANCH,
                "branch": "task-1-widgets", "new_branch": False, "old_sha": OLD,
                "new_sha": NEW, "force": True, "default_branch": "trunk", "commits": 3,
                "subjects": body["subjects"], "subjects_left": 1, "files": 4,
                "insertions": 10, "deletions": 2, "paths": body["diffstat"]["paths"],
                "paths_left": 2})
            self.assertIs(listed["force"], True)

    def test_the_repo_is_normalised_on_the_card_and_in_the_trail(self):
        with self._held(repo="GitHub.com/Acme/Widgets.git") as (card, _):
            self.assertEqual(card["repo"], REPO)
            self.assertEqual([r["repo"] for r in self._audit()], [REPO])
            # And so in what makes two pushes the same.
            self._refused(card["id"], repo=REPO)

    def test_a_count_below_its_list_leaves_nothing_out(self):
        stat = {**_push()["diffstat"], "files": 0}
        with self._held(commits=0, diffstat=stat) as (card, _):
            self.assertEqual((card["subjects_left"], card["paths_left"]), (0, 0))

    def test_the_handler_is_sync(self):
        # A held push blocks its worker; an async handler would block every listener.
        self.assertFalse(inspect.iscoroutinefunction(cp.api_git.git_push))

    def test_every_request_field_is_typed_object_and_may_be_absent(self):
        # The pydantic stub validates nothing, so a stricter model would pass every
        # refusal test here and answer 422, unaudited, in the image.
        model = cp.api_git.GitPushRequest
        self.assertEqual(model.__annotations__, dict.fromkeys(_push(), "object"))
        for field in model.__annotations__:
            self.assertIsNone(getattr(model, field))
        answer = cp.api_git.git_push(model())
        self.assertEqual((answer.decision, answer.refusal), ("deny", "policy"))

    def test_the_largest_question_fits_the_listeners_body_cap(self):
        h, count = cp.holds, 2 ** 63 - 1
        body = _push(
            client=ASTRAL * h.PUSH_CLIENT_MAX, repo=f"github.com/{'o' * 39}/{'r' * 104}",
            ref=ASTRAL * h.PUSH_REF_MAX, old="a" * 64, new="b" * 64,
            default_branch=ASTRAL * h.PUSH_REF_MAX, commits=count,
            subjects=[ASTRAL * h.PUSH_SUBJECT_MAX] * h.PUSH_SUBJECTS_MAX,
            diffstat={"files": count, "insertions": count, "deletions": count,
                      "paths": [{"path": ASTRAL * h.PUSH_PATH_MAX, "insertions": count,
                                 "deletions": count}] * h.PUSH_PATHS_MAX})
        size = len(json.dumps(body))
        self.assertLess(size, cp.GIT_BODY_MAX)
        # The caps it is built from are the ones enforced: at each, it is accepted.
        self.assertIsNone(h._push_detail_error(False, count, body["subjects"],
                                               body["diffstat"]))
        self.assertTrue(h._is_text(body["client"], h.PUSH_CLIENT_MAX))
        ref = "refs/heads/" + ASTRAL * (h.PUSH_REF_MAX - 11)
        self.assertIsNone(h._push_error([{"ref": ref, "old": OLD, "new": NEW}],
                                        ASTRAL * h.PUSH_REF_MAX))

    def test_status_counts_pending_pushes(self):
        self.assertIn(" 0 pending push approvals", cp.api_views.status())
        with self._held():
            self.assertIn(" 1 pending push approvals", cp.api_views.status())
        self.assertIn(" 0 pending push approvals", cp.api_views.status())

    def test_the_queue_places_a_push_by_its_age(self):
        with self._held() as (card, _):
            with cp.store._connect() as conn:
                conn.execute("UPDATE push_approvals SET ts=ts-600")
                conn.commit()
            _repo_hold()
            _hold("example.com", "hold-1")
            self.assertEqual([c["id"] for c in cp.holds._pending_payload()["holds"]],
                             [card["id"], "repo-1", "hold-1"])


class UnreadablePushListTests(_PushCase):
    """A pending push whose stored ``subjects`` or ``paths`` was edited by hand or
    corrupted costs its own card that list, served as null and never as empty; not the
    queue, its stream, the other cards or the push's answer."""

    COLUMNS = ("subjects", "paths")

    def setUp(self):
        super().setUp()
        _hold("example.com", "hold-1")
        cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})

    @staticmethod
    def _entry(column, text="x"):
        return text if column == "subjects" else {
            "path": text, "insertions": 1, "deletions": None}

    @staticmethod
    def _store(column, value, placeholder="?"):
        with cp.store._connect() as conn:
            conn.execute(f"UPDATE push_approvals SET {column}={placeholder} "  # noqa: S608
                         f"WHERE status='pending'", (value,))
            conn.commit()

    @staticmethod
    def _queue():
        """The queue's cards by id, once it has serialised as the stream sends it, and
        as strictly as the route's encoder and the page's parser read it between them:
        no lone surrogate, no NaN."""
        payload = cp.holds._pending_payload()
        json.dumps(payload)
        json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return {card["id"]: card for card in payload["holds"]}

    def _assert_only_these_are_null(self, before, push_id, *columns):
        null = {key: None for c in columns for key in (c, f"{c}_left")}
        self.assertEqual(self._queue(),
                         {**before, push_id: {**before[push_id], **null}})

    def test_a_list_that_cannot_be_read_is_null_on_its_card_alone(self):
        with self._held() as (card, _):
            before = self._queue()
            self.assertEqual(sorted(c["kind"] for c in before.values()),
                             ["egress", "push", "tool"])
            for column in self.COLUMNS:
                entry, limit = self._entry(column), {
                    "subjects": cp.holds.PUSH_SUBJECT_MAX,
                    "paths": cp.holds.PUSH_PATH_MAX}[column]
                most = {"subjects": cp.holds.PUSH_SUBJECTS_MAX,
                        "paths": cp.holds.PUSH_PATHS_MAX}[column]
                deep, good = "[" * 200000, json.dumps([entry])
                for name, value, *placeholder in (
                        ("deep text", deep), ("deep blob", deep.encode()),
                        ("not JSON", "x"), ("empty text", ""), ("null", "null"),
                        ("a number", "5"), ("a string", '"abc"'),
                        ("an object", '{"a": 1}'), ("an empty object", "{}"),
                        ("a wrong entry", json.dumps([entry, 1])),
                        ("NaN", "[NaN]"),
                        ("a lone surrogate", json.dumps([self._entry(column, LONE)])),
                        ("an entry over the cap",
                         json.dumps([self._entry(column, "x" * (limit + 1))])),
                        ("too many entries", json.dumps([entry] * (most + 1))),
                        # A list under a lenient decode, so only a strict one refuses it.
                        ("a blob not UTF-8", good.replace("x", "\xff").encode("latin-1")),
                        ("a UTF-16 blob", good.encode("utf-16")),
                        ("text not UTF-8", b"\xff", "CAST(? AS TEXT)")):
                    with self.subTest(column=column, value=name):
                        self._store(column, value, *placeholder)
                        self._assert_only_these_are_null(before, card["id"], column)
                self._store(column, json.dumps(card[column]))
                self.assertEqual(self._queue(), before)

    def test_a_list_too_deep_for_the_parser_is_null_on_its_card_alone(self):
        with self._held() as (card, _):
            before = self._queue()
            for column in self.COLUMNS:
                marked = [self._entry(column, "too-deep")]
                for value in (json.dumps(marked), json.dumps(marked).encode()):
                    with self.subTest(column=column, type=type(value).__name__):
                        self._store(column, value)
                        # It reads, so it is the raise that costs the card its list.
                        self.assertEqual(self._queue()[card["id"]][column], marked)
                        with mock.patch.object(cp.policy.json, "loads",
                                               _loads_recursing_on("too-deep")):
                            self._assert_only_these_are_null(before, card["id"], column)
                self._store(column, json.dumps(card[column]))

    def test_both_lists_unreadable_leave_the_card_listed(self):
        with self._held() as (card, _):
            before = self._queue()
            for column in self.COLUMNS:
                self._store(column, "x")
            self._assert_only_these_are_null(before, card["id"], *self.COLUMNS)

    def test_an_empty_list_is_served_empty_with_its_whole_count(self):
        with self._held() as (card, _):
            for column in self.COLUMNS:
                self._store(column, "[]")
            listed = self._queue()[card["id"]]
            self.assertEqual((listed["subjects"], listed["subjects_left"]), ([], 3))
            self.assertEqual((listed["paths"], listed["paths_left"]), ([], 4))

    def test_a_utf8_blob_of_a_list_is_that_list(self):
        with self._held() as (card, _):
            before = self._queue()
            for column in self.COLUMNS:
                value = [self._entry(column, "caf\u00e9"), self._entry(column)]
                self._store(column, json.dumps(value, ensure_ascii=False).encode())
                before[card["id"]][column] = value
            self.assertEqual(self._queue(), before)

    def test_such_a_card_is_still_answered(self):
        for action, decision in (("allow_once", "allow"), ("deny_once", "deny")):
            with self.subTest(action=action):
                with self._held() as (card, answers):
                    for column in self.COLUMNS:
                        self._store(column, "x")
                    self.assertTrue(_resolve(card["id"], action).body["ok"])
                [answer] = answers
                self.assertEqual((answer.decision, answer.id), (decision, card["id"]))
                self.assertEqual(answer.result_token is not None, decision == "allow")
                self.assertNotIn(card["id"], self._queue())

    def test_the_largest_question_is_served_back_unchanged(self):
        # The reader is never stricter than the intake.
        h, count = cp.holds, 2 ** 63 - 1
        subjects = [ASTRAL * h.PUSH_SUBJECT_MAX] * h.PUSH_SUBJECTS_MAX
        counts = (count, 0, None)
        paths = [{"path": ASTRAL * h.PUSH_PATH_MAX, "insertions": counts[i % 3],
                  "deletions": counts[i // 3 % 3]} for i in range(h.PUSH_PATHS_MAX)]
        stat = {"files": count, "insertions": count, "deletions": count, "paths": paths}
        with self._held(commits=count, subjects=subjects, diffstat=stat) as (card, _):
            listed = self._queue()[card["id"]]
            self.assertEqual((listed["subjects"], listed["paths"]), (subjects, paths))
            self.assertEqual((listed["subjects_left"], listed["paths_left"]),
                             (count - len(subjects), count - len(paths)))


class PushSurfaceMigrationTests(_FreshStoreTestCase):
    """v20: ``push_approvals`` and its indexes, created empty."""

    def _v19_store(self, name):
        self._use_store(name)
        cp.store._init_db()
        with cp.store._connect() as conn:
            conn.execute("DROP TABLE push_approvals")
            conn.execute("INSERT INTO repo_rules(pattern, action, source, created_at, "
                         "client_class) VALUES ('github.com/a/b', 'allow', 'operator', "
                         "1.0, 'sandbox')")
            conn.execute("PRAGMA user_version = 19")
            conn.commit()

    @staticmethod
    def _shape():
        with cp.store._connect() as conn:
            return sorted(tuple(r) for r in conn.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE tbl_name='push_approvals'"))

    def test_v20_is_the_twentieth_step(self):
        self.assertEqual(cp.store._STEPS[19][:2], (20, "the push surface"))

    def test_the_step_alone_makes_the_table_and_keeps_the_rows(self):
        self._v19_store("push-steps-only.db")
        self.assertEqual(self._shape(), [])
        cp.store._migrate()
        names = {name for _, name, _ in self._shape()}
        self.assertLessEqual({"push_approvals", "push_approvals_status",
                              "push_approvals_result_token"}, names)
        with cp.store._connect() as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM push_approvals").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT pattern FROM repo_rules").fetchone()[0], "github.com/a/b")
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             cp.store.SCHEMA_VERSION)

    def test_a_migrated_and_a_fresh_store_agree(self):
        self._v19_store("push-agree-migrated.db")
        cp.store._migrate()
        migrated = self._shape()
        self._use_store("push-agree-fresh.db")
        cp.store._init_db()
        self.assertEqual(migrated, self._shape())

    def test_two_cards_never_share_a_result_token(self):
        self._use_store("push-token.db")
        cp.store._init_db()
        sql = ("INSERT INTO push_approvals(id, ts, repo, ref, old_sha, new_sha, force, "
               "default_branch, commits, subjects, files, insertions, deletions, paths, "
               "status, result_token) VALUES (?, 0, 'r', 'f', 'o', 'n', 0, 'd', 0, '[]', "
               "0, 0, 0, '[]', 'allowed', ?)")
        with cp.store._connect() as conn:
            conn.execute(sql, ("p0", None))
            conn.execute(sql, ("p1", None))
            conn.execute(sql, ("p2", "t"))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(sql, ("p3", "t"))


class NoClientTests(_ToolBridgeTestCase):
    """A request that names no client, on every enforcer route that carries one: an
    audited deny that raises no card and acts on no ask. The per-client caps count the
    client and an ask's ownership compares it, so neither may meet a missing one."""

    audits = True

    #: Carries no client: it speaks for the gateway, not for a sandbox.
    EXEMPT: ClassVar[set] = {("POST", "/tool/inventory")}
    #: "No client", in each form a request can send it.
    FORMS: ClassVar[dict] = {"absent": {}, "null": {"client": None},
                             "empty": {"client": ""}}
    #: Route -> the stage its rows carry, and each call that is well formed but for its
    #: client, with the first row the same call writes when it has one. ``_call`` makes it.
    ROUTES: ClassVar[dict] = {
        ("POST", "/authorize"): ("http", {"allowed.example": "allow",
                                          "unmatched.example": "hold"}),
        ("POST", "/tool/authorize"): ("tool-call", {"get_me": "allow",
                                                    "create_pull_request": "hold"}),
        ("POST", "/tool/asks/{resume_token}/claim"): ("tool-resume", {"": "allow"}),
        ("POST", "/tool/asks/{resume_token}/withdraw"): ("tool-withdraw",
                                                         {"": "withdraw"}),
        ("POST", "/tool/asks/{resume_token}/result"): ("tool-held", {"": "hold"}),
        ("POST", "/git/authorize"): ("git-advertise", {REPO: "allow",
                                                       f"{REPO}-2": "hold"}),
        ("POST", "/git/push"): ("git-push", {"": "hold"}),
    }
    ASK_ROUTES: ClassVar[list] = [r for r in ROUTES if "/asks/" in r[1]]

    def setUp(self):
        super().setUp()
        # A hold that should not have been raised ends at once, on an assertion.
        patch = mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05)
        patch.start()
        self.addCleanup(patch.stop)

    def _fresh(self, route):
        """An empty store with the policy ``ROUTES`` assumes, no audit rows, and for an
        ask's route the ask it acts on, raised by ``CLASS_IP``: (its token, its id)."""
        _clear_all()
        _register()
        _enable()
        _set_rules([("allowed.example", "allow")])
        _set_repo_rules([(REPO, "allow")])
        _tool_rule("get_me", "allow")
        _tool_rule("create_pull_request", "ask")
        token = ask = None
        if route in self.ASK_ROUTES:
            tool = "create_pull_request"
            if route[1].endswith("/result"):
                tool = "get_message"
                _read_only(tool)
                _run_first_rule(tool)
            answer = _tool_call(tool=tool, args={"n": 1})
            token, ask = answer["resume_token"], _ask_id(answer)
            if route[1].endswith("/claim"):
                _resolve(ask, "allow")
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM audit")
            conn.commit()
        return token, ask

    @staticmethod
    def _call(route, subject, token, who):
        """One request to ``route``; ``who`` is its client field, or nothing."""
        tool, git = cp.api_tool, cp.api_git
        match route[1]:
            case "/authorize":
                return cp.api_authorize.authorize(cp.api_authorize.AuthorizeRequest(
                    host=subject, port=443, proto="https", method="GET",
                    url=f"https://{subject}/", stage="http", **who))
            case "/tool/authorize":
                return tool.tool_authorize(tool.ToolCallRequest(
                    server="mcp-github", tool=subject, args={"n": 1}, **who))
            case "/tool/asks/{resume_token}/claim":
                return tool.tool_claim(token, tool.ToolAskRequest(**who))
            case "/tool/asks/{resume_token}/withdraw":
                return tool.tool_withdraw(token, tool.ToolAskRequest(**who))
            case "/tool/asks/{resume_token}/result":
                return tool.tool_result(token, tool.ToolResultRequest(
                    held=True, view="From: acme", cut=False, size=321,
                    sha256=_HELD_SHA, **who))
            case "/git/authorize":
                return git.git_authorize(git.GitAuthorizeRequest(
                    repo=subject, service="git-upload-pack", stage="advertise", **who))
            case "/git/push":
                body = _push()
                del body["client"]
                return git.git_push(git.GitPushRequest(**body, **who))
        raise AssertionError(f"no call for {route}")

    @staticmethod
    def _audit():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id")]

    @staticmethod
    def _cards():
        """Every row a card is made of, on every surface."""
        with cp.store._connect() as conn:
            return {table: [tuple(r) for r in conn.execute(
                        f"SELECT * FROM {table} ORDER BY id")]  # noqa: S608
                    for table in ("approvals", "tool_approvals", "repo_approvals",
                                  "push_approvals")}

    def _each(self, routes=None):
        """(route, subject, form, client field) for every call and form of no client."""
        for route in routes or self.ROUTES:
            for subject in self.ROUTES[route][1]:
                for form, who in self.FORMS.items():
                    yield route, subject, form, who

    def test_every_post_route_an_enforcer_reaches_is_here_or_exempt(self):
        served = {r for listener in (cp.authorize_app, cp.tool_app, cp.git_app)
                  for r in _routes(listener) if r[0] == "POST"}
        self.assertEqual(served, set(self.ROUTES) | self.EXEMPT)
        self.assertEqual(set(self.ROUTES) & self.EXEMPT, set())

    def test_every_route_refuses_it_with_one_deny_row_and_no_card(self):
        for route, subject, form, who in self._each():
            with self.subTest(route=route[1], subject=subject, client=form):
                token, _ = self._fresh(route)
                before = self._cards()
                self._call(route, subject, token, who)
                [row] = self._audit()
                self.assertEqual(
                    (row["kind"], row["stage"], row["client"], row["client_class"]),
                    ("deny", self.ROUTES[route][0], who.get("client"),
                     cp.policy.UNCLASSIFIED))
                self.assertIn(cp.store.NO_CLIENT, row["reason"])
                self.assertEqual(self._cards(), before)
                self.assertEqual((cp.holds._GROUPS, cp.holds._PENDING_EVENTS,
                                  cp.holds._PENDING_WAITERS), ({}, {}, {}))
                self.assertEqual(cp.holds._saturation()["rejections"], 0)

    def test_the_same_calls_with_a_client_are_decided(self):
        for route, (stage, subjects) in self.ROUTES.items():
            for subject, kind in subjects.items():
                with self.subTest(route=route[1], subject=subject):
                    token, _ = self._fresh(route)
                    self._call(route, subject, token, {"client": CLASS_IP})
                    row = self._audit()[0]
                    self.assertEqual((row["kind"], row["stage"], row["client"]),
                                     (kind, stage, CLASS_IP))

    def test_the_answer_is_a_policy_deny_in_each_surface_s_shape(self):
        why = cp.store.NO_CLIENT
        push_why = f"{BRANCH} {OLD}..{NEW} (fast-forward): {why}"
        for route, subject, form, who in self._each(
                [r for r in self.ROUTES if r not in self.ASK_ROUTES]):
            with self.subTest(route=route[1], subject=subject, client=form):
                self._fresh(route)
                answer = self._call(route, subject, None, who)
                if route[1] == "/tool/authorize":
                    self.assertEqual(answer, {"decision": "deny", "reason": why})
                    continue
                self.assertEqual(
                    (answer.decision, answer.refusal, answer.reason),
                    ("deny", "policy", push_why if route[1] == "/git/push" else why))

    def test_an_ask_s_routes_answer_as_for_an_unknown_token(self):
        for route, subject, form, who in self._each(self.ASK_ROUTES):
            with self.subTest(route=route[1], client=form):
                token, _ = self._fresh(route)
                unknown = self._call(route, subject, "f" * 32, {"client": CLASS_IP})
                answer = self._call(route, subject, token, who)
                self.assertEqual((answer.status_code, answer.body),
                                 (404, unknown.body))

    def test_an_ask_stored_with_no_client_is_owned_by_nobody(self):
        verbs = dict(zip(self.ASK_ROUTES, ("claim", "withdrawal", "result report"),
                         strict=True))
        callers = {**self.FORMS, "an address": {"client": CLASS_IP}}
        for route, verb in verbs.items():
            for stored in (None, ""):
                for form, who in callers.items():
                    with self.subTest(route=route[1], stored=stored, client=form):
                        token, ask = self._fresh(route)
                        with cp.store._connect() as conn:
                            conn.execute("UPDATE tool_approvals SET client=?", (stored,))
                            conn.commit()
                        before = self._cards()
                        self.assertEqual(
                            self._call(route, "", token, who).status_code, 404)
                        self.assertEqual(self._cards(), before)
                        [row] = self._audit()
                        self.assertEqual((row["kind"], row["approval_id"], row["server"]),
                                         ("deny", ask, "mcp-github"))
                        # Only a caller with an address can show that a token leaked.
                        why = (cp.store.NO_CLIENT if form in self.FORMS else
                               "it was raised by no client, not by this caller — a "
                               "leaked or guessed resume token")
                        self.assertEqual(row["reason"],
                                         f"{verb} for approval {ask} refused: {why}; "
                                         f"answered as unknown")

    def test_authorize_records_the_request_s_other_fields(self):
        # A port no row could hold is recorded as NULL, not raised on.
        sent = {"host": "unmatched.example", "proto": "https", "method": "GET",
                "url": "https://unmatched.example/", "stage": "http"}
        for port in (443, None, *_OUT_OF_RANGE):
            for form, who in self.FORMS.items():
                with self.subTest(port=port, client=form):
                    self._fresh(None)
                    answer = cp.api_authorize.authorize(
                        cp.api_authorize.AuthorizeRequest(port=port, **sent, **who))
                    self.assertEqual((answer.decision, answer.reason, answer.refusal),
                                     ("deny", cp.store.NO_CLIENT, "policy"))
                    [row] = self._audit()
                    self.assertEqual({k: row[k] for k in (*sent, "port")},
                                     {**sent, "port": 443 if port == 443 else None})


class _StateChange(typing.NamedTuple):
    """One write of ``AuditedTransactionTests``. ``prepare`` builds the state before it
    and returns the call that makes it; ``rows`` are the audit rows the change writes, in
    order and whole (``_row``), and ``then`` those a later transaction of the same call
    writes.

    With ``meanwhile`` the call is a request that waits on a card, and what is under
    test is what it writes once the wait ends: ``meanwhile`` runs while it waits, and
    the state is read and the refusals start after that. ``changes`` is False for a call
    whose row is owed though it changed nothing."""
    prepare: typing.Callable
    rows: list
    meanwhile: typing.Callable | None = None
    changes: bool = True
    then: typing.Sequence = ()


def _row(kind, stage, reason, **columns):
    """A whole audit row as ``AuditedTransactionTests._rows`` reads it: a column left
    out here must be NULL."""
    return {"kind": kind, "stage": stage, "reason": reason, **columns}


_TOOL = "create_pull_request"


def _asked(**kw):
    """The id of a card for a call to ``_TOOL``, whose rule asks."""
    return _ask_id(_tool_call(tool=_TOOL, **{"args": dict(_PR_ARGS), **kw}))


def _an_asked_tool():
    _tool_rule(_TOOL, "ask")


def _disable():
    cp.api_mcp.edit_mcp_server("mcp-github", _edit_request(enabled=False),
                               _FakeRequest())


def _on_asked(act, **kw):
    """The call ``act(ask)`` on a card for ``_TOOL``."""
    def prepare():
        _an_asked_tool()
        ask = _asked(**kw)
        return lambda: act(ask)
    return prepare


def _on_approved(act):
    def prepare():
        _an_asked_tool()
        ask = _asked()
        _resolve(ask, "allow")
        return lambda: act(ask)
    return prepare


def _on_disabled(act, approved):
    """The call ``act(ask)`` once the ask's server is off: policy denies its claim."""
    def prepare():
        call = (_on_approved if approved else _on_asked)(act)()
        _disable()
        return call
    return prepare


def _on_preparing(act):
    """The call ``act(token)`` on an ask whose call runs first."""
    def prepare():
        _read_only("get_message")
        _run_first_rule()
        token = _tool_call(tool="get_message", args={"id": "1a"})["resume_token"]
        return lambda: act(token)
    return prepare


def _on_held(act):
    """The call ``act(ask)`` on the card of a result the gateway holds."""
    def prepare():
        _on_preparing(_report)()()
        with cp.store._connect() as conn:
            [(ask,)] = conn.execute("SELECT id FROM tool_approvals").fetchall()
        return lambda: act(ask)
    return prepare


def _on_pinned(action, expires_at=None, schema_digest=_SCHEMA):
    """``action`` on a card that meets a pin already there. The pin comes after the
    card, which it would otherwise have answered."""
    def prepare():
        _an_asked_tool()
        ask = _asked()
        _pin(_PINNED, expires_at=expires_at and time.time() + expires_at,
             schema_digest=schema_digest)
        return lambda: _resolve(ask, action, pins=sorted(_PINNED))
    return prepare


def _lapsed(column, status, seconds=10 ** 6):
    """The sweep, over an ask in ``status`` whose ``column`` is long past."""
    def prepare():
        if status == "preparing":
            _on_preparing(None)()
        elif status == "held":
            _on_held(None)()
        else:
            (_on_approved if status == "allowed" else _on_asked)(None)()
        with cp.store._connect() as conn:
            conn.execute(f"UPDATE tool_approvals SET {column}=?",  # noqa: S608
                         (time.time() - seconds,))
            conn.commit()
        return cp.holds._expire_tool_asks
    return prepare


def _infinite(table, columns):
    """Insert a row by hand whose expiry is infinite, as no API writes one; its id."""
    with cp.store._connect() as conn:
        row_id = conn.execute(
            f"INSERT INTO {table}({', '.join(columns)}, approval_id, created_at, "  # noqa: S608
            f"granted_by, expires_at) VALUES ({', '.join('?' * len(columns))}, "
            f"'by-hand', 0, 'x', 9e999)", tuple(columns.values())).lastrowid
        conn.commit()
    return row_id


_INFINITE_LEASE = {"host": "held.example", "client_class": CLASS}
_INFINITE_REPO_LEASE = {"repo": REPO, "client_class": CLASS}
_INFINITE_PIN = {"server": "mcp-github", "tool": _TOOL, "schema_digest": _SCHEMA,
                 "pins_json": '{"owner":"acme"}', "sandbox": _SBX}


def _leased(seconds):
    def prepare():
        with cp.store._connect() as conn:
            lease_id = conn.execute(
                "INSERT INTO leases(host, client_class, approval_id, created_at, "
                "expires_at, granted_by) VALUES ('held.example', ?, 'c', 0, ?, 'x')",
                (CLASS, time.time() + seconds)).lastrowid
            conn.commit()
        return lambda: cp.api_egress.revoke_lease(lease_id, _FakeRequest())
    return prepare


def _orphans():
    """The boot sweep, over a card of every kind it covers."""
    _hold("held.example", client=CLASS_IP)
    _repo_hold()
    with cp.store._connect() as conn:
        conn.execute("UPDATE approvals SET port=:port, proto=:proto, method=:method, "
                     "url=:url", _REQUEST)
        conn.execute(cp.holds._PUSH_INSERT, {
            "id": "push-1", "ts": 0, "repo": REPO, "client": CLASS_IP,
            "client_class": CLASS, "ref": BRANCH, "old_sha": OLD, "new_sha": NEW,
            "force": False, "default_branch": "trunk", "commits": 1, "subjects": "[]",
            "files": 0, "insertions": 0, "deletions": 0, "paths": "[]",
            "status": "pending", "resolved_at": None, "result_token": None})
        conn.commit()
    return cp.holds._expire_orphaned_holds


#: What an egress request says of itself, beside its client.
_REQUEST = {"host": "held.example", "port": 8443, "proto": "https", "method": "GET",
            "url": "https://held.example:8443/a"}


def _ask_egress():
    return cp.api_authorize.authorize(_auth_req(stage="http", **_REQUEST))


def _ask_repo():
    return cp.holds._authorize_repo(CLASS_IP, REPO, "git-upload-pack", "advertise")


def _ask_push(**over):
    return cp.api_git.git_push(cp.api_git.GitPushRequest(**_push(**over)))


def _answer_the_card(action):
    """``action`` on the one card waiting, whichever surface raised it."""
    def meanwhile():
        [card] = cp.holds._pending_payload()["holds"]
        _resolve(card["id"], action)
    return meanwhile


def _then(setup, act):
    """A case whose state is one write: ``act`` is called on what ``setup`` returned."""
    def prepare():
        made = setup()
        return lambda: act(made)
    return prepare


_POLICY, _GIT, _TOOLS = "policy", "git-policy", "tool-policy"
_REQ = _FakeRequest()

#: The approval tables, and what a card of each reads as in an expected row.
_CARDS = {"approvals": "<egress card>", "repo_approvals": "<repo card>",
          "push_approvals": "<push card>", "tool_approvals": "<tool card>"}

# The columns the rows below share: who did it, and what it was about.
_OPERATOR = {"actor": cp.provenance._actor(_REQ)}
_AGENT = {"client": CLASS_IP, "client_class": CLASS}
_ON_REPO = {"host": "github.com", "repo": REPO}
_ON_TOOL = {"server": "mcp-github", "tool": _TOOL}
_EGRESS = {**_AGENT, **_REQUEST, "approval_id": "<egress card>"}
_FETCH = {**_AGENT, **_ON_REPO, "approval_id": "<repo card>"}
_PUSH = {**_AGENT, **_ON_REPO, "approval_id": "<push card>"}
_ASK = {**_AGENT, **_ON_TOOL, "approval_id": "<tool card>"}
_ASK_FIRST = {**_ASK, "tool": "get_message"}
_HELD = {**_ASK_FIRST, "result_bytes": 321, "result_sha256": _HELD_SHA}

# The words they share.
_PR = f"{_TOOL} on mcp-github"
_MESSAGE = "get_message on mcp-github"
_UNMATCHED = f"no matching rule for client class {CLASS} — held for approval"
_TIMED_OUT = "no decision within hold timeout — default-deny"
_MOVE = f"{BRANCH} {OLD}..{NEW} (fast-forward)"
_ORPHANED = ("left pending by a previous control-plane process — default-deny; nothing is "
             "left to answer it, and its held requests went down with that process")
_ASKED = (f"{_PR}: 'ask' by rule ({_PR}); registered as tool ask <tool card> from sandbox "
          "a1b2c3d4{} — nothing is blocked; the agent resumes with its resume token")
_IF_RESUMED = "the call runs only if the agent returns for it"
_OFF = ("MCP server 'mcp-github' is registered but disabled — its tool rules do not "
        "decide while it is switched off")
_UNCARDED = "runs without a card, with no expiry, in every sandbox while its rule asks"

#: Every change of state the control plane records, by what makes it.
STATE_CHANGES = {
    # The operator's writes to standing policy.
    "create a rule": _StateChange(
        lambda: lambda: _create("new.example"),
        [_row("create", _POLICY, "allow rule created; new.example (exact host); for "
              f"client class {CLASS}, new.example: allowed by rule (new.example for "
              f"{CLASS})", host="new.example", **_OPERATOR)]),
    "edit a rule": _StateChange(
        _then(lambda: _create("old.example").body["id"],
              lambda i: _edit_rule(i, "new.example", "block")),
        [_row("edit", _POLICY, "rule edited; old.example (allow) is now new.example "
              f"(block, exact host); for client class {CLASS}, new.example: blocked by "
              f"rule (new.example for {CLASS})", host="new.example", **_OPERATOR)]),
    "revoke a rule": _StateChange(
        _then(lambda: _create("old.example").body["id"], _revoke_rule),
        [_row("revoke", _POLICY, f"allow rule revoked; for client class {CLASS}, "
              f"old.example: {_UNMATCHED}", host="old.example", **_OPERATOR)]),
    "revoke a lease": _StateChange(
        _leased(600),
        [_row("revoke", _POLICY, "lease revoked with <left> left; for client class "
              f"{CLASS}, held.example: {_UNMATCHED}", host="held.example",
              approval_id="c", **_OPERATOR)]),
    "remove a lapsed lease": _StateChange(
        _leased(-600),
        [_row("revoke", _POLICY, "expired lease removed; it had already stopped deciding "
              f"requests for held.example from client class {CLASS}",
              host="held.example", approval_id="c", **_OPERATOR)]),
    "create a repo rule": _StateChange(
        lambda: lambda: _create_repo_rule(REPO),
        [_row("create", _GIT, f"allow repo rule created; {REPO} (exact repo); for client "
              f"class {CLASS}, {REPO}: allowed by rule ({REPO} for {CLASS})",
              **_ON_REPO, **_OPERATOR)]),
    "revoke a repo rule": _StateChange(
        _then(lambda: _create_repo_rule(REPO).body["id"],
              lambda i: cp.api_repos.revoke_repo_rule(i, _REQ)),
        [_row("revoke", _GIT, f"allow repo rule revoked; for client class {CLASS}, "
              f"{REPO}: {_UNMATCHED}", **_ON_REPO, **_OPERATOR)]),
    "revoke a repo lease": _StateChange(
        _then(_set_repo_lease, lambda i: cp.api_repos.revoke_repo_lease(i, _REQ)),
        [_row("revoke", _GIT, "repo lease revoked with <left> left; for client class "
              f"{CLASS}, {REPO}: {_UNMATCHED}", approval_id="lease-card", **_ON_REPO,
              **_OPERATOR)]),
    "create a push rule": _StateChange(
        lambda: lambda: _create_push_rule(REPO),
        [_row("create", _GIT, f"push rule 1 created; for client class {CLASS}, a push "
              f"that creates a task branch of {REPO} needs no card", **_ON_REPO,
              **_OPERATOR)]),
    "revoke a push rule": _StateChange(
        _then(_set_push_rule, lambda i: cp.api_repos.revoke_push_rule(i, _REQ)),
        [_row("revoke", _GIT, f"push rule 1 revoked; for client class {CLASS}, a push "
              f"that creates a task branch of {REPO} is held for approval", **_ON_REPO,
              **_OPERATOR)]),
    "register a server": _StateChange(
        lambda: lambda: _register("mcp-other"),
        [_row("create", "mcp-server", "MCP server mcp-other registered; disabled, auth "
              "none, dialled on :8082/mcp, no tools permitted until rules are written",
              server="mcp-other", **_OPERATOR)]),
    "edit a server": _StateChange(
        lambda: _disable,
        [_row("edit", "mcp-server", "MCP server mcp-github edited; enabled True -> False, "
              "auth none -> none (header unchanged, template unchanged), endpoint "
              ":8082/mcp -> :8082/mcp", server="mcp-github", **_OPERATOR)]),
    "revoke a server": _StateChange(
        lambda: lambda: cp.api_mcp.revoke_mcp_server("mcp-github", _REQ),
        [_row("revoke", "mcp-server", "MCP server mcp-github registration revoked; the "
              "gateway will no longer dial it", server="mcp-github", **_OPERATOR)]),
    "create a tool rule": _StateChange(
        lambda: lambda: _tool_rule("get_me"),
        [_row("create", _TOOLS, "tool rule created; get_me on mcp-github now allows",
              server="mcp-github", tool="get_me", **_OPERATOR)]),
    "edit a tool rule": _StateChange(
        _then(lambda: _tool_rule("get_me").body["id"],
              lambda i: _edit_tool_rule(i, "deny")),
        [_row("edit", _TOOLS, "tool rule edited; get_me on mcp-github was allows, now "
              "denys", server="mcp-github", tool="get_me", **_OPERATOR)]),
    "revoke a tool rule": _StateChange(
        _then(lambda: _tool_rule("get_me").body["id"],
              lambda i: cp.api_mcp.revoke_mcp_rule(i, _REQ)),
        [_row("revoke", _TOOLS, "tool rule revoked; get_me on mcp-github was allow, now "
              "unconfigured and therefore denied", server="mcp-github", tool="get_me",
              **_OPERATOR)]),
    "revoke a pin": _StateChange(
        _then(lambda: _pin(_PINNED), lambda i: cp.api_mcp.revoke_mcp_pin(i, _REQ)),
        [_row("revoke", _TOOLS, f"pin 1 revoked; {_PR} pinned on owner, repo is decided "
              "by its rule again", approval_id="a1", **_ON_TOOL, **_OPERATOR)]),
    # Tool asks.
    "raise an ask": _StateChange(
        lambda: _an_asked_tool() or _asked,
        [_row("hold", "tool-call", _ASKED.format(""), **_ASK)]),
    "join an ask": _StateChange(
        _on_asked(lambda _: _asked()),
        [_row("hold", "tool-call",
              _ASKED.format(" (joined an identical ask already pending)"), **_ASK)],
        changes=False),
    "allow an ask": _StateChange(
        _on_asked(lambda ask: _resolve(ask, "allow")),
        [_row("allow", "tool-ask", f"tool ask allowed; {_PR} — {_IF_RESUMED}",
              **_ASK, **_OPERATOR)]),
    "deny an ask": _StateChange(
        _on_asked(lambda ask: _resolve(ask, "deny")),
        [_row("deny", "tool-ask", f"tool ask denied; {_PR} will not run",
              **_ASK, **_OPERATOR)]),
    "pin from an ask": _StateChange(
        _on_asked(lambda ask: _resolve(ask, "allow_pinned", pins=["owner"])),
        [_row("allow", "tool-ask", "tool ask allowed and pinned on owner (pin 1); "
              f"{_PR} — {_IF_RESUMED}", **_ASK, **_OPERATOR),
         _row("create", _TOOLS, f"pin 1 created from this ask; {_PR} pinned on owner "
              f"{_UNCARDED}", **_ASK, **_OPERATOR)]),
    "extend a pin": _StateChange(
        _on_pinned("allow_pinned", expires_at=600),
        [_row("allow", "tool-ask", "tool ask allowed and pinned on owner, repo (pin 1); "
              f"{_PR} — {_IF_RESUMED}", **_ASK, **_OPERATOR),
         _row("edit", _TOOLS, "pin 1 extended from this ask (<left> left before it, and "
              f"now answers every sandbox where it answered one); {_PR} pinned on owner, "
              f"repo {_UNCARDED}", **_ASK, **_OPERATOR)]),
    "rebind a pin": _StateChange(
        _on_pinned("allow_pinned", schema_digest=_MOVED),
        [_row("allow", "tool-ask", "tool ask allowed and pinned on owner, repo (pin 1); "
              f"{_PR} — {_IF_RESUMED}", **_ASK, **_OPERATOR),
         _row("edit", _TOOLS, "pin 1 rebound to the tool's current arguments from this "
              f"ask (no expiry before it); {_PR} pinned on owner, repo {_UNCARDED}",
              **_ASK, **_OPERATOR)]),
    "replace a pin made under older arguments": _StateChange(
        _on_pinned("allow_pinned_lease", schema_digest=_MOVED),
        [_row("allow", "tool-ask", "tool ask allowed and pinned on owner, repo (pin 2); "
              f"{_PR} — {_IF_RESUMED}", **_ASK, **_OPERATOR),
         _row("create", _TOOLS, f"pin 2 created from this ask; {_PR} pinned on owner, "
              "repo runs without a card for 4h00m in sandbox a1b2c3d4 only while its "
              "rule asks", **_ASK, **_OPERATOR),
         _row("revoke", _TOOLS, "pin 1 revoked by a timed pin from card <tool card>: it "
              "answered every sandbox, under older arguments of the tool than that "
              f"card's, so it answered none now; {_PR} pinned on owner, repo answers "
              "sandbox a1b2c3d4 only through pin 2 instead", approval_id="a1",
              **_ON_TOOL, **_OPERATOR)]),
    "claim an ask": _StateChange(
        _on_approved(_claim),
        [_row("allow", "tool-resume", "approved tool ask <tool card> claimed for "
              f"execution; {_PR} — single-use, this claim is the only one that can run "
              "it", **_ASK)]),
    "withdraw an ask": _StateChange(
        _on_asked(_withdraw),
        [_row("withdraw", "tool-withdraw", "tool ask <tool card> withdrawn by the agent "
              f"while pending; {_PR} will not run under it", **_ASK)]),
    "retire an ask policy now denies": _StateChange(
        _on_disabled(_claim, approved=False),
        [_row("deny", "tool-resume", "pending tool ask <tool card> retired unanswered: "
              f"{_OFF} — its call will not run under it", **_ASK)]),
    "refuse a claim policy now denies": _StateChange(
        _on_disabled(_claim, approved=True),
        [_row("deny", "tool-resume", f"approved tool ask <tool card> not released: {_OFF} "
              "— the approval stands, the server's state does not", **_ASK)]),
    "expire an unanswered ask": _StateChange(
        _lapsed("deadline", "pending"),
        [_row("deny", "tool-ask", "no decision within the tool hold window (1h00m) — "
              f"default-deny; {_PR} will not run", **_ASK)]),
    "expire an unclaimed approval": _StateChange(
        _lapsed("resolved_at", "allowed"),
        [_row("deny", "tool-ask", "approved but never resumed within 15m00s — grant "
              f"lapsed; {_PR} will not run", **_ASK)]),
    # Tool asks whose call runs before the card, which holds its result.
    "raise the card of a held result": _StateChange(
        _on_preparing(_report),
        [_row("hold", "tool-held", "tool ask <tool card> raised its card: its call to "
              f"{_MESSAGE} ran first, and the gateway holds its 321-byte result until a "
              "human answers — Allow releases it to the agent, Deny discards it",
              **_HELD)]),
    "retire an ask with no result": _StateChange(
        _on_preparing(lambda token: _report(token, held=False)),
        [_row("deny", "tool-held", "tool ask <tool card> retired with no card for its "
              f"call to {_MESSAGE}, set to run first: the gateway holds no result of it "
              "(no reason given); nothing will be released", **_ASK_FIRST)]),
    "expire an ask with no report": _StateChange(
        _lapsed("ts", "preparing"),
        [_row("deny", "tool-ask", f"the call to {_MESSAGE} was to run first, and the "
              "gateway reported no held result within 2m00s; no card was raised, and "
              "nothing will be released", **_ASK_FIRST)]),
    "allow a held result": _StateChange(
        _on_held(lambda ask: _resolve(ask, "allow")),
        [_row("allow", "tool-ask", f"tool ask allowed; {_MESSAGE} — the call ran first, "
              "and its held result is released only if the agent returns for it", **_HELD,
              **_OPERATOR)]),
    "deny a held result": _StateChange(
        _on_held(lambda ask: _resolve(ask, "deny")),
        [_row("deny", "tool-ask", f"tool ask denied; {_MESSAGE} ran first, and its held "
              "result is discarded", **_HELD, **_OPERATOR)]),
    "withdraw a held result": _StateChange(
        _on_held(_withdraw),
        [_row("withdraw", "tool-withdraw", "tool ask <tool card> withdrawn by the agent "
              f"while pending; the result of the call to {_MESSAGE} it ran first will "
              "not be released", **_HELD)]),
    "expire a held result": _StateChange(
        _lapsed("deadline", "held"),
        [_row("deny", "tool-ask", "no decision within the tool hold window (1h00m) — "
              f"default-deny; {_MESSAGE} will not run; the result of the call it ran "
              "first is not released", **_HELD)]),
    # Blocking holds. A raise that is not refused also runs out its short window.
    "raise an egress card": _StateChange(
        lambda: _ask_egress, [_row("hold", "http", "held for approval", **_EGRESS)],
        then=[_row("deny", "http", _TIMED_OUT, **_EGRESS)]),
    "raise a repo card": _StateChange(
        lambda: _ask_repo, [_row("hold", "git-advertise", "held for approval", **_FETCH)],
        then=[_row("deny", "git-advertise", _TIMED_OUT, **_FETCH)]),
    "raise a push card": _StateChange(
        lambda: _ask_push,
        [_row("hold", "git-push", f"{_MOVE}: held for approval", **_PUSH)],
        then=[_row("deny", "git-push", f"{_MOVE}: {_TIMED_OUT}", **_PUSH)]),
    "expire an egress card": _StateChange(
        lambda: _ask_egress, [_row("deny", "http", _TIMED_OUT, **_EGRESS)],
        meanwhile=lambda: None),
    "expire a repo card": _StateChange(
        lambda: _ask_repo, [_row("deny", "git-advertise", _TIMED_OUT, **_FETCH)],
        meanwhile=lambda: None),
    "expire a push card": _StateChange(
        lambda: _ask_push, [_row("deny", "git-push", f"{_MOVE}: {_TIMED_OUT}", **_PUSH)],
        meanwhile=lambda: None),
    "release an egress request": _StateChange(
        lambda: _ask_egress,
        [_row("allow", "http", "human approval (this request only)", **_EGRESS,
              **_OPERATOR)],
        meanwhile=_answer_the_card("allow_once"), changes=False),
    "release a fetch": _StateChange(
        lambda: _ask_repo,
        [_row("deny", "git-advertise", "human rejection (this fetch only)", **_FETCH,
              **_OPERATOR)],
        meanwhile=_answer_the_card("deny_once"), changes=False),
    "release a push": _StateChange(
        lambda: _ask_push,
        [_row("allow", "git-push", f"{_MOVE}: human approval (this push only)", **_PUSH,
              **_OPERATOR)],
        meanwhile=_answer_the_card("allow_once"), changes=False),
    "retire an abandoned card": _StateChange(
        _then(lambda: _hold("held.example"),
              lambda card: cp.holds._retire_abandoned_card(
                  "approvals", card, stage="http", **_AGENT, **_REQUEST)),
        [_row("deny", "http", "the control plane failed while this hold was open — "
              "default-deny; no request is left waiting on its card", **_EGRESS)]),
    "sweep the cards of the last process": _StateChange(
        _orphans,
        [_row("deny", "boot-sweep", _ORPHANED, **_EGRESS),
         _row("deny", "boot-sweep", _ORPHANED, **_FETCH),
         _row("deny", "boot-sweep", f"{_MOVE}: {_ORPHANED}", **_PUSH)]),
    "allow a push by rule": _StateChange(
        lambda: _set_push_rule() and (lambda: _ask_push(old=ZERO)),
        [_row("allow", "git-push", f"{BRANCH} {ZERO}..{NEW} (new branch): allowed by push "
              f"rule 1 (new task branch of {REPO} for {CLASS})", **_PUSH)]),
    # Standing policy and leases written from a card.
    "persist from an egress card": _StateChange(
        _then(lambda: _hold("held.example"), lambda c: _resolve(c, "deny_persist")),
        [_row("create", _POLICY, "block rule created from this card; held.example (exact "
              f"host) for client class {CLASS}", host="held.example",
              approval_id="<egress card>", **_OPERATOR)]),
    "lease from an egress card": _StateChange(
        _then(lambda: _hold("held.example"), lambda c: _resolve(c, "allow_lease")),
        [_row("create", _POLICY, f"lease created from this card for client class {CLASS}, "
              "30m00s", host="held.example", approval_id="<egress card>", **_OPERATOR)]),
    "persist from a repo card": _StateChange(
        _then(_repo_hold, lambda c: _resolve(c, "allow_persist")),
        [_row("create", _GIT, f"allow repo rule created from this card; {REPO} (exact "
              f"repo) for client class {CLASS}", approval_id="<repo card>", **_ON_REPO,
              **_OPERATOR)]),
    "lease from a repo card": _StateChange(
        _then(_repo_hold, lambda c: _resolve(c, "allow_lease")),
        [_row("create", _GIT, f"lease created from this card for client class {CLASS}, "
              "30m00s", approval_id="<repo card>", **_ON_REPO, **_OPERATOR)]),
}


class AuditedTransactionTests(_CPTestCase):
    """A change of state and its audit row are one transaction (``store._audit``'s
    ``conn``). Each case of ``STATE_CHANGES`` runs with its audit inserts refused, from
    each of its rows on in turn, where nothing of the change may land; and with none
    refused, where it lands with its rows, every column of them held. The second catches a call that leaves
    ``conn`` out inside the transaction: it waits on its own lock and raises, which the
    first could take for a refusal."""

    audits = True

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(cp.holds, "HOLD_TIMEOUT", 0.05)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self._accept)

    @staticmethod
    def _state():
        """Every table but the audit, as stored."""
        with cp.store._connect() as conn:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'audit%'")]
            return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")]  # noqa: S608
                    for t in tables}

    @staticmethod
    def _rows():
        """Every audit row, without its ``id``, its ``ts`` and its NULLs. A card's id
        reads as the kind of card it names, and the time a lease or pin had left, which
        the test's own pace decides, as ``<left>``."""
        with cp.store._connect() as conn:
            cards = {r[0]: name for table, name in _CARDS.items()
                     for r in conn.execute(f"SELECT id FROM {table}")}  # noqa: S608
            rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id")]
        for row in rows:
            del row["id"], row["ts"]
            row["approval_id"] = cards.get(row["approval_id"], row["approval_id"])
            for card, name in cards.items():
                row["reason"] = row["reason"].replace(card, name)
            row["reason"] = re.sub(r"\b9m\d\ds left", "<left> left", row["reason"])
        return [{k: v for k, v in row.items() if v is not None} for row in rows]

    @staticmethod
    def _refuse_past(count):
        """Refuse every audit insert once the table holds ``count`` rows."""
        with cp.store._connect() as conn:
            conn.execute("CREATE TRIGGER refuse_audit BEFORE INSERT ON audit "  # noqa: S608
                         f"WHEN (SELECT COUNT(*) FROM audit) >= {int(count)} "
                         "BEGIN SELECT RAISE(ABORT, 'audit refused'); END")

    @staticmethod
    def _accept():
        with cp.store._connect() as conn:
            conn.execute("DROP TRIGGER IF EXISTS refuse_audit")

    def _run(self, case, written=None):
        """Make ``case``'s change, its audit inserts refused after ``written`` of them
        if that is given; the state before and after it, and its rows."""
        self._accept()
        _clear_all()
        with cp.store._connect() as conn:
            # So each case's rule or pin is number 1, whatever ran before it.
            conn.execute("DELETE FROM sqlite_sequence")
        _register()
        _enable()
        call = case.prepare()
        before = []

        def start():
            if case.meanwhile is not None:
                case.meanwhile()
            before.extend((self._state(), len(self._rows())))
            if written is not None:
                self._refuse_past(before[1] + written)

        with contextlib.ExitStack() as contexts:
            if case.meanwhile is None:
                start()
            else:
                contexts.enter_context(_clocked_holds(start))
            if written is not None:
                with self.assertRaisesRegex(sqlite3.IntegrityError, "audit refused"):
                    call()
            else:
                call()
        state, count = before
        return state, self._state(), self._rows()[count:]

    def test_a_refused_audit_row_leaves_the_change_undone(self):
        for name, case in STATE_CHANGES.items():
            for written in range(len(case.rows)):
                with self.subTest(change=name, written=written):
                    before, after, rows = self._run(case, written)
                    self.assertEqual(after, before)
                    self.assertEqual(rows, [])

    def test_a_change_lands_with_its_rows(self):
        for name, case in STATE_CHANGES.items():
            with self.subTest(change=name):
                before, after, rows = self._run(case)
                self.assertEqual(rows, [*case.rows, *case.then])
                (self.assertNotEqual if case.changes else self.assertEqual)(
                    after, before)

    def test_a_refused_claim_on_an_ask_since_closed_is_still_recorded(self):
        # The approval lapses between the claim's read and the mark, which then changes
        # no row. The agent was refused all the same, and the row says so.
        _register()
        _enable()
        ask = _on_disabled(lambda ask: ask, approved=True)()()
        with _after_the_ask_is_read(lambda: _lapse(ask)) as lapsed:
            self.assertEqual(_claim(ask).status_code, 409)
        self.assertEqual(lapsed, [None])
        self.assertEqual(self._rows()[-1:],
                         STATE_CHANGES["refuse a claim policy now denies"].rows)

    def test_only_a_joined_asks_row_says_it_joined(self):
        _register()
        _enable()
        _an_asked_tool()
        ask = _asked()
        self.assertEqual(_asked(), ask)
        with cp.store._connect() as conn:
            reasons = [r[0] for r in conn.execute(
                "SELECT reason FROM audit WHERE approval_id=? ORDER BY id", (ask,))]
        self.assertEqual(["joined an identical ask" in r for r in reasons],
                         [False, True])

    def test_the_sweep_records_no_ask_answered_since_it_read_the_queue(self):
        _register()
        _enable()
        sweep = _lapsed("deadline", "pending")()
        rows = self._rows()
        with _write_after_the_read("SELECT id, server, tool, client, status",
                                   "UPDATE tool_approvals SET status='denied'") as landed:
            self.assertEqual(sweep(), 0)
        self.assertEqual(landed, [True])
        self.assertEqual(self._rows(), rows)

    def test_an_infinite_expiry_grants_nothing_and_its_revoke_is_never_unrecorded(self):
        # Only a hand edit writes one. Wording the revoke raises, so the delete must not
        # have been committed; and the row's own decision raises, so it grants nothing.
        cases = (
            ("leases", _INFINITE_LEASE, cp.api_egress.revoke_lease, _ask_egress),
            ("repo_leases", _INFINITE_REPO_LEASE, cp.api_repos.revoke_repo_lease,
             _ask_repo),
            ("tool_pins", _INFINITE_PIN, cp.api_mcp.revoke_mcp_pin, _asked))
        for table, columns, revoke, decide in cases:
            with self.subTest(table=table):
                _clear_all()
                _register()
                _enable()
                _an_asked_tool()
                row_id = _infinite(table, columns)
                before, rows = self._state(), self._rows()
                with self.assertRaises(OverflowError):
                    decide()
                with self.assertRaises(OverflowError):
                    revoke(row_id, _REQ)
                self.assertEqual(self._state(), before)
                self.assertEqual(self._rows(), rows)


def _lapse(approval_id):
    with cp.store._connect() as conn:
        conn.execute("UPDATE tool_approvals SET status='expired' WHERE id=?",
                     (approval_id,))
        conn.commit()


class GrantFromACardAuditTests(_CPTestCase):
    """A rule or a lease written from an egress or repo card gets a `create` row in the
    click's transaction, beside the row each released waiter writes of the answer."""

    audits = True

    @staticmethod
    def _created():
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT stage, host, repo, actor, approval_id, reason FROM audit "
                "WHERE kind='create'")]

    def _resolved(self, raised, action, **fields):
        self.assertEqual(_resolve(raised, action, **fields).status_code, 200)
        return self._created()

    def test_each_grant_names_the_card_the_class_and_the_actor(self):
        lease = (f"lease created from this card for client class {CLASS}, "
                 f"{cp.policy._short_duration(cp.policy.LEASE_SECONDS)}")
        egress = {"stage": "policy", "repo": None, "approval_id": "hold-1"}
        repo = {"stage": "git-policy", "host": "github.com", "approval_id": "repo-1"}
        cases = (
            (lambda: _hold("a.held.example"), "allow_persist", ".held.example",
             {**egress, "host": ".held.example",
              "reason": f"allow rule created from this card; .held.example "
                        f"({cp.policy._pattern_scope('.held.example')}) for client "
                        f"class {CLASS}"}),
            (lambda: _hold("a.held.example"), "deny_persist", None,
             {**egress, "host": "a.held.example",
              "reason": f"block rule created from this card; a.held.example "
                        f"({cp.policy._pattern_scope('a.held.example')}) for client "
                        f"class {CLASS}"}),
            # The host as the lease row holds it, which is what a request is matched to.
            (lambda: _hold("A.Held.example."), "allow_lease", None,
             {**egress, "host": "a.held.example", "reason": lease}),
            (_repo_hold, "deny_persist", "github.com/acme/*",
             {**repo, "repo": "github.com/acme/*",
              "reason": f"block repo rule created from this card; github.com/acme/* "
                        f"({cp.policy._repo_scope('github.com/acme/*')}) for client "
                        f"class {CLASS}"}),
            (_repo_hold, "allow_lease", None, {**repo, "repo": REPO, "reason": lease}))
        for raise_card, action, pattern, row in cases:
            with self.subTest(action=action, stage=row["stage"]):
                _clear_all()
                self.assertEqual(
                    self._resolved(raise_card(), action, pattern=pattern),
                    [{**row, "actor": cp.provenance._actor(_FakeRequest())}])

    def test_a_click_that_wrote_no_grant_writes_no_create_row(self):
        for name, prepare, raise_card, action in (
                ("rule in place", lambda: _set_rules([("held.example", "allow")]),
                 lambda: _hold("held.example"), "allow_persist"),
                ("once", lambda: None, lambda: _hold("held.example"), "allow_once"),
                ("repo rule in place", lambda: _set_repo_rules([(REPO, "allow")]),
                 _repo_hold, "allow_persist"),
                ("repo once", lambda: None, _repo_hold, "deny_once")):
            with self.subTest(click=name):
                _clear_all()
                prepare()
                self.assertEqual(self._resolved(raise_card(), action), [])


if __name__ == "__main__":
    unittest.main()
