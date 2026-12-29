# SPDX-License-Identifier: Apache-2.0
"""The control plane's numeric settings: each refuses to start on a value it cannot use.

A setting read with a bare ``float`` or ``int`` takes NaN, an infinity, 0 or a negative
and fails later, somewhere that does not name it. ``control-plane/env_numbers.py`` holds
the two checked readers; these tests hold their ranges, each setting's own range and
default, that no setting is read around them, and the boot lines about values that are in
range. ``AUDIT_RETENTION_DAYS`` is read when its script runs, so
tests/test_control_plane_audit_prune.py holds it.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sqlite3
import threading
import unittest
from typing import NamedTuple
from unittest import mock

from _env_reads import bare_reads, checked_reads
from _loader import ROOT, load_control_plane

cp = load_control_plane()

CONTROL_PLANE = ROOT / "control-plane"
#: A reader as each module spells its call.
CHECKED = ("env_numbers.seconds", "env_numbers.count", "policy._grant_seconds",
           "_grant_seconds")

#: The largest value an Event.wait takes, and a value past it.
CEILING = threading.TIMEOUT_MAX
PAST_CEILING = CEILING + 1

WHY = "Because the test says so."


class ReaderTestCase(unittest.TestCase):
    ENV = "CONTROL_A_TEST_SETTING"

    def read(self, reader, raw, *args, **kwargs):
        """``reader`` over ``raw`` in the environment, or over nothing set if None."""
        with mock.patch.dict(os.environ):
            os.environ.pop(self.ENV, None)
            if raw is not None:
                os.environ[self.ENV] = raw
            return reader(self.ENV, *args, **kwargs)

    def refuses(self, expected, reader, raw, *args, **kwargs):
        with self.assertRaises(ValueError) as caught:
            self.read(reader, raw, *args, **kwargs)
        self.assertEqual(str(caught.exception),
                         f"{self.ENV} {raw!r} is not {expected}. {WHY}")


class SecondsTests(ReaderTestCase):
    ABOVE = f"a number of seconds above 0 and at most {CEILING:.0f}"
    FROM = f"a number of seconds from 0 and at most {CEILING:.0f}"
    #: Unusable whatever a setting opts into.
    NEVER = ("nan", "-inf", "-1", "-0.001", "1e10", repr(PAST_CEILING), "abc", "")

    seconds = staticmethod(cp.env_numbers.seconds)

    def test_a_value_in_range_comes_back_as_a_float(self):
        for raw, value in (("0.001", 0.001), ("5", 5.0), (repr(CEILING), CEILING)):
            for zero_ok in (False, True):
                with self.subTest(raw=raw, zero_ok=zero_ok):
                    got = self.read(self.seconds, raw, "7", WHY, zero_ok=zero_ok)
                    self.assertEqual(got, value)
                    self.assertIs(type(got), float)

    def test_unset_is_the_default_as_a_float(self):
        got = self.read(self.seconds, None, "7", WHY)
        self.assertEqual(got, 7.0)
        self.assertIs(type(got), float)

    def test_an_unusable_value_is_refused_by_name_range_and_reason(self):
        for raw in self.NEVER:
            with self.subTest(raw=raw):
                self.refuses(self.ABOVE, self.seconds, raw, "7", WHY)
                self.refuses(self.FROM, self.seconds, raw, "7", WHY, zero_ok=True)
                self.refuses(self.ABOVE + ", or inf", self.seconds, raw, "7", WHY,
                             inf_ok=True)

    def test_zero_is_refused_unless_the_setting_takes_it(self):
        self.refuses(self.ABOVE, self.seconds, "0", "7", WHY)
        self.assertEqual(self.read(self.seconds, "0", "7", WHY, zero_ok=True), 0.0)

    def test_infinity_is_refused_unless_the_setting_takes_it(self):
        self.refuses(self.ABOVE, self.seconds, "inf", "7", WHY)
        self.assertEqual(self.read(self.seconds, "inf", "7", WHY, inf_ok=True),
                         float("inf"))

    def test_a_setting_can_state_its_own_ceiling(self):
        self.assertEqual(self.read(self.seconds, "9", "7", WHY, high=9.0), 9.0)
        self.refuses("a number of seconds above 0 and at most 9",
                     self.seconds, "9.001", "7", WHY, high=9.0)

    def test_the_shared_ceiling_is_where_python_stops_waiting(self):
        # Why the ceiling is this number: one past it, a wait raises.
        lock = threading.Lock()
        self.assertTrue(lock.acquire(True, CEILING))
        with self.assertRaises(OverflowError):
            lock.acquire(True, PAST_CEILING)


class CountTests(ReaderTestCase):
    count = staticmethod(cp.env_numbers.count)

    def test_a_value_in_range_comes_back_as_an_int(self):
        for raw, value in (("3", 3), ("4", 4), ("9", 9)):
            with self.subTest(raw=raw):
                got = self.read(self.count, raw, "5", WHY, low=3, high=9)
                self.assertEqual(got, value)
                self.assertIs(type(got), int)

    def test_unset_is_the_default_as_an_int(self):
        got = self.read(self.count, None, "5", WHY, low=3)
        self.assertEqual(got, 5)
        self.assertIs(type(got), int)

    def test_with_no_ceiling_any_larger_number_is_taken(self):
        self.assertEqual(self.read(self.count, HUGE, "5", WHY, low=3), 2 ** 70)

    def test_an_unusable_value_is_refused_by_name_range_and_reason(self):
        for raw in ("2", "0", "-4", "abc", "1.5", "nan", "inf", ""):
            with self.subTest(raw=raw):
                self.refuses("a whole number from 3 to 9",
                             self.count, raw, "5", WHY, low=3, high=9)
                self.refuses("a whole number from 3 up", self.count, raw, "5", WHY, low=3)
        self.refuses("a whole number from 3 to 9",
                     self.count, "10", "5", WHY, low=3, high=9)

    def test_the_sqlite_ceiling_is_where_a_bind_stops(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        largest = cp.env_numbers.SQLITE_INT_MAX
        self.assertEqual(conn.execute("SELECT 1 LIMIT ?", (largest,)).fetchall(), [(1,)])
        with self.assertRaises(OverflowError):
            conn.execute("SELECT 1 LIMIT ?", (largest + 1,))


class Setting(NamedTuple):
    module: str
    name: str
    default: float
    #: The bounds themselves, or a huge value where there is no upper one: all load.
    taken: tuple[str, ...]
    #: The value just outside each bound, and infinity where a setting of seconds does
    #: not take it: none loads.
    refused: tuple[str, ...]
    #: Words of its own reason, which its refusal must carry rather than another's.
    why: str


HUGE = str(2 ** 70)
ABOVE_ZERO = (("0.001", repr(CEILING)), ("0", repr(PAST_CEILING), "inf"))
GRANT = (("0.001", "86400"), ("0", "86401", "inf"))
FROM_ZERO = (("0", HUGE), ("-1",))
FROM_ONE = (("1", HUGE), ("0",))
PORT = (("1", "65535"), ("0", "65536"))
SQLITE_MAX, PAST_SQLITE = str(2 ** 63 - 1), str(2 ** 63)

SETTINGS = {
    "CONTROL_AUDIT_DRAIN_INTERVAL": Setting(
        "ingest", "DRAIN_INTERVAL", 2.0, ("0", "86400"), ("-1", "86401", "inf"),
        "stall watch wait between passes"),
    "CONTROL_AUDIT_DRAIN_BLOCK": Setting(
        "ingest", "DRAIN_BLOCK", 1024 * 1024,
        ("4096", "1073741824"), ("4095", "1073741825"), "bytes of an audit file"),
    "CONTROL_HOLD_TIMEOUT": Setting(
        "holds", "HOLD_TIMEOUT", 120.0, *ABOVE_ZERO, "a held request waits"),
    "CONTROL_MAX_PENDING": Setting(
        "holds", "MAX_PENDING", 12, *FROM_ZERO,
        "cards all clients may have waiting; 0 refuses every hold"),
    "CONTROL_MAX_PENDING_PER_CLIENT": Setting(
        "holds", "MAX_PENDING_PER_CLIENT", 4, *FROM_ZERO,
        "cards one client may have waiting; 0 turns this cap off"),
    "CONTROL_MAX_WAITERS": Setting(
        "holds", "MAX_WAITERS", 16, *FROM_ZERO,
        "requests of all clients may block at once; 0 refuses every hold"),
    "CONTROL_MAX_WAITERS_PER_CLIENT": Setting(
        "holds", "MAX_WAITERS_PER_CLIENT", 8, *FROM_ZERO,
        "requests of one client may block at once; 0 turns this cap off"),
    "CONTROL_TOOL_HOLD_TIMEOUT": Setting(
        "holds", "TOOL_HOLD_TIMEOUT", 3600.0, *ABOVE_ZERO, "a tool ask waits"),
    "CONTROL_TOOL_GRANT_TIMEOUT": Setting(
        "holds", "TOOL_GRANT_TIMEOUT", 900.0, *GRANT, "a standing grant"),
    "CONTROL_MAX_TOOL_PENDING": Setting(
        "holds", "MAX_TOOL_PENDING", 12, ("0", SQLITE_MAX), ("-1", PAST_SQLITE),
        "tool asks of all clients may wait at once; 0 refuses every ask"),
    "CONTROL_MAX_TOOL_PENDING_PER_CLIENT": Setting(
        "holds", "MAX_TOOL_PENDING_PER_CLIENT", 4, *FROM_ZERO,
        "tool asks one client may have waiting; 0 turns this cap off"),
    "CONTROL_TOOL_WITHDRAW_COOLDOWN": Setting(
        "holds", "TOOL_WITHDRAW_COOLDOWN", 60.0,
        ("0", repr(CEILING), "inf"), ("-1", repr(PAST_CEILING)), "a withdrawn tool ask"),
    "CONTROL_TOOL_OUTCOME_WAIT": Setting(
        "holds", "TOOL_OUTCOME_WAIT", 120.0, *ABOVE_ZERO, "an approved card waits"),
    "CONTROL_TOOL_PREPARE_TIMEOUT": Setting(
        "holds", "TOOL_PREPARE_TIMEOUT", 120.0, *ABOVE_ZERO, "a call run before its card"),
    "CONTROL_LEASE_SECONDS": Setting(
        "policy", "LEASE_SECONDS", 1800.0, *GRANT, "a standing grant"),
    "CONTROL_PIN_LEASE_SECONDS": Setting(
        "policy", "PIN_LEASE_SECONDS", 14400.0, *GRANT, "a standing grant"),
    "CONTROL_AUTHORIZE_PORT": Setting(
        "app", "AUTHORIZE_PORT", 8091, *PORT, "The egress proxy dials"),
    "CONTROL_MANAGE_PORT": Setting(
        "app", "MANAGE_PORT", 8090, *PORT, "The approval UI dials"),
    "CONTROL_TOOL_PORT": Setting(
        "app", "TOOL_PORT", 8092, *PORT, "The MCP gateway dials"),
    "CONTROL_GIT_PORT": Setting(
        "app", "GIT_PORT", 8093, *PORT, "The git service dials"),
    "CONTROL_AUTHORIZE_BODY_MAX": Setting(
        "app", "AUTHORIZE_BODY_MAX", 64 * 1024, *FROM_ONE, "an egress question"),
    "CONTROL_TOOL_BODY_MAX": Setting(
        "app", "TOOL_BODY_MAX", 2 * 1024 * 1024, *FROM_ONE, "a tool question"),
    "CONTROL_GIT_BODY_MAX": Setting(
        "app", "GIT_BODY_MAX", 64 * 1024, *FROM_ONE, "a git question"),
    "CONTROL_AUDIT_GROUP_SCAN": Setting(
        "api_views", "AUDIT_GROUP_SCAN", 5000, ("1", SQLITE_MAX), ("0", PAST_SQLITE),
        "the grouped view folds"),
}


def _import(setting: Setting, env: str, raw: str | None):
    """``setting``'s value in its module executed afresh with ``raw`` in ``env``, or with
    nothing set if None; the suite's own instance is untouched."""
    spec = importlib.util.spec_from_file_location(
        f"dockade_{setting.module}_env_numbers", CONTROL_PLANE / f"{setting.module}.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ):
        os.environ.pop(env, None)
        if raw is not None:
            os.environ[env] = raw
        spec.loader.exec_module(module)
    return getattr(module, setting.name)


class EachSettingTests(unittest.TestCase):
    """Each setting where it is read, so a loosened bound or the wrong reader at one
    call site fails here, whatever the readers do."""

    def test_the_default_is_unchanged(self):
        for env, setting in SETTINGS.items():
            with self.subTest(env=env):
                got = _import(setting, env, None)
                self.assertEqual(got, setting.default)
                self.assertIs(type(got), type(setting.default))

    def test_each_bound_itself_loads_and_no_other_bound_exists(self):
        for env, setting in SETTINGS.items():
            for raw in setting.taken:
                with self.subTest(env=env, raw=raw):
                    self.assertEqual(_import(setting, env, raw),
                                     type(setting.default)(raw))

    def test_just_outside_each_bound_refuses_at_import_naming_it_and_why(self):
        for env, setting in SETTINGS.items():
            for raw in setting.refused:
                with self.subTest(env=env, raw=raw):
                    with self.assertRaises(ValueError) as caught:
                        _import(setting, env, raw)
                    self.assertIn(f"{env} {raw!r} is not ", str(caught.exception))
                    self.assertIn(setting.why, str(caught.exception))


class EverySettingIsCheckedTests(unittest.TestCase):
    #: Read in a script's ``main``, not at import, and tested where that script is.
    ELSEWHERE = frozenset({"AUDIT_RETENTION_DAYS"})

    def sources(self) -> dict[str, str]:
        found = {path.name: path.read_text() for path in sorted(CONTROL_PLANE.glob("*.py"))}
        self.assertIn("app.py", found, "the glob would check nothing")
        return found

    def test_no_module_converts_an_environment_read_itself(self):
        for name, source in self.sources().items():
            with self.subTest(module=name):
                self.assertEqual(bare_reads(source), [],
                                 f"{name} reads a numeric setting without a range; use "
                                 f"env_numbers.seconds or .count")

    def test_every_checked_setting_has_its_range_tested(self):
        read = set()
        for name, source in self.sources().items():
            with self.subTest(module=name):
                read |= checked_reads(
                    source, CHECKED,
                    handed_on_in="_grant_seconds" if name == "policy.py" else None)
        self.assertEqual(read, set(SETTINGS) | self.ELSEWHERE)

    def test_the_scan_sees_each_reader(self):
        for reader in CHECKED:
            with self.subTest(reader=reader):
                self.assertEqual(checked_reads(f'X = {reader}(\n    "A", "1")', CHECKED),
                                 {"A"})
        self.assertEqual(checked_reads('X = other.count("A")', CHECKED), set())

    def test_the_scan_fails_on_a_name_it_cannot_read(self):
        for call in ('env_numbers.count(NAME, "1")', 'env_numbers.count(env="A")'):
            for source in (f"\nX = {call}", f"def other(var):\n    return {call}"):
                with self.subTest(source=source), \
                        self.assertRaisesRegex(AssertionError,
                                               r"^line 2: env_numbers\.count is not given"):
                    checked_reads(source, CHECKED, handed_on_in="reader")

    def test_the_scan_lets_the_one_named_function_hand_a_name_on(self):
        source = 'def reader(var):\n    env_numbers.count("A")\n    env_numbers.count(var)'
        self.assertEqual(checked_reads(source, CHECKED, handed_on_in="reader"), {"A"})
        with self.assertRaisesRegex(AssertionError, "^line 3: "):
            checked_reads(source, CHECKED)


class BootLineTests(unittest.TestCase):
    """What ``_bootstrap`` prints about settings that are in range."""

    def _boot(self, interval=2.0, block=1 << 20, cooldown=60.0) -> str:
        out = io.StringIO()
        with mock.patch.object(cp.policy, "_seed_patterns", return_value=[]), \
                mock.patch.object(cp.store, "_init_db"), \
                mock.patch.object(cp.store, "_seed_if_empty", return_value=0), \
                mock.patch.object(cp.holds, "_expire_orphaned_holds"), \
                mock.patch.object(cp.holds, "TOOL_WITHDRAW_COOLDOWN", cooldown), \
                mock.patch.object(cp.ingest, "DRAIN_INTERVAL", interval), \
                mock.patch.object(cp.ingest, "DRAIN_BLOCK", block), \
                contextlib.redirect_stdout(out):
            cp._bootstrap()
        return out.getvalue()

    def _warned(self, **settings) -> list[str]:
        """The drain settings a boot warns about."""
        return [name for line in self._boot(**settings).splitlines() if "WARNING" in line
                for name in ("CONTROL_AUDIT_DRAIN_INTERVAL", "CONTROL_AUDIT_DRAIN_BLOCK")
                if name in line]

    def test_an_interval_above_the_stall_grace_warns(self):
        grace = cp.ingest.STALL_GRACE
        self.assertEqual(self._warned(interval=grace + 1), ["CONTROL_AUDIT_DRAIN_INTERVAL"])
        self.assertEqual(self._warned(interval=grace), [])

    def test_a_block_below_64_kib_warns(self):
        self.assertEqual(self._warned(block=65535), ["CONTROL_AUDIT_DRAIN_BLOCK"])
        self.assertEqual(self._warned(block=65536), [])

    def test_neither_warns_while_ingest_is_off(self):
        self.assertEqual(self._warned(interval=0.0, block=4096), [])

    def test_the_cooldown_is_said_in_words_when_it_never_ends(self):
        self.assertIn("(an ask withdrawn while pending counts for 60s more)", self._boot())
        endless = self._boot(cooldown=float("inf"))
        self.assertIn("(an ask withdrawn while pending counts for good)", endless)
        self.assertNotIn("infs", endless)


if __name__ == "__main__":
    unittest.main()
