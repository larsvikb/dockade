# SPDX-License-Identifier: Apache-2.0
"""The tool gateway's numeric settings: each refuses to start on a value it cannot use.

A setting read with a bare ``float`` or ``int`` takes NaN, an infinity, 0 or a negative
and fails later, somewhere that does not name it. ``tool-gateway/gateway_settings.py``
holds the two checked readers; these tests hold their ranges, each setting's own range
and default, and that no setting is read around them.
"""
from __future__ import annotations

import ast
import os
import threading
import unittest
from pathlib import Path
from typing import NamedTuple
from unittest import mock

from _loader import (
    load_discovery,
    load_execute,
    load_gateway_settings,
    load_held,
    load_outcomes,
    load_tool_gateway,
)

GATEWAY = Path(__file__).resolve().parents[1] / "tool-gateway"
READERS = "gateway_settings.py"

#: The largest value a socket timeout or an Event.wait takes, and a value past it.
CEILING = threading.TIMEOUT_MAX
PAST_CEILING = CEILING + 1

WHY = "Because the test says so."


class ReaderTestCase(unittest.TestCase):
    ENV = "GATEWAY_A_TEST_SETTING"

    def setUp(self):
        self.settings = load_gateway_settings()

    def read(self, reader, raw, *args, **kwargs):
        """``reader`` over ``raw`` in the environment, or over nothing set if None."""
        with mock.patch.dict(os.environ):
            os.environ.pop(self.ENV, None)
            if raw is not None:
                os.environ[self.ENV] = raw
            return reader(self.ENV, *args, **kwargs)

    def refuses(self, expected, reader, raw, *args, **kwargs):
        with self.assertRaises(SystemExit) as caught:
            self.read(reader, raw, *args, **kwargs)
        self.assertEqual(
            str(caught.exception),
            f"tool-gateway: {self.ENV} {raw!r} is not {expected}. {WHY} "
            f"Refusing to start (fail closed).")


class SecondsTests(ReaderTestCase):
    ABOVE = f"a number of seconds above 0 and at most {CEILING:.0f}"
    FROM = f"a number of seconds from 0 and at most {CEILING:.0f}"
    #: Unusable whichever lower bound a setting takes.
    NEVER = ("nan", "inf", "-inf", "-1", "-0.001", "1e10", repr(PAST_CEILING), "abc", "")

    def test_a_value_in_range_comes_back_as_a_float(self):
        for raw, value in (("0.001", 0.001), ("5", 5.0), (repr(CEILING), CEILING)):
            for zero_ok in (False, True):
                with self.subTest(raw=raw, zero_ok=zero_ok):
                    got = self.read(self.settings.seconds, raw, 7, WHY, zero_ok=zero_ok)
                    self.assertEqual(got, value)
                    self.assertIs(type(got), float)

    def test_unset_is_the_default_as_a_float(self):
        got = self.read(self.settings.seconds, None, 7, WHY)
        self.assertEqual(got, 7.0)
        self.assertIs(type(got), float)

    def test_an_unusable_value_is_refused_by_name_range_and_reason(self):
        for raw in self.NEVER:
            with self.subTest(raw=raw):
                self.refuses(self.ABOVE, self.settings.seconds, raw, 7, WHY)
                self.refuses(self.FROM, self.settings.seconds, raw, 7, WHY, zero_ok=True)

    def test_zero_is_refused_unless_the_setting_takes_it(self):
        self.refuses(self.ABOVE, self.settings.seconds, "0", 7, WHY)
        self.assertEqual(self.read(self.settings.seconds, "0", 7, WHY, zero_ok=True), 0.0)

    def test_the_ceiling_is_where_python_stops_waiting(self):
        # Why the ceiling is this number: one past it, a wait raises.
        lock = threading.Lock()
        self.assertTrue(lock.acquire(True, CEILING))
        with self.assertRaises(OverflowError):
            lock.acquire(True, PAST_CEILING)


class CountTests(ReaderTestCase):
    def test_a_value_in_range_comes_back_as_an_int(self):
        for raw, value in (("3", 3), ("4", 4), ("9", 9)):
            with self.subTest(raw=raw):
                got = self.read(self.settings.count, raw, 5, WHY, low=3, high=9)
                self.assertEqual(got, value)
                self.assertIs(type(got), int)

    def test_unset_is_the_default(self):
        self.assertEqual(self.read(self.settings.count, None, 5, WHY, low=3), 5)

    def test_with_no_ceiling_any_larger_number_is_taken(self):
        self.assertEqual(self.read(self.settings.count, str(1 << 70), 5, WHY, low=3),
                         1 << 70)

    def test_an_unusable_value_is_refused_by_name_range_and_reason(self):
        for raw in ("2", "0", "-4", "abc", "1.5", "nan", "inf", ""):
            with self.subTest(raw=raw):
                self.refuses("a whole number from 3 to 9",
                             self.settings.count, raw, 5, WHY, low=3, high=9)
                self.refuses("a whole number from 3 up",
                             self.settings.count, raw, 5, WHY, low=3)
        self.refuses("a whole number from 3 to 9",
                     self.settings.count, "10", 5, WHY, low=3, high=9)


class Setting(NamedTuple):
    load: object
    name: str
    default: float
    #: The bounds themselves, or a huge value where there is no upper one: all load.
    taken: tuple[str, ...]
    #: The value just outside each bound, which does not.
    refused: tuple[str, ...]
    #: Words of its own reason, which its refusal must carry rather than another's.
    why: str


HUGE = str(1 << 70)
ABOVE_ZERO = (("0.001", repr(CEILING)), ("0", repr(PAST_CEILING)))
FROM_ZERO = (("0", repr(CEILING)), ("-1", repr(PAST_CEILING)))
BACKUPS = (("1", "1000"), ("0", "1001"))
FROM_ONE = (("1", HUGE), ("0",))
HELD = (("0", HUGE), ("-1",))

SETTINGS = {
    "GATEWAY_DECIDE_TIMEOUT": Setting(
        load_execute, "DECIDE_TIMEOUT", 10.0, *ABOVE_ZERO, "governance decision"),
    "GATEWAY_CALL_TIMEOUT": Setting(
        load_execute, "CALL_TIMEOUT", 60.0, *ABOVE_ZERO, "whole tool call"),
    "GATEWAY_RESUME_POLL_INTERVAL": Setting(
        load_execute, "RESUME_POLL_INTERVAL", 1.0, *ABOVE_ZERO, "a resume's checks"),
    "GATEWAY_MAX_RESUME_WAIT": Setting(
        load_execute, "MAX_RESUME_WAIT", 45.0, *FROM_ZERO, "resume_tool_call may wait"),
    "GATEWAY_DISCOVERY_TIMEOUT": Setting(
        load_discovery, "TIMEOUT", 5.0, *ABOVE_ZERO, "each server's tool list"),
    "GATEWAY_REPLY_MAX": Setting(
        load_discovery, "REPLY_MAX", 16 * 1024 * 1024,
        ("1", "1073741824"), ("0", "1073741825"), "one server's reply"),
    "GATEWAY_ROSTER_INTERVAL": Setting(
        load_tool_gateway, "ROSTER_INTERVAL", 10.0, *ABOVE_ZERO, "wait between roster polls"),
    "GATEWAY_DISCOVERY_INTERVAL": Setting(
        load_tool_gateway, "DISCOVERY_INTERVAL", 300.0, *FROM_ZERO, "silent about an outage"),
    "GATEWAY_BODY_MAX": Setting(
        load_tool_gateway, "BODY_MAX", 1024 * 1024, *FROM_ONE, "bytes read of one request"),
    "GATEWAY_AGENT_PORT": Setting(
        load_tool_gateway, "AGENT_PORT", 8100,
        ("1", "65535"), ("0", "65536"), "dials this port"),
    "GATEWAY_AUDIT_MAX_BYTES": Setting(
        load_outcomes, "AUDIT_MAX_BYTES", 8 * 1024 * 1024, *FROM_ONE, "size a log file"),
    "GATEWAY_AUDIT_BACKUPS": Setting(
        load_outcomes, "AUDIT_BACKUPS", 3, *BACKUPS, "rotated files are kept"),
    "GATEWAY_AUDIT_FIELD_MAX": Setting(
        load_outcomes, "FIELD_MAX", 512, *FROM_ONE, "names, tokens, client and reason"),
    "GATEWAY_CONTENT_MAX_BYTES": Setting(
        load_outcomes, "CONTENT_MAX_BYTES", 16 * 1024 * 1024, *FROM_ONE, "size a log file"),
    "GATEWAY_CONTENT_BACKUPS": Setting(
        load_outcomes, "CONTENT_BACKUPS", 3, *BACKUPS, "rotated files are kept"),
    "GATEWAY_CONTENT_RECORD_MAX": Setting(
        load_outcomes, "CONTENT_RECORD_MAX", 256 * 1024, *FROM_ONE,
        "text kept of each response"),
    "GATEWAY_HELD_MAX_ENTRIES": Setting(
        load_held, "MAX_ENTRIES", 32, *HELD, "held for a human"),
    "GATEWAY_HELD_MAX_BYTES": Setting(
        load_held, "MAX_BYTES", 32 * 1024 * 1024, *HELD, "held for a human"),
}


class EachSettingTests(unittest.TestCase):
    """Each setting where it is read, so a loosened bound or the wrong reader at one
    call site fails here, whatever the readers do."""

    def test_the_default_is_unchanged(self):
        for env, setting in SETTINGS.items():
            with self.subTest(env=env), mock.patch.dict(os.environ):
                os.environ.pop(env, None)
                got = getattr(setting.load(), setting.name)
                self.assertEqual(got, setting.default)
                self.assertIs(type(got), type(setting.default))

    def test_each_bound_itself_loads_and_no_other_bound_exists(self):
        for env, setting in SETTINGS.items():
            for raw in setting.taken:
                with self.subTest(env=env, raw=raw):
                    got = getattr(setting.load({env: raw}), setting.name)
                    self.assertEqual(got, type(setting.default)(raw))

    def test_just_outside_each_bound_refuses_to_start_naming_it_and_why(self):
        for env, setting in SETTINGS.items():
            for raw in setting.refused:
                with self.subTest(env=env, raw=raw):
                    with self.assertRaises(SystemExit) as caught:
                        setting.load({env: raw})
                    self.assertIn(f"tool-gateway: {env} {raw!r} is not ",
                                  str(caught.exception))
                    self.assertIn(setting.why, str(caught.exception))


def _bare_reads(source: str) -> list[int]:
    """The lines of ``source`` where ``float`` or ``int`` is called on an expression that
    reads the environment, through ``os.environ``, ``os.getenv`` or either name imported
    bare, over however many lines. A read kept in a variable and converted later is not
    seen."""
    return [call.lineno for call in ast.walk(ast.parse(source))
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id in ("float", "int")
            and any((getattr(node, "attr", None) or getattr(node, "id", None))
                    in ("environ", "getenv") for node in ast.walk(call))]


def _checked_reads(source: str) -> set[str]:
    """The settings ``source`` reads through ``gateway_settings``."""
    return {call.args[0].value for call in ast.walk(ast.parse(source))
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
            and getattr(call.func.value, "id", None) == "gateway_settings"}


class EverySettingIsCheckedTests(unittest.TestCase):
    def sources(self) -> dict[str, str]:
        found = {path.name: path.read_text() for path in sorted(GATEWAY.glob("*.py"))
                 if path.name != READERS}
        self.assertIn("app.py", found, "the glob would check nothing")
        return found

    def test_no_module_converts_an_environment_read_itself(self):
        for name, source in self.sources().items():
            with self.subTest(module=name):
                self.assertEqual(_bare_reads(source), [],
                                 f"{name} reads a numeric setting without a range; use "
                                 f"gateway_settings.seconds or .count")

    def test_the_guard_sees_each_form_of_a_bare_read(self):
        for source in ('X = int(os.environ.get("A", "1"))', 'X = float(os.environ["A"])',
                       'X = int(os.getenv("A", "1"))', 'X = float(getenv("A"))',
                       'X = int(environ["A"])', 'X = int(\n    os.environ.get(\n"A"))'):
            with self.subTest(source=source):
                self.assertEqual(_bare_reads(source), [1])
        for source in ('X = os.environ.get("A", "")', "X = int(value)"):
            with self.subTest(source=source):
                self.assertEqual(_bare_reads(source), [])

    def test_every_checked_setting_has_its_range_tested_here(self):
        read = set().union(*map(_checked_reads, self.sources().values()))
        self.assertEqual(read, set(SETTINGS))


if __name__ == "__main__":
    unittest.main()
