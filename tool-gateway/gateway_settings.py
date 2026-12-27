# SPDX-License-Identifier: Apache-2.0
"""The gateway's numeric settings, read from the environment and checked once.

``float`` and ``int`` accept values a setting cannot use: NaN, the infinities, zero,
negatives, numbers past what a wait or a read can take. Each used to fail later and
somewhere else, as every call refused or a dead thread behind a green `/healthz`. So
every numeric setting is read through one of the two readers here, at module scope, and
a value outside its range is a refusal to start that names the setting.

A range is the narrowest that keeps every value with a meaning: a lower bound always,
and an upper one only where a larger value fails or stalls inside Python itself, or at a
stated margin below that. The one exception is the ceiling on seconds (``seconds``).

``SystemExit`` rather than a raise, as ``app._forbidden_nets`` refuses: under compose's
restart policy the message is what an operator finds in the log.

The name is prefixed because the tests import several images' modules by plain name
from one ``sys.path``.
"""
from __future__ import annotations

import os
import threading


def _refusal(env: str, raw: str, expected: str, why: str) -> SystemExit:
    return SystemExit(f"tool-gateway: {env} {raw!r} is not {expected}. {why} "
                      f"Refusing to start (fail closed).")


def seconds(env: str, default: float, why: str, *, zero_ok: bool = False) -> float:
    """``env`` as seconds: above 0, or from 0 with ``zero_ok``, and at most
    ``threading.TIMEOUT_MAX``.

    Past that ceiling a socket timeout or an ``Event.wait`` raises ``OverflowError``. It
    holds for every setting read here, including the two that reach neither
    (``execute.MAX_RESUME_WAIT``, ``app.DISCOVERY_INTERVAL``): for those it is one
    shared range, not a failure it prevents. NaN is neither above 0 nor equal to it, so
    it is refused too."""
    raw = os.environ.get(env, str(default))
    expected = (f"a number of seconds {'from' if zero_ok else 'above'} 0 and at most "
                f"{threading.TIMEOUT_MAX:.0f}")
    try:
        value = float(raw)
    except ValueError:
        raise _refusal(env, raw, expected, why) from None
    if not (value > 0 or (zero_ok and value == 0)) or value > threading.TIMEOUT_MAX:
        raise _refusal(env, raw, expected, why)
    return value


def count(env: str, default: int, why: str, *, low: int, high: int | None = None) -> int:
    """``env`` as a whole number from ``low``, and at most ``high`` when one is given."""
    raw = os.environ.get(env, str(default))
    expected = (f"a whole number from {low} up" if high is None
                else f"a whole number from {low} to {high}")
    try:
        value = int(raw)
    except ValueError:
        raise _refusal(env, raw, expected, why) from None
    if value < low or (high is not None and value > high):
        raise _refusal(env, raw, expected, why)
    return value
