# SPDX-License-Identifier: Apache-2.0
"""The control plane's numeric settings, read from the environment and checked once.

``float`` and ``int`` accept values a setting cannot use: NaN, the infinities, zero,
negatives, numbers past what a sleep, a read or a SQLite bind can take. Those fail later
and somewhere else: an infinite drain interval stops the audit ingest, and the watch
that would report it, without a word. So every numeric setting is read through one of
the two readers here, where its module is imported (``audit_prune`` reads its own in
``main``), and a value outside its range raises, naming the setting.

A range is the narrowest that keeps every value with a meaning: a lower bound always,
and an upper one only where a larger value fails or stalls inside Python itself, or
where the setting states its own. The one exception is the shared ceiling on seconds
(``seconds``).

``ValueError``, which ``policy._grant_seconds`` answers with too. Defaults are strings
straight after the name: tests/test_topology.py reads them there. A name no other
image's module has, because the tests import several images' modules by plain name from
one ``sys.path``.
"""
from __future__ import annotations

import math
import os
import threading

#: The largest number SQLite binds: past it sqlite3 raises ``OverflowError``. The
#: ceiling of a count that reaches a query.
SQLITE_INT_MAX = 2 ** 63 - 1


def _refusal(env: str, raw: str, expected: str, why: str) -> ValueError:
    return ValueError(f"{env} {raw!r} is not {expected}. {why}")


def seconds(env: str, default: str, why: str, *, zero_ok: bool = False,
            inf_ok: bool = False, high: float = threading.TIMEOUT_MAX) -> float:
    """``env`` as seconds: above 0, or from 0 with ``zero_ok``, and at most ``high``;
    infinity only with ``inf_ok``.

    Past ``threading.TIMEOUT_MAX`` an ``Event.wait`` raises ``OverflowError``. It is the
    ceiling of every setting that states no other, including those that reach no wait:
    for those it is one shared range, which keeps arithmetic on them finite. NaN is
    neither above 0 nor equal to it, so it is refused too."""
    raw = os.environ.get(env, default)
    expected = (f"a number of seconds {'from' if zero_ok else 'above'} 0 and at most "
                f"{high:.0f}{', or inf' if inf_ok else ''}")
    try:
        value = float(raw)
    except ValueError:
        raise _refusal(env, raw, expected, why) from None
    if inf_ok and value == math.inf:
        return value
    if not (value > 0 or (zero_ok and value == 0)) or value > high:
        raise _refusal(env, raw, expected, why)
    return value


def count(env: str, default: str, why: str, *, low: int, high: int | None = None) -> int:
    """``env`` as a whole number from ``low``, and at most ``high`` when one is given."""
    raw = os.environ.get(env, default)
    expected = (f"a whole number from {low} up" if high is None
                else f"a whole number from {low} to {high}")
    try:
        value = int(raw)
    except ValueError:
        raise _refusal(env, raw, expected, why) from None
    if value < low or (high is not None and value > high):
        raise _refusal(env, raw, expected, why)
    return value
