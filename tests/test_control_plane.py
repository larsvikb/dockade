# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the control plane's security-load-bearing logic
(``control-plane/policy.py`` and ``holds.py``): the policy decision ``_decide``
(block-wins-over-allow, subdomain semantics, default-hold, and per-client-class
scoping), the per-tool decision ``_decide_tool`` that answers the same question for
the MCP gateway's surface, the address -> class mapping that feeds the first, and
the hold registry (``_reserve_hold`` / ``_release_hold``: the two caps, and duplicate
grouping).

The hold cap is exactly what ``boundary-check.sh`` cannot assert: a request over
a full cap reaches the agent as the proxy's not-decided 503, but which cap refused
it, and the cap's concurrency/availability behavior, are invisible from the sandbox's
vantage point (see DESIGN.md). Here we test the reservation function directly.

Dependency-free: ``fastapi``/``pydantic`` are stubbed (see ``tests/_loader.py``),
and the store is a throwaway SQLite file in this module's own temp dir, bound in
``setUpModule`` (``use_control_store`` in ``tests/_loader.py``)."""
from __future__ import annotations

import atexit
import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from typing import ClassVar
from unittest import mock

# A throwaway store, with seeding suppressed (we drive the rules table directly).
_TMP = tempfile.mkdtemp(prefix="dockade-cp-test-")
atexit.register(shutil.rmtree, _TMP, ignore_errors=True)
_DB = os.path.join(_TMP, "control.db")
_SEED = os.path.join(_TMP, "nonexistent-seed.txt")
# The import-time default for the control plane's store; ``setUpModule`` binds the
# store to these paths while this module's tests run, since another module may
# have loaded it first.
os.environ["CONTROL_DB"] = _DB
os.environ["CONTROL_SEED"] = _SEED

from _loader import (  # noqa: E402 (the env above is the import-time default)
    ROOT,
    load_control_plane,
    use_control_store,
)

cp = load_control_plane()


def setUpModule():
    use_control_store(cp, _DB, _SEED)


CLASS = cp.store.LEGACY_CLIENT_CLASS          # the class these tests decide as


def _set_rules(rules):
    """Replace the rules table with (pattern, action) or (pattern, action, class)
    tuples. The two-element form is the common case — a rule for ``CLASS`` — so the
    class-scoping tests are the ones that have to say so, not every other test."""
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM rules")
        conn.executemany(
            "INSERT INTO rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?, 'test', 0, ?)",
            [r if len(r) == 3 else (*r, CLASS) for r in rules])
        conn.commit()


def _set_leases(leases):
    """Replace the leases table with (host, seconds_from_now),
    (host, seconds_from_now, class) or (host, seconds_from_now, class, approval_id)
    tuples. The approval id defaults to ``test-approval``.

    The offset is RELATIVE and applied here, so a test says "expired 5 seconds ago"
    (-5) or "half an hour left" (1800) rather than computing an absolute instant — the
    thing under test is the boundary, and an absolute timestamp in the fixture puts
    arithmetic on both sides of it."""
    now = time.time()
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM leases")
        conn.executemany(
            "INSERT INTO leases(host, client_class, approval_id, created_at, "
            "expires_at, granted_by) VALUES (?,?,?,?,?, 'test')",
            [(host, cls, card, now, now + offset)
             for host, offset, cls, card in
             [(*le, *(CLASS, "test-approval")[len(le) - 2:]) for le in leases]])
        conn.commit()


class DecideTests(unittest.TestCase):
    def setUp(self):
        cp.store._init_db()
        _set_rules([])

    def test_unmatched_host_is_held(self):
        decision, reason = cp.policy._decide("unknown.example.com", CLASS)
        self.assertEqual(decision, "hold")
        self.assertIn("held for approval", reason)

    def test_exact_allow_rule(self):
        _set_rules([("example.com", "allow")])
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "allow")
        # A bare rule must not authorize a subdomain.
        self.assertEqual(cp.policy._decide("a.example.com", CLASS)[0], "hold")

    def test_block_rule_denies(self):
        _set_rules([("blocked.com", "block")])
        self.assertEqual(cp.policy._decide("blocked.com", CLASS)[0], "deny")

    def test_block_wins_over_allow(self):
        # A host can't be both allowed and blocked by one pattern in one class
        # (UNIQUE(pattern, client_class)), but two DISTINCT patterns can both match a
        # host — e.g. a wildcard allow with a specific-subdomain block. Block wins.
        _set_rules([(".example.com", "allow"), ("evil.example.com", "block")])
        decision, reason = cp.policy._decide("evil.example.com", CLASS)
        self.assertEqual(decision, "deny")
        self.assertIn("blocked", reason)
        # A sibling under the same wildcard is still allowed.
        self.assertEqual(cp.policy._decide("safe.example.com", CLASS)[0], "allow")

    def test_subdomain_allow_matches_apex_and_children(self):
        _set_rules([(".example.com", "allow")])
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("a.b.example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("notexample.com", CLASS)[0], "hold")

    def test_decision_is_case_insensitive(self):
        _set_rules([("example.com", "allow")])
        self.assertEqual(cp.policy._decide("EXAMPLE.COM", CLASS)[0], "allow")

    def test_trailing_fqdn_dot_is_normalized(self):
        # `evil.com.` and `evil.com` are the same destination, so an operator BLOCK of
        # `evil.com` must not be evadable with the trailing-dot spelling — which would
        # otherwise miss the rule, land in a hold and be re-promptable indefinitely.
        _set_rules([("evil.com", "block")])
        self.assertEqual(cp.policy._decide("evil.com.", CLASS)[0], "deny")
        # A trailing dot on an allowed host still resolves to allow, not hold.
        _set_rules([("example.com", "allow")])
        self.assertEqual(cp.policy._decide("example.com.", CLASS)[0], "allow")


class LandingTests(unittest.TestCase):
    """``_landing``: where the hosts a stored pattern names land, in ``_decide``'s
    own pairs. The audit reasons of a rule's create and revoke are built from it, so
    a pair that disagrees with ``_decide`` is an audit row stating the wrong decision.
    "fresh.example.com" stands for a subdomain no narrower rule or lease names."""

    def setUp(self):
        cp.store._init_db()
        _set_rules([])
        _set_leases([])

    def _landing(self, pattern, client_class=CLASS):
        with cp.store._connect() as conn:
            return cp.policy._landing(conn, pattern, client_class)

    def test_an_exact_pattern_lands_as_decide_says(self):
        for rules, leases in (([], []), ([(".example.com", "allow")], []),
                              ([(".example.com", "block")], []),
                              ([], [("api.example.com", 300)])):
            with self.subTest(rules=rules, leases=leases):
                _set_rules(rules)
                _set_leases(leases)
                self.assertEqual(self._landing("api.example.com"),
                                 (cp.policy._decide("api.example.com", CLASS), None))

    def test_a_wildcard_reports_apex_and_subtree_apart(self):
        # An exact rule and a live lease on the apex each land it apart from the
        # subdomains; both answers are `_decide`'s, for the apex and for a fresh one.
        for rules, leases in (([("example.com", "block")], []),
                              ([], [("example.com", 300)])):
            with self.subTest(rules=rules, leases=leases):
                _set_rules(rules)
                _set_leases(leases)
                apex, subtree = self._landing(".example.com")
                self.assertEqual(apex, cp.policy._decide("example.com", CLASS))
                self.assertEqual(subtree,
                                 cp.policy._decide("fresh.example.com", CLASS))
                self.assertNotEqual(apex[0], subtree[0])

    def test_apex_and_subtree_are_equal_when_one_wider_rule_decides_both(self):
        _set_rules([(".com", "block")])
        apex, subtree = self._landing(".example.com")
        self.assertEqual(apex, subtree)

    def test_the_subtree_ignores_narrower_rules_but_honours_a_wider_wildcard(self):
        # `.api.example.com` and `www.example.com` name only part of the subtree, so
        # they decide no fresh subdomain; `.example.com` covers all of `.a.example.com`.
        _set_rules([(".api.example.com", "block"), ("www.example.com", "block")])
        self.assertEqual(self._landing(".example.com")[1][0], "hold")
        _set_rules([(".example.com", "allow")])
        self.assertEqual(self._landing(".a.example.com")[1],
                         cp.policy._decide("fresh.a.example.com", CLASS))
        self.assertEqual(self._landing(".a.example.com")[1][0], "allow")

    def test_a_block_beats_an_allow_in_the_subtree(self):
        _set_rules([(".example.com", "allow"), (".com", "block")])
        self.assertEqual(self._landing(".example.com")[1][0], "deny")

    def test_other_classes_rules_are_ignored_but_named_in_the_hold(self):
        _set_rules([(".example.com", "allow", "other")])
        apex, subtree = self._landing(".example.com")
        self.assertEqual(apex[0], "hold")
        self.assertEqual(subtree, cp.policy._decide("fresh.example.com", CLASS))
        self.assertIn("matched only for: other", subtree[1])


def _set_tool_rules(rules, servers=()):
    """Replace the tool_rules table with (server, tool, action) tuples, and register
    every server they name — plus any in ``servers`` — as ENABLED.

    The registration is part of the fixture rather than a separate call because a rule
    on an unregistered or disabled server decides nothing (``_decide_tool``), so
    without it every test below would pass for that reason instead of the one it is
    about — the vacuous pass this suite exists to avoid. ``servers`` is for the tests
    whose subject is a server with NO rule on it; the two server-state refusals have
    their own tests."""
    named = dict.fromkeys([*(r[0] for r in rules), *servers])
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM tool_rules")
        conn.execute("DELETE FROM mcp_servers")
        conn.executemany(
            "INSERT INTO mcp_servers(server, enabled, auth_type, created_at) "
            "VALUES (?, 1, 'none', 0)", [(server,) for server in named])
        conn.executemany(
            "INSERT INTO tool_rules(server, tool, action, source, created_at) "
            "VALUES (?,?,?, 'test', 0)", rules)
        conn.commit()


class DecideToolTests(unittest.TestCase):
    """``_decide_tool`` — the gateway's surface. Every test here is a place the tool
    path deliberately does NOT behave like the egress path above, which is the only
    reason this needs its own class: the shared vocabulary (three actions, a
    (thing, scope) key) makes the two look interchangeable, and the whole risk is
    someone later "fixing" one of these divergences into consistency."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([], servers=["mcp-github"])

    def test_an_unconfigured_tool_is_denied_not_held(self):
        # The divergence that matters most. An unmatched HOST is held, because the
        # set of hosts is unbounded and discovered at runtime; a server's tool set is
        # finite and enumerable, so the unknown can be refused for the price of a
        # configuration step. If this ever returns 'hold', the exposed tool list has
        # stopped being a configuration artifact.
        decision, reason = cp.policy._decide_tool("mcp-github", "merge_pull_request")
        self.assertEqual(decision, "deny")
        self.assertIn("denied, not held", reason)

    def test_an_unregistered_server_denies_before_any_rule_is_consulted(self):
        # And says so in its own words rather than borrowing the unconfigured-tool
        # reason: the operator action is registering a server, not writing a rule.
        _set_tool_rules([("mcp-github", "get_me", "allow")])
        decision, reason = cp.policy._decide_tool("mcp-nobody", "get_me")
        self.assertEqual(decision, "deny")
        self.assertIn("is registered", reason)

    def test_a_disabled_server_grants_nothing_its_rules_say(self):
        # The switch means "the gateway will no longer dial this server", and the
        # authority has to answer accordingly: a gateway that asks anyway — buggy,
        # racing a just-flipped switch, or compromised — must get a refusal rather
        # than a grant it is trusted not to act on.
        _set_tool_rules([("mcp-github", "get_me", "allow")])
        with cp.store._connect() as conn:
            conn.execute("UPDATE mcp_servers SET enabled=0 WHERE server='mcp-github'")
            conn.commit()
        decision, reason = cp.policy._decide_tool("mcp-github", "get_me")
        self.assertEqual(decision, "deny")
        self.assertIn("disabled", reason)

    def test_each_action_is_returned_as_itself(self):
        _set_tool_rules([("mcp-github", "get_me", "allow"),
                         ("mcp-github", "create_branch", "deny"),
                         ("mcp-github", "create_pull_request", "ask")])
        self.assertEqual(cp.policy._decide_tool("mcp-github", "get_me")[0], "allow")
        self.assertEqual(
            cp.policy._decide_tool("mcp-github", "create_branch")[0], "deny")
        self.assertEqual(
            cp.policy._decide_tool("mcp-github", "create_pull_request")[0], "ask")

    def test_a_rule_decides_only_for_its_own_server(self):
        # Tool names are not namespaced across servers, so the server half of the key
        # is load-bearing: an `issue_read` allowed on one server must not answer for a
        # different server's identically named tool.
        _set_tool_rules([("mcp-github", "issue_read", "allow")])
        self.assertEqual(cp.policy._decide_tool("mcp-github", "issue_read")[0],
                         "allow")
        self.assertEqual(cp.policy._decide_tool("mcp-other", "issue_read")[0], "deny")

    def test_tool_names_are_case_sensitive(self):
        # The opposite of `_decide`, which lowercases the host. A hostname is
        # case-insensitive by DNS; a tool name is an identifier the server chose, so
        # folding case would let one rule decide two distinct tools.
        _set_tool_rules([("mcp-github", "get_me", "allow")])
        self.assertEqual(cp.policy._decide_tool("mcp-github", "GET_ME")[0], "deny")

    def test_there_is_no_wildcard(self):
        # `.example.com` is a subdomain wildcard on the host path. A tool name has no
        # hierarchy, so nothing here may read a leading dot — or any other character —
        # as breadth. Both spellings are just names that do not match.
        _set_tool_rules([(".mcp-github", ".issue", "allow"),
                         ("mcp-github", "issue_", "allow")])
        self.assertEqual(cp.policy._decide_tool("mcp-github", "issue_read")[0], "deny")

    def test_an_unknown_stored_action_fails_closed(self):
        # Unreachable through the API, which validates on write — and handled anyway,
        # because the store is a file on a volume. A hand-edited or corrupted row must
        # never be the thing that grants.
        _set_tool_rules([("mcp-github", "get_me", "allowed"),      # not 'allow'
                         ("mcp-github", "get_teams", "")])
        for tool in ("get_me", "get_teams"):
            decision, reason = cp.policy._decide_tool("mcp-github", tool)
            self.assertEqual(decision, "deny", tool)
            self.assertIn("unknown action", reason)

    def test_a_missing_server_or_tool_is_denied(self):
        for server, tool in (("", "get_me"), ("mcp-github", ""), ("", ""),
                             (None, None)):
            self.assertEqual(cp.policy._decide_tool(server, tool)[0], "deny",
                             (server, tool))

    def test_surrounding_whitespace_does_not_defeat_a_deny(self):
        # A deny that a trailing space could slip past would be the worst possible
        # shape of this bug: the rule reads as policy in force in the UI while the
        # call it names goes through.
        _set_tool_rules([("mcp-github", "delete_file", "deny")])
        self.assertEqual(
            cp.policy._decide_tool(" mcp-github ", " delete_file ")[0], "deny")
        # ...and the same normalization on the allow side, so a stray space is a
        # consistent no-op rather than a silent downgrade to deny.
        _set_tool_rules([("mcp-github", "get_me", "allow")])
        self.assertEqual(cp.policy._decide_tool("mcp-github ", " get_me")[0], "allow")


#: The digest of a tool's arguments the pins below are made under, and a call is made
#: under unless a test says otherwise; and the digest of the same tool's arguments
#: after an upgrade moved them.
_SCHEMA = "5c" * 32
_MOVED = "e1" * 32


#: The sandbox the calls here come from, and a sibling's. Neither repeats within its
#: first 8 characters, so a prefix cut at the wrong offset reads differently.
_SANDBOX = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
_OTHER_SANDBOX = "0f9e8d7c6b5a49382716f5e4d3c2b1a0"


def _set_pins(pins, schema_digest=_SCHEMA):
    """Replace the tool_pins table with (server, tool, pins) tuples, or (server, tool,
    pins, seconds_from_now) for a timed pin, the offset relative as in ``_set_leases``
    and None for a permanent one. Three more parts may follow: the pin's approval id,
    ``test`` by default, its own digest, and the sandbox a timed pin answers,
    ``_SANDBOX`` by default. A dict is stored in its canonical form, as the writer will
    store it; a string is stored verbatim, as a hand-edited row would be. A pin with no
    digest of its own is bound to ``schema_digest``."""
    now = time.time()
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM tool_pins")
        conn.executemany(
            "INSERT INTO tool_pins(server, tool, pins_json, approval_id, created_at, "
            "granted_by, expires_at, schema_digest, sandbox) "
            "VALUES (?,?,?,?, 0, 'test', ?, ?, ?)",
            [(server, tool, p if isinstance(p, str) else cp.policy._canonical_pins(p),
              card, None if offset is None else now + offset, digest,
              "" if offset is None else sandbox)
             for server, tool, p, offset, card, digest, sandbox in
             [(*pin, *(None, "test", schema_digest, _SANDBOX)[len(pin) - 3:])
              for pin in pins]])
        conn.commit()


#: A `create_pull_request` call on the pinned repository.
_PR = {"owner": "acme", "repo": "dockade", "title": "t", "body": "b",
       "head": "topic", "base": "main"}


class PinnedAllowDecisionTests(unittest.TestCase):
    """``_decide_tool`` with a pin: an `ask` answered in advance, and nothing more.

    Every test here is one direction a pin must NOT reach. A pin that answered a call a
    card could not have released would be the ladder granting past the operator."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([("mcp-github", "create_pull_request", "ask")])
        _set_pins([("mcp-github", "create_pull_request",
                    {"owner": "acme", "repo": "dockade"})])

    def _decide(self, args, server="mcp-github", tool="create_pull_request",
                schema_digest=_SCHEMA):
        return cp.policy._decide_tool(server, tool, args, schema_digest)

    def test_a_call_carrying_the_pinned_values_is_allowed_and_names_the_pin(self):
        decision, reason = self._decide(_PR)
        self.assertEqual(decision, "allow")
        self.assertIn("by pin", reason)
        self.assertIn("pinned: owner, repo", reason)

    def test_the_unpinned_fields_are_free(self):
        self.assertEqual(self._decide({**_PR, "title": "another", "draft": True,
                                       "reviewers": ["someone"]})[0], "allow")

    def test_a_call_that_misses_the_pin_asks_rather_than_being_denied(self):
        # `Dockade` is the case that matters: GitHub would read it as the pinned
        # repository, and it still gets a card, because a pin compares exactly.
        missing = {k: v for k, v in _PR.items() if k != "repo"}
        for args in ({**_PR, "repo": "widgets"}, {**_PR, "repo": "Dockade"},
                     {**_PR, "repo": "dockade "}, missing):
            with self.subTest(args=args):
                self.assertEqual(self._decide(args)[0], "ask")

    def test_no_pin_is_read_without_arguments(self):
        # What the claim passes: its call was answered by a human, not by a pin.
        self.assertEqual(
            cp.policy._decide_tool("mcp-github", "create_pull_request")[0], "ask")
        for args in (None, [], "dockade", 1):
            self.assertEqual(self._decide(args)[0], "ask", args)

    def test_a_pin_cannot_soften_a_deny(self):
        _set_tool_rules([("mcp-github", "create_pull_request", "deny")])
        self.assertEqual(self._decide(_PR)[0], "deny")

    def test_a_pin_cannot_reach_an_unruled_tool(self):
        _set_tool_rules([], servers=["mcp-github"])
        self.assertEqual(self._decide(_PR)[0], "deny")

    def test_a_pin_decides_nothing_on_a_disabled_server(self):
        with cp.store._connect() as conn:
            conn.execute("UPDATE mcp_servers SET enabled=0 WHERE server='mcp-github'")
            conn.commit()
        self.assertEqual(self._decide(_PR)[0], "deny")

    def test_under_an_allow_rule_the_rule_answers(self):
        _set_tool_rules([("mcp-github", "create_pull_request", "allow")])
        decision, reason = self._decide(_PR)
        self.assertEqual(decision, "allow")
        self.assertIn("by rule", reason)

    def test_a_pin_answers_only_its_own_server_and_tool(self):
        _set_tool_rules([("mcp-github", "create_pull_request", "ask"),
                         ("mcp-github", "update_pull_request", "ask"),
                         ("mcp-other", "create_pull_request", "ask")])
        self.assertEqual(self._decide(_PR, tool="update_pull_request")[0], "ask")
        self.assertEqual(self._decide(_PR, server="mcp-other")[0], "ask")

    def test_several_pins_on_one_tool_are_alternatives(self):
        _set_pins([("mcp-github", "create_pull_request",
                    {"owner": "acme", "repo": "dockade"}),
                   ("mcp-github", "create_pull_request",
                    {"owner": "acme", "repo": "widgets"})])
        self.assertEqual(self._decide(_PR)[0], "allow")
        self.assertEqual(self._decide({**_PR, "repo": "widgets"})[0], "allow")
        self.assertEqual(self._decide({**_PR, "repo": "other"})[0], "ask")

    def test_values_compare_as_the_server_receives_them_not_by_python_equality(self):
        # `True == 1` and `147 == 147.0` in Python; a server gets three values.
        _set_tool_rules([("mcp-github", "add_issue_comment", "ask")])
        _set_pins([("mcp-github", "add_issue_comment",
                    {"issue_number": 147, "locked": True})])
        pinned = {"issue_number": 147, "locked": True, "body": "b"}
        self.assertEqual(self._decide(pinned, tool="add_issue_comment")[0], "allow")
        for args in ({**pinned, "issue_number": 147.0},
                     {**pinned, "issue_number": "147"},
                     {**pinned, "locked": 1}):
            with self.subTest(args=args):
                self.assertEqual(self._decide(args, tool="add_issue_comment")[0],
                                 "ask")

    def test_keys_differing_only_in_case_get_a_card(self):
        # Which of the two a case-insensitive decoder reads as `repo` is not this
        # code's to know, so neither is taken as the pinned one.
        self.assertEqual(self._decide({**_PR, "Repo": "secrets"})[0], "ask")

    def test_a_key_outside_the_identifier_shape_gets_a_card(self):
        # U+017F folds to `s` in Go's encoding/json; U+FF52 is a fullwidth `r`; the
        # newline is what `$` would have let through where `fullmatch` does not.
        for key in ("i\u017f\u017fue_number", "\uff52epo", "repo\n",
                    "x-mcp-header", "a b", ""):
            with self.subTest(key=key):
                self.assertEqual(self._decide({**_PR, key: "v"})[0], "ask")

    def test_a_list_or_object_in_a_pinned_field_never_matches(self):
        for value in (["dockade"], {"name": "dockade"}):
            with self.subTest(value=value):
                self.assertEqual(self._decide({**_PR, "repo": value})[0], "ask")

    def test_a_row_that_holds_no_pin_set_matches_nothing(self):
        # The empty set above all: it would answer every call to the tool.
        for raw in ("{}", "not json", "[]", '"dockade"', '{"repo": null}',
                    '{"repo": 1.5}', '{"repo": ["dockade"]}', '{"re po": "dockade"}',
                    json.dumps({"repo": "d" * (cp.policy._PIN_VALUE_MAX + 1)})):
            with self.subTest(raw=raw):
                _set_pins([("mcp-github", "create_pull_request", raw)])
                self.assertEqual(self._decide({**_PR, "repo": "dockade"})[0], "ask")

    def test_a_blob_pin_set_answers_no_call(self):
        # The same JSON that answers a call as TEXT answers none as a UTF-8 or UTF-16
        # BLOB: `_parse_pins` accepts `str` only.
        raw_text = cp.policy._canonical_pins({"owner": "acme", "repo": "dockade"})
        _set_pins([])
        ask_alone = self._decide(_PR)
        _set_pins([("mcp-github", "create_pull_request", raw_text)])
        self.assertEqual(self._decide(_PR)[0], "allow")
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding):
                _set_pins([])
                with cp.store._connect() as conn:
                    conn.execute(
                        "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                        "created_at, granted_by, expires_at, schema_digest, sandbox) "
                        "VALUES ('mcp-github', 'create_pull_request', ?, 'blob', 0, "
                        "'test', NULL, ?, '')",
                        (raw_text.encode(encoding), _SCHEMA))
                    conn.commit()
                self.assertEqual(self._decide(_PR), ask_alone)

    def test_parse_pins_returns_none_on_recursion_error(self):
        # The depth at which json.loads raises is the interpreter's, so prove the
        # catch with a stand-in as well as real deep TEXT. A BLOB is refused before
        # json.loads because `_parse_pins` accepts `str` only.
        with mock.patch.object(
            cp.policy.json, "loads",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            self.assertIsNone(cp.policy._parse_pins('{"repo":"dockade"}'))
        for deep in ("[" * 200000, b"[" * 200000):
            with self.subTest(kind=type(deep).__name__):
                self.assertIsNone(cp.policy._parse_pins(deep))

    def test_a_deeply_nested_pin_row_grants_nothing_and_does_not_fail_decision(self):
        valid = ("mcp-github", "create_pull_request", {"owner": "acme", "repo": "dockade"})
        missed_call = {**_PR, "repo": "widgets"}
        ask_with_valid = self._decide(missed_call)
        _set_pins([])
        ask_alone = self._decide(_PR)
        for deep in ("[" * 200000, b"[" * 200000):
            with self.subTest(kind=type(deep).__name__):
                _set_pins([valid])
                with cp.store._connect() as conn:
                    conn.execute(
                        "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                        "created_at, granted_by, expires_at, schema_digest, sandbox) "
                        "VALUES ('mcp-github', 'create_pull_request', ?, 'deep', 0, "
                        "'test', NULL, ?, '')",
                        (deep, _SCHEMA))
                    conn.commit()
                decision, reason = self._decide(_PR)
                self.assertEqual(decision, "allow")
                self.assertIn("by pin", reason)
                self.assertIn("pinned: owner, repo", reason)
                self.assertEqual(self._decide(missed_call), ask_with_valid)
                with cp.store._connect() as conn:
                    conn.execute("DELETE FROM tool_pins WHERE approval_id != 'deep'")
                    conn.commit()
                self.assertEqual(self._decide(_PR), ask_alone)

    def test_equal_pin_sets_are_one_stored_string(self):
        # What makes UNIQUE(server, tool, pins_json, sandbox) mean what it says.
        self.assertEqual(cp.policy._canonical_pins({"repo": "dockade", "owner": "l"}),
                         cp.policy._canonical_pins({"owner": "l", "repo": "dockade"}))


class PinCandidateTests(unittest.TestCase):
    """``_pin_candidates``: what a card may pin, derived from the call it is for."""

    def test_arguments_too_deep_to_parse_are_refused(self):
        # Raised by a stand-in: the depth at which the real parser gives up is the
        # interpreter's.
        with mock.patch.object(
            cp.policy.json, "loads",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            c = cp.policy._pin_candidates('{"owner":"acme"}', _SCHEMA)
        self.assertEqual(c, {"fields": [], "unpinnable": [],
                             "refused": cp.policy.NOT_AN_OBJECT})

    def _candidates(self, args):
        return cp.policy._pin_candidates(json.dumps(args), _SCHEMA)

    def test_the_pinnable_fields_carry_the_values_a_pin_would_hold(self):
        c = self._candidates({**_PR, "draft": False, "reviewers": ["x"]})
        self.assertIsNone(c["refused"])
        self.assertEqual([f["field"] for f in c["fields"]],
                         ["base", "body", "draft", "head", "owner", "repo", "title"])
        values = {f["field"]: f["value"] for f in c["fields"]}
        self.assertEqual((values["owner"], values["draft"]), ('"acme"', "false"))
        self.assertEqual(c["unpinnable"], [{"field": "reviewers", "why": "a list"}])

    def test_every_subset_of_the_offered_fields_answers_the_call_it_came_from(self):
        # The bound that keeps the choice honest: nothing is offered that the call on
        # the card does not itself carry.
        args = {**_PR, "pullNumber": 147, "draft": True}
        offered = [f["field"] for f in self._candidates(args)["fields"]]
        for chosen in ([offered[0]], ["owner", "repo"], offered):
            with self.subTest(chosen=chosen):
                self.assertTrue(cp.policy._pin_matches(
                    {field: args[field] for field in chosen}, args))

    def test_each_unpinnable_value_says_why(self):
        c = self._candidates({"a": 1.5, "b": None, "c": {"x": 1}, "d": [1],
                              "e": "x" * (cp.policy._PIN_VALUE_MAX + 1), "f": "ok"})
        self.assertEqual({u["field"]: u["why"].split(",")[0] for u in c["unpinnable"]},
                         {"a": "a number with a fraction or an exponent", "b": "null",
                          "c": "an object", "d": "a list",
                          "e": f"longer than {cp.policy._PIN_VALUE_MAX} characters"})
        self.assertEqual([f["field"] for f in c["fields"]], ["f"])

    def test_an_ambiguous_call_offers_nothing(self):
        # A pin made from it could never answer a call shaped like it.
        for args in ({**_PR, "Repo": "other"}, {**_PR, "x-y": 1}):
            with self.subTest(args=args):
                c = self._candidates(args)
                self.assertEqual(c["fields"], [])
                self.assertIn("no pin could answer", c["refused"])

    def test_a_call_with_nothing_pinnable_is_refused_in_words(self):
        for raw in ("[]", '"x"', "not json", None, "{}", '{"reviewers": ["x"]}'):
            with self.subTest(raw=raw):
                c = cp.policy._pin_candidates(raw, _SCHEMA)
                self.assertEqual(c["fields"], [])
                self.assertTrue(c["refused"])


class ToolRulingTests(unittest.TestCase):
    """``_tool_ruling`` credits a pin's card only when that pin answered the call, so a
    search by the card's id finds the calls its pin let through and nothing a rule, a
    refusal or another pin decided."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([("mcp-github", "create_pull_request", "ask")])
        _set_pins([])

    def _ruling(self, args=_PR, schema_digest=_SCHEMA, server="mcp-github",
                tool="create_pull_request", sandbox=_SANDBOX):
        return cp.policy._tool_ruling(server, tool, args, schema_digest, sandbox)

    def test_an_answering_pin_carries_its_card(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, None,
                    "card-pin")])
        decision, reason, card = self._ruling()
        self.assertEqual((decision, card), ("allow", "card-pin"))
        self.assertIn("by pin", reason)

    def test_of_two_met_pins_the_answering_ones_card_is_credited(self):
        # The permanent pin comes first in ``_pins_met``'s order but was made under
        # other arguments, so it does not answer: the timed pin under the call's
        # digest does, and its card is the one the allow names.
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 600,
                    "card-timed"),
                   ("mcp-github", "create_pull_request", {"owner": "acme"}, None,
                    "card-moved", _MOVED)])
        with cp.store._connect() as conn:
            met = cp.policy._pins_met(conn, "mcp-github", "create_pull_request", _PR,
                                      time.time(), _SANDBOX)
        self.assertEqual([row["approval_id"] for row in met],
                         ["card-moved", "card-timed"])
        self.assertEqual(self._ruling()[::2], ("allow", "card-timed"))

    def test_no_card_when_no_pin_answers(self):
        pin = ("mcp-github", "create_pull_request", {"repo": "dockade"}, None,
               "card-pin")
        for name, rules, pins, call, want in (
                ("rule allow", [("mcp-github", "create_pull_request", "allow")],
                 [pin], {}, "allow"),
                ("rule deny", [("mcp-github", "create_pull_request", "deny")],
                 [pin], {}, "deny"),
                ("unregistered server", "DELETE FROM mcp_servers", [pin], {}, "deny"),
                ("disabled server", "UPDATE mcp_servers SET enabled=0", [pin], {},
                 "deny"),
                ("a call that misses the pin", None, [pin],
                 {"args": {**_PR, "repo": "widgets"}}, "ask"),
                ("met only under another digest", None,
                 [(*pin, _MOVED)], {}, "ask"),
                ("an expired pin", None, [(*pin[:3], -3600, "card-pin")], {}, "ask"),
                ("a call with no digest", None, [pin], {"schema_digest": None}, "ask"),
                ("a pin on another tool", None,
                 [("mcp-github", "merge_pull_request", *pin[2:])], {}, "ask")):
            with self.subTest(name):
                _set_tool_rules(rules if isinstance(rules, list) else
                                [("mcp-github", "create_pull_request", "ask")])
                if isinstance(rules, str):
                    with cp.store._connect() as conn:
                        conn.execute(rules)
                        conn.commit()
                _set_pins(pins)
                decision, _, card = self._ruling(**call)
                self.assertEqual((decision, card), (want, None))

    def test_decide_tool_is_still_the_pair_the_ruling_starts_with(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"})])
        pair = cp.policy._decide_tool("mcp-github", "create_pull_request", _PR,
                                      _SCHEMA)
        self.assertEqual(len(pair), 2)
        self.assertEqual(pair, self._ruling()[:2])
        self.assertEqual(pair[0], "allow")


class TimedPinDecisionTests(unittest.TestCase):
    """``_decide_tool`` with a pin that expires: it answers until its deadline and
    not after, and the reason says how long it has left."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([("mcp-github", "create_pull_request", "ask")])

    def _decide(self, sandbox=_SANDBOX):
        return cp.policy._decide_tool("mcp-github", "create_pull_request", _PR, _SCHEMA,
                                      sandbox)

    def test_a_live_timed_pin_answers_and_names_its_remaining_time(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 7200)])
        decision, reason = self._decide()
        self.assertEqual(decision, "allow")
        self.assertIn("pinned: repo, 1h59m left, sandbox a1b2c3d4 only)", reason)

    def test_an_expired_pin_asks_and_is_still_in_the_table(self):
        # Present and inert: the read enforces the deadline, not a sweep.
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, -3600)])
        self.assertEqual(self._decide()[0], "ask")
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM tool_pins").fetchone()[0], 1)

    def test_a_permanent_pin_is_the_reason_when_a_timed_one_also_matches(self):
        # The timed pin is the older row, so id order alone would name it.
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 600),
                   ("mcp-github", "create_pull_request", {"owner": "acme"})])
        reason = self._decide()[1]
        self.assertIn("pinned: owner)", reason)

    def test_of_two_timed_pins_the_longest_lived_is_the_reason(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 600),
                   ("mcp-github", "create_pull_request", {"owner": "acme"}, 7200)])
        self.assertIn("pinned: owner, 1h59m left", self._decide()[1])


class SandboxScopedPinDecisionTests(unittest.TestCase):
    """A timed pin answers only the sandbox whose card it was made from; a permanent
    pin answers every sandbox, and a call with no id."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([("mcp-github", "create_pull_request", "ask")])

    def _decide(self, sandbox):
        return cp.policy._decide_tool("mcp-github", "create_pull_request", _PR, _SCHEMA,
                                      sandbox)

    def test_a_timed_pin_answers_only_its_own_sandbox(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 600)])
        self.assertEqual(self._decide(_SANDBOX)[0], "allow")
        for sandbox in (_OTHER_SANDBOX, None):
            with self.subTest(sandbox=sandbox):
                self.assertEqual(self._decide(sandbox),
                                 ("ask", "'ask' by rule (create_pull_request on "
                                         "mcp-github)"))

    def test_a_permanent_pin_answers_every_sandbox_and_a_call_with_no_id(self):
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"})])
        for sandbox in (_SANDBOX, _OTHER_SANDBOX, None):
            with self.subTest(sandbox=sandbox):
                decision, reason = self._decide(sandbox)
                self.assertEqual(decision, "allow")
                self.assertNotIn("sandbox", reason)

    def test_another_sandboxs_pin_is_out_before_the_digest_test(self):
        # Under another digest, a pin the call met is named in the reason; one made
        # for another sandbox is not met at all, so nothing names it.
        _set_pins([("mcp-github", "create_pull_request", {"repo": "dockade"}, 600,
                    "card-a", _MOVED)])
        self.assertIn("pinned under other arguments", self._decide(_SANDBOX)[1])
        self.assertNotIn("pin", self._decide(_OTHER_SANDBOX)[1])
        with cp.store._connect() as conn:
            self.assertEqual(cp.policy._pins_met(
                conn, "mcp-github", "create_pull_request", _PR, time.time(),
                _OTHER_SANDBOX), [])


class SchemaBoundPinDecisionTests(unittest.TestCase):
    """``_decide_tool`` with the digest of the tool's arguments: a pin answers only a
    call made under the digest it was pinned under, so an upgrade that moves a
    dispatcher's arguments sends its pinned calls to a card instead of widening."""

    def setUp(self):
        cp.store._init_db()
        _set_tool_rules([("mcp-github", "issue_read", "ask")])
        _set_pins([("mcp-github", "issue_read", {"method": "get"})])

    def _decide(self, schema_digest, method="get"):
        return cp.policy._decide_tool(
            "mcp-github", "issue_read",
            {"method": method, "owner": "acme", "repo": "dockade", "issue_number": 1},
            schema_digest)

    def test_an_equal_digest_answers(self):
        self.assertEqual(self._decide(_SCHEMA)[0], "allow")

    def test_a_pin_on_method_asks_once_the_enum_gains_a_value(self):
        # The enum gaining `get_sub_issues` moves the digest; `get` is still `get`,
        # but what else the call can now do was not what the pin was made under.
        decision, reason = self._decide(_MOVED)
        self.assertEqual(decision, "ask")
        with cp.store._connect() as conn:
            pin_id = conn.execute("SELECT id FROM tool_pins").fetchone()[0]
        self.assertIn(f"pin {pin_id} on method matches the call's values but was "
                      f"pinned under other arguments of the tool", reason)

    def test_a_call_with_no_digest_asks(self):
        decision, reason = self._decide(None)
        self.assertEqual(decision, "ask")
        self.assertIn("the gateway sent no digest of the tool's arguments", reason)

    def test_a_row_with_no_digest_answers_nothing(self):
        _set_pins([("mcp-github", "issue_read", {"method": "get"})],
                  schema_digest=None)
        self.assertEqual(self._decide(_SCHEMA)[0], "ask")
        self.assertEqual(self._decide(None)[0], "ask")

    def test_of_two_pins_on_the_same_values_the_one_under_the_calls_digest_answers(self):
        # Two rows can meet one call only if their pin sets differ, as here.
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO tool_pins(server, tool, pins_json, approval_id, "
                "created_at, granted_by, schema_digest) VALUES ('mcp-github', "
                "'issue_read', ?, 't', 0, 't', ?)",
                (cp.policy._canonical_pins({"owner": "acme"}), _MOVED))
            conn.commit()
        self.assertIn("pinned: owner)", self._decide(_MOVED)[1])
        self.assertIn("pinned: method)", self._decide(_SCHEMA)[1])

    def test_a_pin_the_call_does_not_meet_is_not_named(self):
        self.assertEqual(self._decide(_MOVED, method="list")[1],
                         "'ask' by rule (issue_read on mcp-github)")

    def test_a_card_with_no_digest_is_refused_a_pin(self):
        c = cp.policy._pin_candidates(json.dumps({"method": "get"}), None)
        self.assertEqual((c["fields"], c["unpinnable"]), ([], []))
        self.assertIn("no digest of the tool's arguments", c["refused"])


class GrantSecondsTests(unittest.TestCase):
    """A timed grant's duration is refused at startup unless finite, above zero and at
    most ``GRANT_CEILING_SECONDS``: a NaN deadline is stored as NULL, which a pin reads
    as permanent, and an infinite or huge one is a standing grant."""

    def test_a_usable_duration_is_read(self):
        with mock.patch.dict(os.environ, {"CONTROL_X": "14400"}):
            self.assertEqual(cp.policy._grant_seconds("CONTROL_X", "1"), 14400.0)
        self.assertEqual(cp.policy._grant_seconds("CONTROL_UNSET_X", "1800"), 1800.0)

    def test_the_ceiling_itself_is_read(self):
        ceiling = cp.policy.GRANT_CEILING_SECONDS
        with mock.patch.dict(os.environ, {"CONTROL_X": repr(ceiling)}):
            self.assertEqual(cp.policy._grant_seconds("CONTROL_X", "1"), ceiling)

    def test_nan_infinity_and_nothing_are_refused(self):
        for value in ("nan", "inf", "-inf", "0", "-5"):
            with self.subTest(value=value), \
                    mock.patch.dict(os.environ, {"CONTROL_X": value}), \
                    self.assertRaisesRegex(ValueError, "CONTROL_X"):
                cp.policy._grant_seconds("CONTROL_X", "1")

    def test_over_the_ceiling_is_refused_naming_it(self):
        ceiling = cp.policy.GRANT_CEILING_SECONDS
        for value in (repr(ceiling + 1), "1e300"):
            with self.subTest(value=value), \
                    mock.patch.dict(os.environ, {"CONTROL_X": value}):
                with self.assertRaises(ValueError) as caught:
                    cp.policy._grant_seconds("CONTROL_X", "1")
                self.assertIn("CONTROL_X", str(caught.exception))
                self.assertIn(f"{ceiling:g}", str(caught.exception))

    def _import_fresh(self, module, env):
        spec = importlib.util.spec_from_file_location(
            f"dockade_{module}_grant", ROOT / f"control-plane/{module}.py")
        with mock.patch.dict(os.environ, env):
            spec.loader.exec_module(importlib.util.module_from_spec(spec))

    def test_every_grant_setting_refuses_a_bad_value_at_import(self):
        # The parser is only half of it: each module-level setting has to go through
        # it, so the control plane stops before it serves a request.
        over = repr(cp.policy.GRANT_CEILING_SECONDS + 1)
        for module, var in (("holds", "CONTROL_TOOL_GRANT_TIMEOUT"),
                            ("policy", "CONTROL_LEASE_SECONDS"),
                            ("policy", "CONTROL_PIN_LEASE_SECONDS")):
            for value in ("inf", "nan", over):
                with self.subTest(var=var, value=value), \
                        self.assertRaisesRegex(ValueError, var):
                    self._import_fresh(module, {var: value})

    def test_the_outcome_wait_refuses_a_value_with_no_deadline_at_import(self):
        # Not a grant, so not the grant parser and its ceiling: a long wait only keeps a
        # card up. But a card needs a deadline, and none of these gives one.
        for value in ("0", "-1", "nan", "inf"):
            with self.subTest(value=value), \
                    self.assertRaisesRegex(ValueError, "CONTROL_TOOL_OUTCOME_WAIT"):
                self._import_fresh("holds", {"CONTROL_TOOL_OUTCOME_WAIT": value})
        self._import_fresh("holds", {"CONTROL_TOOL_OUTCOME_WAIT": "0.5"})

    def test_the_prepare_bound_refuses_a_value_that_never_falls_due(self):
        # A `preparing` ask waits for a report on this bound: NaN never falls due and
        # infinity never expires one that is not coming.
        for value in ("0", "-1", "nan", "inf"):
            with self.subTest(value=value), \
                    self.assertRaisesRegex(ValueError, "CONTROL_TOOL_PREPARE_TIMEOUT"):
                self._import_fresh("holds", {"CONTROL_TOOL_PREPARE_TIMEOUT": value})
        self._import_fresh("holds", {"CONTROL_TOOL_PREPARE_TIMEOUT": "0.5"})


class ShortDurationTests(unittest.TestCase):
    """``_short_duration`` reads in hours from an hour up, where a timed pin runs."""

    def test_each_range_reads_in_its_own_units(self):
        for seconds, shown in ((59, "59s"), (60, "1m00s"), (3599, "59m59s"),
                               (3600, "1h00m"), (14400, "4h00m"), (14399.9, "3h59m"),
                               (-5, "0s")):
            with self.subTest(seconds=seconds):
                self.assertEqual(cp.policy._short_duration(seconds), shown)


class LeaseDecisionTests(unittest.TestCase):
    """``_decide``'s third pass: a lease is an allow that expires.

    Every test here is a property the ORDER of the three passes is responsible for, or
    a way the equality match on ``host`` can be got wrong. The expiry boundary and the
    block-beats-lease case are the two that matter most — the first is the whole
    feature, and the second is the invariant that keeps a timed grant from being a way
    around policy an operator wrote down."""

    def setUp(self):
        cp.store._init_db()
        _set_rules([])
        _set_leases([])

    def test_a_live_lease_allows_a_host_no_rule_matches(self):
        _set_leases([("api.example.com", 300)])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")

    def test_an_expired_lease_holds_rather_than_allowing(self):
        # The boundary in the direction that matters. A lease one second past its
        # deadline must decide NOTHING — if this passes only because the row was
        # deleted, the sweep has become load-bearing, which is exactly what
        # `_live_lease` filtering on the deadline exists to prevent.
        with mock.patch("time.time", return_value=time.time()):
            _set_leases([("api.example.com", -1)])
            self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")

    def test_an_expired_lease_is_still_in_the_table(self):
        # States the above properly: the row is present and inert, not absent. Written
        # as its own test because a future sweeper that deleted eagerly would make the
        # previous test pass for the wrong reason and nothing would say so.
        _set_leases([("api.example.com", -3600)])
        cp.policy._decide("api.example.com", CLASS)
        with cp.store._connect() as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM leases").fetchone()[0], 1)

    def test_a_block_beats_a_live_lease(self):
        # THE invariant. The block pass runs first, so a lease cannot reach a host an
        # operator has blocked — reachable in practice only by blocking a host while a
        # lease for it is already live.
        _set_rules([("api.example.com", "block")])
        _set_leases([("api.example.com", 300)])
        decision, reason = cp.policy._decide("api.example.com", CLASS)
        self.assertEqual(decision, "deny")
        self.assertIn("blocked by rule", reason)

    def test_a_wildcard_block_beats_a_lease_under_it(self):
        # The same property where the block does not name the leased host, which is the
        # shape a lease could plausibly slip past: the block matches by pattern and the
        # lease by equality, so nothing about the two strings is comparable.
        _set_rules([(".example.com", "block")])
        _set_leases([("api.example.com", 300)])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "deny")

    def test_a_standing_allow_is_the_reason_when_both_match(self):
        # Both grant, so the DECISION cannot differ; what the ordering settles is which
        # one the audit trail records, and the standing rule is the more useful answer
        # to "why was this allowed".
        _set_rules([("api.example.com", "allow")])
        _set_leases([("api.example.com", 300)])
        decision, reason = cp.policy._decide("api.example.com", CLASS)
        self.assertEqual(decision, "allow")
        self.assertIn("allowed by rule", reason)

    def test_the_reason_names_the_remaining_time(self):
        # In the reason because the alternative is a trail showing one human approval
        # followed by traffic with no recorded cause.
        _set_leases([("api.example.com", 125)])
        reason = cp.policy._decide("api.example.com", CLASS)[1]
        self.assertIn("allowed by lease", reason)
        self.assertIn("api.example.com", reason)
        self.assertIn(CLASS, reason)
        # 2m04s or 2m05s depending on where the clock fell between the two calls.
        self.assertRegex(reason, r"2m0[45]s left")

    def test_a_lease_decides_only_for_its_own_class(self):
        _set_leases([("api.example.com", 300, "sandbox")])
        self.assertEqual(cp.policy._decide("api.example.com", "sandbox")[0], "allow")
        self.assertEqual(cp.policy._decide("api.example.com", "mcp")[0], "hold")

    def test_a_lease_does_not_cover_a_subdomain(self):
        # The exact-host property, and the reason there is no breadth ladder on the
        # lease path: `_match`'s leading-dot wildcard is never applied to this column,
        # so a lease for a host grants that host and nothing under or over it.
        _set_leases([("example.com", 300)])
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")

    def test_a_leading_dot_lease_is_not_read_as_a_wildcard(self):
        # A host is agent-chosen, so `.example.com` can arrive as one. It is stored and
        # matched verbatim: it grants the odd literal name it is and NOT the subtree a
        # rule with the same spelling would.
        _set_leases([(".example.com", 300)])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")
        self.assertEqual(cp.policy._decide("example.com", CLASS)[0], "hold")

    def test_the_host_match_is_case_and_fqdn_dot_insensitive(self):
        # `_normalize_host` is what makes this true on both sides. Without it a lease
        # stored from `API.Example.com.` would be a grant no request could ever equal.
        _set_leases([(cp.policy._normalize_host("API.Example.com."), 300)])
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("API.EXAMPLE.COM.", CLASS)[0], "allow")

    def test_extracting_the_normalizer_did_not_loosen_the_matcher(self):
        # `_decide` used to inline `(host or "").lower().rstrip(".")`; the lease path
        # needs the identical shape, so it became `_normalize_host`. This asserts the
        # extraction changed NOTHING — in particular that no `strip()` came along,
        # which would make a padded host match an allow rule it currently misses.
        _set_rules([("example.com", "allow"), ("evil.com", "block")])
        for host in (" example.com", "example.com ", "\texample.com"):
            self.assertEqual(cp.policy._decide(host, CLASS)[0], "hold", host)
        # And the fail-safe direction on a block: still held, never allowed.
        self.assertEqual(cp.policy._decide(" evil.com", CLASS)[0], "hold")
        # What it DOES normalize, unchanged: case and the trailing FQDN dot.
        self.assertEqual(cp.policy._decide("EXAMPLE.com.", CLASS)[0], "allow")

    def test_a_padded_lease_host_still_matches_itself(self):
        # The consequence of leaving whitespace alone, stated rather than left to be
        # discovered: a lease is stored in the same shape `_decide` computes, so even
        # the odd padded host equals itself. Rare but reachable: mitmproxy (12.3.2)
        # hands over no hostname padded in a CONNECT authority, but does one from a
        # plain-HTTP Host header folded onto a second line. "Matched by equality" is
        # only safe if both sides agree exactly.
        _set_leases([(" api.example.com", 300)])
        self.assertEqual(cp.policy._decide(" api.example.com", CLASS)[0], "allow")
        self.assertEqual(cp.policy._decide("api.example.com", CLASS)[0], "hold")

    def test_the_longest_lived_lease_is_the_one_reported(self):
        # Unreachable through the API (a live lease decides the request, so no card is
        # raised to grant a second from), which is why the answer is DEFINED here rather
        # than left to whichever row SQLite returned first.
        _set_leases([("api.example.com", 60), ("api.example.com", 900)])
        reason = cp.policy._decide("api.example.com", CLASS)[1]
        self.assertRegex(reason, r"1[45]m\d\ds left")


class RulingTests(unittest.TestCase):
    """``_ruling`` credits the lease's card only when the lease decided, so a search
    by that card's id finds what rode it and nothing a rule or a hold answered."""

    def setUp(self):
        cp.store._init_db()
        _set_rules([])
        _set_leases([])

    def test_a_lease_decision_carries_the_leases_card(self):
        _set_leases([("api.example.com", 300)])
        decision, reason, card = cp.policy._ruling("api.example.com", CLASS)
        self.assertEqual((decision, card), ("allow", "test-approval"))
        self.assertIn("allowed by lease", reason)

    def test_no_card_when_something_other_than_a_live_lease_decides(self):
        for rules, leases, want in (
                ([("api.example.com", "allow")], [("api.example.com", 300)], "allow"),
                ([("api.example.com", "block")], [("api.example.com", 300)], "deny"),
                ([], [("api.example.com", 300, "mcp")], "hold"),
                ([], [("api.example.com", -3600)], "hold")):
            with self.subTest(rules=rules, leases=leases):
                _set_rules(rules)
                _set_leases(leases)
                decision, _, card = cp.policy._ruling("api.example.com", CLASS)
                self.assertEqual((decision, card), (want, None))

    def test_each_class_is_credited_its_own_leases_card(self):
        # One host leased for two classes from two cards: the id must come from the
        # row that decided, not from any lease that names the host.
        _set_leases([("api.example.com", 300, "sandbox", "card-sandbox"),
                     ("api.example.com", 300, "mcp", "card-mcp")])
        for client_class in ("sandbox", "mcp"):
            with self.subTest(client_class=client_class):
                self.assertEqual(
                    cp.policy._ruling("api.example.com", client_class)[2],
                    f"card-{client_class}")

    def test_decide_is_still_the_pair_ruling_starts_with(self):
        _set_leases([("api.example.com", 300)])
        with cp.store._connect() as conn:
            inside = cp.policy._decide_in(conn, "api.example.com", CLASS)
        for pair in (cp.policy._decide("api.example.com", CLASS), inside):
            self.assertEqual(len(pair), 2)
            self.assertEqual(pair[0], "allow")
            self.assertIn("allowed by lease", pair[1])


class ClientClassDecisionTests(unittest.TestCase):
    """A rule decides for ONE client population. This is the least-privilege property
    the whole column exists for: before it, every host an operator ever approved for
    the agent was reachable by every container the egress proxy served — and since
    mcp-net that includes third-party server images holding a credential the sandbox
    must not have."""

    def setUp(self):
        cp.store._init_db()
        _set_rules([])

    def test_an_allow_for_one_class_does_not_decide_for_another(self):
        _set_rules([("api.github.com", "allow", "sandbox")])
        self.assertEqual(cp.policy._decide("api.github.com", "sandbox")[0], "allow")
        self.assertEqual(cp.policy._decide("api.github.com", "mcp")[0], "hold")

    def test_a_block_for_one_class_does_not_deny_another(self):
        # The same isolation in the other direction. Stated separately because a
        # matcher that filtered only the allow pass would still pass the test above
        # while letting one class's block silently deny every other client.
        _set_rules([("evil.com", "block", "sandbox")])
        self.assertEqual(cp.policy._decide("evil.com", "sandbox")[0], "deny")
        self.assertEqual(cp.policy._decide("evil.com", "mcp")[0], "hold")

    def test_block_wins_over_allow_only_within_a_class(self):
        # A block written for `mcp` must not reach into the agent's decision, even
        # though block-wins-over-allow is the strongest precedence rule here. Filtering
        # AFTER the block pass instead of before would fail exactly this.
        _set_rules([(".example.com", "allow", "sandbox"),
                    ("evil.example.com", "block", "mcp")])
        self.assertEqual(cp.policy._decide("evil.example.com", "sandbox")[0], "allow")
        self.assertEqual(cp.policy._decide("evil.example.com", "mcp")[0], "deny")

    def test_the_same_pattern_can_be_allowed_and_blocked_in_different_classes(self):
        # The case UNIQUE(pattern) made unstorable, which is why the migration rebuilds
        # the table rather than adding a column: one host the agent may reach and an
        # MCP server may not is an ordinary policy, not a contradiction.
        _set_rules([("pypi.org", "allow", "sandbox"), ("pypi.org", "block", "mcp")])
        self.assertEqual(cp.policy._decide("pypi.org", "sandbox")[0], "allow")
        self.assertEqual(cp.policy._decide("pypi.org", "mcp")[0], "deny")

    def test_an_unclassified_client_matches_nothing_and_is_held(self):
        _set_rules([("example.com", "allow", "sandbox")])
        decision, _ = cp.policy._decide("example.com", cp.policy.UNCLASSIFIED)
        self.assertEqual(decision, "hold")

    def test_the_hold_reason_names_the_classes_that_do_match(self):
        # "I already approved this host, why am I being asked again?" — the answer is
        # that the rule belongs to another client population, and only the reason line
        # can carry it. Without this the two failure modes (host unknown vs host known
        # to someone else) are one indistinguishable hold.
        _set_rules([("api.github.com", "allow", "sandbox")])
        _, reason = cp.policy._decide("api.github.com", "mcp")
        self.assertIn("mcp", reason)
        self.assertIn("matched only for: sandbox", reason)
        # A genuinely unknown host says no such thing — there is nothing to name.
        _, reason = cp.policy._decide("unheard-of.example", "mcp")
        self.assertNotIn("matched only for", reason)

    def test_the_deciding_rules_class_is_named_in_the_reason(self):
        _set_rules([("example.com", "allow", "sandbox")])
        self.assertIn("for sandbox", cp.policy._decide("example.com", "sandbox")[1])


class ClientClassMappingTests(unittest.TestCase):
    """Peer address -> class. Everything unplaceable lands on UNCLASSIFIED: a caller
    that cannot be identified gets governed, not exempted. An address in no range
    matches no rule and is therefore held; a missing one the routes refuse before any
    rule is read (``NoClientTests`` in tests/test_control_plane_api.py)."""

    def _classify(self, client, spec="sandbox=172.30.0.0/24,mcp=172.28.0.0/24"):
        saved = cp.policy.CLIENT_CLASSES
        cp.policy.CLIENT_CLASSES = cp.policy._parse_client_classes(spec)
        try:
            return cp.policy._client_class(client)
        finally:
            cp.policy.CLIENT_CLASSES = saved

    def test_an_address_maps_to_its_networks_class(self):
        self.assertEqual(self._classify("172.30.0.2"), "sandbox")
        self.assertEqual(self._classify("172.28.0.11"), "mcp")

    def test_under_the_defaults_only_the_sandbox_pool_is_the_agent(self):
        # The tool gateway's, the git service's and the llm's sandbox-net legs are
        # pinned below the pool (tests/test_topology.py), so none is ever decided as
        # the agent. The egress proxy refuses all three before it asks.
        spec = cp.policy.CLIENT_CLASSES_DEFAULT
        self.assertEqual(self._classify("172.30.0.130", spec), "sandbox")
        for infra in ("172.30.0.11", "172.30.0.12", "172.30.0.20"):
            with self.subTest(client=infra):
                self.assertEqual(self._classify(infra, spec), cp.policy.UNCLASSIFIED)

    def test_under_the_defaults_the_git_service_upstream_leg_is_class_git(self):
        # Its git-egress-net leg, the one it dials the proxy over; its sandbox-net leg
        # is in no class (above).
        spec = cp.policy.CLIENT_CLASSES_DEFAULT
        self.assertEqual(self._classify("172.22.0.2", spec), "git")

    def test_an_address_outside_every_range_is_unclassified(self):
        self.assertEqual(self._classify("10.1.2.3"), cp.policy.UNCLASSIFIED)

    def test_a_missing_or_malformed_address_is_unclassified(self):
        for value in (None, "", "not-an-ip", "agent-1", "172.30.0.999"):
            self.assertEqual(self._classify(value), cp.policy.UNCLASSIFIED, value)

    def test_a_bracketed_v6_literal_is_unwrapped_like_the_proxy_does(self):
        self.assertEqual(self._classify("[fd00::2]", "mcp=fd00::/8"), "mcp")

    def test_containment_does_not_cross_address_families(self):
        # A v4 client must not fall into a v6 range or the reverse — which would be a
        # silent mis-scoping rather than an error.
        self.assertEqual(self._classify("172.30.0.2", "mcp=fd00::/8"),
                         cp.policy.UNCLASSIFIED)

    def test_one_class_may_span_several_ranges(self):
        spec = "sandbox=172.30.0.0/24,sandbox=10.9.0.0/16"
        self.assertEqual(self._classify("10.9.4.5", spec), "sandbox")

    def test_the_first_listed_match_wins(self):
        spec = "github=172.28.0.10/32,mcp=172.28.0.0/24"
        self.assertEqual(self._classify("172.28.0.10", spec), "github")
        self.assertEqual(self._classify("172.28.0.11", spec), "mcp")

    def test_a_shadowed_client_class_refuses_to_start(self):
        cases = (
            ("mcp=172.28.0.0/24,github=172.28.0.10/32",
             "github=172.28.0.10/32", "mcp=172.28.0.0/24", True),
            ("first=10.0.0.0/8,second=10.0.0.0/8",
             "second=10.0.0.0/8", "first=10.0.0.0/8", False),
            ("sandbox=172.30.0.0/24,mcp=172.28.0.0/24,git=172.22.0.0/24,"
             "github=172.28.0.10/32",
             "github=172.28.0.10/32", "mcp=172.28.0.0/24", True),
            ("v6=fd00::/8,sub=fd00:1::/32",
             "sub=fd00:1::/32", "v6=fd00::/8", True),
        )
        for spec, refused, earlier, reorder in cases:
            with self.subTest(spec=spec):
                with self.assertRaises(SystemExit) as caught:
                    cp.policy._parse_client_classes(spec)
                msg = str(caught.exception)
                self.assertIn("CONTROL_CLIENT_CLASSES", msg)
                self.assertIn(repr(refused), msg)
                self.assertIn(earlier, msg)
                self.assertIn("listed first", msg)
                self.assertIn("first match wins", msg)
                if reorder:
                    self.assertIn("list the narrower range first", msg)
                else:
                    self.assertNotIn("list the narrower range first", msg)

    def test_a_same_name_nested_range_and_mixed_ip_versions_are_accepted(self):
        same = "mcp=172.28.0.0/24,mcp=172.28.0.10/32"
        self.assertEqual(len(cp.policy._parse_client_classes(same)), 2)
        self.assertEqual(self._classify("172.28.0.10", same), "mcp")
        mixed = "mcp=172.28.0.0/24,v6=fd00::/8"
        self.assertEqual(self._classify("172.28.0.11", mixed), "mcp")
        self.assertEqual(self._classify("fd00::2", mixed), "v6")

    def test_an_entry_that_does_not_parse_refuses_to_start(self):
        # Dropped, `ci`'s typo would make its clients `sandbox`, with sandbox's
        # rules: the narrow range is listed first precisely because they overlap.
        # `/2` for `/25` parses, but masked it is 128.0.0.0/2 and takes every client.
        for bad in ("ci=172.30.0.128/2S", "ci 172.30.0.128/25", "=172.30.0.128/25",
                    "ci=", "ci=172.30.0.128/2"):
            with self.subTest(entry=bad):
                with self.assertRaises(SystemExit) as caught:
                    cp.policy._parse_client_classes(f"{bad},sandbox=172.30.0.0/24")
                self.assertIn("CONTROL_CLIENT_CLASSES", str(caught.exception))
                self.assertIn(repr(bad), str(caught.exception))

    def test_empty_entries_and_an_empty_list_are_not_typos(self):
        self.assertEqual(cp.policy._parse_client_classes(""), ())
        self.assertEqual(self._classify("172.30.0.2", " ,sandbox=172.30.0.0/24, "),
                         "sandbox")

    def test_unclassified_cannot_be_claimed_as_a_class_name(self):
        # Otherwise a config could name a real network `unclassified` and rules
        # written for genuinely-unplaceable clients would start deciding for it.
        for name in (cp.policy.UNCLASSIFIED, "Unclassified"):
            with self.subTest(name=name), self.assertRaises(SystemExit):
                cp.policy._parse_client_classes(f"{name}=10.0.0.0/8")

    def test_the_setting_refuses_a_typo_at_import(self):
        # The parser is only half of it: the module-level setting has to go through
        # it, so the control plane stops before it serves a request.
        spec = importlib.util.spec_from_file_location(
            "dockade_policy_typo", ROOT / "control-plane/policy.py")
        with mock.patch.dict(os.environ, {"CONTROL_CLIENT_CLASSES": "ci=10.0.0.O/8"}), \
                self.assertRaises(SystemExit) as caught:
            spec.loader.exec_module(importlib.util.module_from_spec(spec))
        self.assertIn("'ci=10.0.0.O/8'", str(caught.exception))


class MatchTests(unittest.TestCase):
    def test_match_semantics(self):
        self.assertTrue(cp.policy._match("example.com", "example.com"))
        self.assertFalse(cp.policy._match("a.example.com", "example.com"))
        self.assertTrue(cp.policy._match("a.example.com", ".example.com"))
        self.assertTrue(cp.policy._match("example.com", ".example.com"))
        self.assertFalse(cp.policy._match("notexample.com", ".example.com"))


class _HoldRegistryTestCase(unittest.TestCase):
    """Shared fixture for the in-memory hold registry: save the caps, wipe every
    registry between tests. Listed explicitly rather than looped over a collection,
    so a NEW registry that this fixture forgets to clear shows up as a test that
    leaks state rather than as a name in a list nobody reads."""

    #: The four cap names, so save/restore cannot drift from the module as it grows.
    CAPS: ClassVar[tuple] = ("MAX_PENDING", "MAX_PENDING_PER_CLIENT",
                             "MAX_WAITERS", "MAX_WAITERS_PER_CLIENT")

    def setUp(self):
        self._saved = {name: getattr(cp.holds, name) for name in self.CAPS}
        self._wipe()

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(cp.holds, name, value)
        self._wipe()

    def _caps(self, *, cards=100, cards_per_client=0,
              waiters=100, waiters_per_client=0):
        """Set ALL FOUR caps, so a test states the ones it is about and neutralizes the
        rest. Keyword-only and fully specified rather than a two-tuple assignment,
        because the failure it prevents actually happened: adding the waiter caps made
        several tests that read as being about the CARD cap start failing on a waiter
        cap they never mentioned. A test refused by a limit it does not name is a test
        whose subject has silently changed."""
        cp.holds.MAX_PENDING = cards
        cp.holds.MAX_PENDING_PER_CLIENT = cards_per_client
        cp.holds.MAX_WAITERS = waiters
        cp.holds.MAX_WAITERS_PER_CLIENT = waiters_per_client

    def _wipe(self):
        cp.holds._PENDING_EVENTS.clear()
        cp.holds._PENDING_CLIENT.clear()
        cp.holds._PENDING_WAITERS.clear()
        cp.holds._PENDING_DEADLINE.clear()
        cp.holds._GROUPS.clear()


class _ToolAskTestCase(unittest.TestCase):
    """Fixture for tool asks. Deliberately NOT ``_HoldRegistryTestCase``: there is no
    in-memory registry to wipe, because nothing blocks on a tool ask and the row is
    the whole of it. What does need resetting is the table, the two caps, the window,
    and the saturation account every surface shares."""

    CAPS: ClassVar[tuple] = ("MAX_TOOL_PENDING", "MAX_TOOL_PENDING_PER_CLIENT",
                             "TOOL_HOLD_TIMEOUT", "TOOL_GRANT_TIMEOUT",
                             "TOOL_WITHDRAW_COOLDOWN", "TOOL_ARGS_MAX")

    def setUp(self):
        cp.store._init_db()
        self._saved = {name: getattr(cp.holds, name) for name in self.CAPS}
        self._wipe()

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(cp.holds, name, value)
        self._wipe()

    def _wipe(self):
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM tool_approvals")
            conn.commit()
        cp.holds._SATURATION.update(count=0, last_ts=None, last_scope=None,
                                    last_host=None, acked=0, acked_ts=None)

    @staticmethod
    def _rows(status="pending"):
        with cp.store._connect() as conn:
            return conn.execute("SELECT * FROM tool_approvals WHERE status=?",
                                (status,)).fetchall()


class ToolAskRegistrationTests(_ToolAskTestCase):
    """Registering an ask, and the joining that keeps a retry from raising a second
    card. The egress analogue is ``_reserve_hold``; almost nothing is shared, because
    a tool ask blocks no worker."""

    def test_an_ask_is_a_row_and_nothing_in_memory(self):
        # The structural claim of the whole split: an ask pins no worker, holds no
        # Event and occupies no slot in the registries that exist to protect the
        # /authorize path. If any of these grew an entry, a queue of asks could starve
        # egress decisions — the exact coupling answering immediately removed.
        ask = cp.holds._register_tool_ask("mcp-github", "create_pull_request",
                                          {"title": "x"}, client="172.30.0.2")
        self.assertIsNotNone(ask.approval_id)
        self.assertFalse(ask.joined)
        self.assertEqual(len(self._rows()), 1)
        self.assertEqual(cp.holds._PENDING_EVENTS, {})
        self.assertEqual(cp.holds._PENDING_WAITERS, {})
        self.assertEqual(cp.holds._GROUPS, {})

    def test_an_identical_retry_joins_instead_of_raising_a_second_card(self):
        first = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                            client="172.30.0.2")
        again = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                            client="172.30.0.2")
        self.assertTrue(again.joined)
        self.assertEqual(again.approval_id, first.approval_id)
        self.assertEqual(len(self._rows()), 1)

    def test_key_order_is_the_same_ask(self):
        # A model asked to retry commonly reformulates, and a reordered object is the
        # same question. Joining it is what keeps ordinary model behaviour from
        # flooding the human.
        first = cp.holds._register_tool_ask("mcp-github", "issue_write",
                                            {"a": 1, "b": 2})
        again = cp.holds._register_tool_ask("mcp-github", "issue_write",
                                            {"b": 2, "a": 1})
        self.assertTrue(again.joined)
        self.assertEqual(again.approval_id, first.approval_id)

    def test_a_changed_value_is_a_different_ask(self):
        # The half that carries the security weight: an approval given for one set of
        # arguments must never be inherited by another.
        first = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        other = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 2})
        self.assertFalse(other.joined)
        self.assertNotEqual(other.approval_id, first.approval_id)
        self.assertEqual(len(self._rows()), 2)

    def test_the_same_payload_on_another_tool_or_server_does_not_join(self):
        # Server and tool are inside the digest, so a payload approved for one cannot
        # be replayed against another.
        first = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        for server, tool in (("mcp-github", "sub_issue_write"),
                             ("mcp-other", "issue_write")):
            ask = cp.holds._register_tool_ask(server, tool, {"n": 1})
            self.assertFalse(ask.joined, (server, tool))
            self.assertNotEqual(ask.approval_id, first.approval_id)

    def test_another_client_does_not_join(self):
        # A card names one caller. Answering one sandbox's question must not silently
        # answer another's — the reason ``client`` is in ``_group_key`` too.
        first = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                            client="172.30.0.2")
        other = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                            client="172.30.0.9")
        self.assertFalse(other.joined)
        self.assertNotEqual(other.approval_id, first.approval_id)

    def test_a_decided_ask_is_not_joinable(self):
        # The tool-side equivalent of closing a group at the decision: a retry
        # arriving after a human answered opens a fresh card rather than inheriting an
        # outcome it was never shown alongside.
        first = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        cp.holds._resolve_tool_ask(first.approval_id, "allowed", "test")
        again = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        self.assertFalse(again.joined)
        self.assertNotEqual(again.approval_id, first.approval_id)

    def test_a_payload_holding_a_lone_surrogate_is_refused_but_is_not_saturation(self):
        # The row could not be written, and an escaped form could be read back as a
        # different payload. Refused like an oversized one, for the same reasons.
        for args in ({chr(0xD800): 1}, {"a": [{"b": "x" + chr(0xDC00)}]}):
            with self.subTest(args=ascii(args)):
                refused = cp.holds._register_tool_ask("mcp-github", "issue_write", args)
                self.assertEqual(refused, cp.holds.ToolAsk(
                    None, False, "tool arguments hold a lone surrogate, which has no "
                                 "UTF-8 form", 0.0))
        self.assertEqual(self._rows(), [])
        self.assertEqual(cp.holds._saturation()["rejections"], 0)

    def test_non_ascii_and_astral_payloads_still_register(self):
        # A surrogate PAIR is one astral character, which UTF-8 encodes.
        for args in ({"title": "Grüße"}, {"title": chr(0x1F600)}):
            with self.subTest(args=ascii(args)):
                ask = cp.holds._register_tool_ask("mcp-github", "issue_write", args)
                self.assertIsNone(ask.refused)
                (row,) = [r for r in self._rows() if r["id"] == ask.approval_id]
                self.assertEqual(row["args_json"], cp.holds._canonical_args(args))


class ToolAskCapTests(_ToolAskTestCase):
    """Two caps, both about ATTENTION — there is no worker to protect here. What they
    bound is the loop hash-joining cannot: an agent opening FRESH asks with slightly
    varied payloads, which floods a human without ever repeating itself."""

    def _ask(self, n, client="172.30.0.2"):
        return cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": n},
                                           client=client)

    def test_over_the_global_cap_fails_closed(self):
        cp.holds.MAX_TOOL_PENDING = 2
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 0
        self._ask(1), self._ask(2)
        refused = self._ask(3)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "global")
        self.assertIn("global tool asks, 2 at once", refused.refused)
        self.assertEqual(len(self._rows()), 2)

    def test_a_non_positive_global_cap_is_permanent_and_still_counts(self):
        for cap in (0, -1):
            with self.subTest(cap=cap):
                self._wipe()
                cp.holds.MAX_TOOL_PENDING = cap
                cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 0
                refused = self._ask(1)
                self.assertIsNone(refused.approval_id)
                self.assertIsNone(refused.cap)
                self.assertIn(f"global tool asks, {cap} at once", refused.refused)
                self.assertIn("refuses every ask", refused.refused)
                self.assertEqual(cp.holds._saturation()["rejections"], 1)
                self.assertEqual(cp.holds._saturation()["last_scope"],
                                 "global tool asks")

    def test_over_the_per_client_cap_fails_closed_for_that_client_alone(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 2
        self._ask(1), self._ask(2)
        refused = self._ask(3)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "client")
        self.assertIn("client 172.30.0.2 tool asks, 2 at once", refused.refused)
        # Another sandbox is unaffected, which is the whole point of the scope.
        self.assertIsNotNone(self._ask(3, client="172.30.0.9").approval_id)

    def test_a_zero_per_client_cap_disables_it(self):
        # Same asymmetry the egress caps have: fail-closed on a global cap, disabled
        # on a per-client one, because the fail-closed reading would make every
        # client's first ask impossible.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 0
        for n in range(6):
            self.assertIsNotNone(self._ask(n).approval_id)

    def test_a_refusal_reaches_the_one_saturation_account(self):
        # Unsplit deliberately: over the cap nothing raises a card, so the refusal is
        # invisible in the queue — and an operator should not have to read two banners
        # to learn that governance is refusing things.
        cp.holds.MAX_TOOL_PENDING = 1
        # Left by an earlier egress refusal: the banner must not show either for this one.
        cp.holds._SATURATION.update(last_host="api.example.com", last_ts=1.0)
        self._ask(1)
        self._ask(2)
        self.assertEqual(cp.holds._saturation()["rejections"], 1)
        self.assertEqual(cp.holds._saturation()["last_scope"], "global tool asks")
        self.assertEqual(cp.holds._saturation()["last_host"],
                         "issue_write on mcp-github")
        self.assertGreater(cp.holds._saturation()["last_ts"], 1.0)

    def test_a_joiner_is_never_refused_for_capacity_it_does_not_use(self):
        # The join sits BELOW the caps here and above them in ``_reserve_hold``, and
        # the inversion is deliberate: an egress joiner still pins a worker, while a
        # tool joiner costs no row, no card and no attention. Refusing it would deny a
        # call whose question is already on the screen.
        cp.holds.MAX_TOOL_PENDING = 1
        first = self._ask(1)
        joined = self._ask(1)
        self.assertTrue(joined.joined)
        self.assertEqual(joined.approval_id, first.approval_id)

    def _withdraw_ago(self, ask, seconds):
        """Withdraw ``ask`` as if it had happened ``seconds`` ago."""
        self.assertTrue(cp.holds._withdraw_tool_ask(ask.approval_id))
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET resolved_at=? WHERE id=?",
                         (time.time() - seconds, ask.approval_id))
            conn.commit()

    def test_a_withdrawn_ask_keeps_its_slot_through_the_cooldown(self):
        # Without it the per-client cap bounds cards at once and nothing bounds them
        # over time: ask, withdraw and ask again never fills the queue.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 3
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        self._withdraw_ago(self._ask(1), 20)
        self._withdraw_ago(self._ask(2), 50)
        self.assertIsNotNone(self._ask(3).approval_id)
        cp.holds._SATURATION["last_host"] = "api.example.com"  # an earlier refusal's
        refused = self._ask(4)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "client")
        self.assertIn("client 172.30.0.2 tool asks, 3 at once", refused.refused)
        # Says it was the agent's own withdrawals, and when the first slot comes back,
        # so the refusal does not read as an operator who is swamped.
        self.assertIn("2 of them withdrawn in the last 60s", refused.refused)
        self.assertIn("stops counting in 10s", refused.refused)
        # The account keeps the scope alone: "in 10s" is only true right now.
        self.assertEqual(cp.holds._saturation()["last_scope"],
                         "client 172.30.0.2 tool asks")
        self.assertEqual(cp.holds._saturation()["last_host"],
                         "issue_write on mcp-github")
        # Another sandbox is unaffected, as with the cap itself. Three asks, so this
        # client's two withdrawals would fill its cap if they were counted here.
        for n in range(3):
            self.assertIsNotNone(self._ask(n, client="172.30.0.9").approval_id)

    def test_an_expired_ask_frees_its_slot_at_once(self):
        # Only a withdrawal is paced by the agent; the ask window paced this one.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 1
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        self._ask(1)
        cp.holds._expire_tool_asks()
        self.assertEqual(len(self._rows("expired")), 1)
        self.assertIsNotNone(self._ask(2).approval_id)

    def test_asks_with_no_client_share_one_per_client_budget(self):
        # As for holds: one pending ask and one just withdrawn fill it together.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 2
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        self._withdraw_ago(self._ask(1, client=None), 20)
        self.assertIsNotNone(self._ask(2, client=None).approval_id)
        refused = self._ask(3, client=None)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "client")
        self.assertIn("client None tool asks, 2 at once; 1 of them withdrawn",
                      refused.refused)
        self.assertIsNotNone(self._ask(3).approval_id)

    def test_a_finite_cooldown_filled_by_withdrawals_alone_is_still_busy(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 2
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        self._withdraw_ago(self._ask(1), 20)
        self._withdraw_ago(self._ask(2), 10)
        refused = self._ask(3)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "client")
        self.assertIn("2 of them withdrawn in the last 60s", refused.refused)

    def test_an_infinite_cooldown_refuses_rather_than_raising(self):
        # A setting that means "a withdrawal never frees its slot" must still come
        # back as a refusal, which is audited, and not as an exception.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 1
        cp.holds.TOOL_WITHDRAW_COOLDOWN = float("inf")
        self._withdraw_ago(self._ask(1), 10 ** 6)
        refused = self._ask(2)
        self.assertIsNone(refused.approval_id)
        self.assertIsNone(refused.cap)
        self.assertIn("1 of them withdrawn while pending, and the oldest stops "
                      "counting never", refused.refused)
        self.assertNotIn("infs", refused.refused)
        self.assertEqual(cp.holds._saturation()["rejections"], 1)

    def test_an_infinite_cooldown_with_a_pending_ask_is_still_busy(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 2
        cp.holds.TOOL_WITHDRAW_COOLDOWN = float("inf")
        self._withdraw_ago(self._ask(1), 10 ** 6)
        self.assertIsNotNone(self._ask(2).approval_id)
        refused = self._ask(3)
        self.assertIsNone(refused.approval_id)
        self.assertEqual(refused.cap, "client")
        self.assertIn("1 of them withdrawn while pending, and the oldest stops "
                      "counting never", refused.refused)
        self.assertNotIn("infs", refused.refused)

    def test_the_slot_comes_back_once_the_cooldown_has_passed(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 1
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        self._withdraw_ago(self._ask(1), 3600)
        self.assertIsNotNone(self._ask(2).approval_id)

    def test_an_approval_withdrawn_later_does_not_count(self):
        # A human decided it, and that already paced the loop.
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 1
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        first = self._ask(1)
        cp.holds._resolve_tool_ask(first.approval_id, "allowed", "test")
        self.assertTrue(cp.holds._withdraw_tool_ask(first.approval_id))
        self.assertIsNotNone(self._ask(2).approval_id)

    def test_a_zero_cooldown_frees_the_slot_at_once(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 1
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 0
        self._withdraw_ago(self._ask(1), 0)
        self.assertIsNotNone(self._ask(2).approval_id)

    def test_the_cooldown_is_inert_when_the_per_client_cap_is_off(self):
        cp.holds.MAX_TOOL_PENDING = 100
        cp.holds.MAX_TOOL_PENDING_PER_CLIENT = 0
        cp.holds.TOOL_WITHDRAW_COOLDOWN = 60
        for n in range(6):
            self._withdraw_ago(self._ask(n), 0)
        self.assertIsNotNone(self._ask(6).approval_id)

    def test_an_oversized_payload_is_refused_but_is_not_saturation(self):
        # Refused rather than truncated, because the payload is what a human reads to
        # decide. And NOT counted as pressure: nothing was contended for, so a banner
        # saying governance is loaded would be reporting the wrong event.
        cp.holds.TOOL_ARGS_MAX = 64
        refused = cp.holds._register_tool_ask("mcp-github", "issue_write",
                                              {"body": "x" * 200})
        self.assertIsNone(refused.approval_id)
        self.assertIsNone(refused.cap)
        self.assertIn("ceiling", refused.refused)
        self.assertEqual(self._rows(), [])
        self.assertEqual(cp.holds._saturation()["rejections"], 0)


class ToolAskLifecycleTests(_ToolAskTestCase):
    """Decide, expire, claim. Four terminal states that must stay distinguishable:
    an agent that cannot tell a denial from an expiry retries a refusal forever, and
    one that cannot tell either from a spent approval re-runs a side effect."""

    def _ask(self, **kw):
        return cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1},
                                           **kw)

    def test_a_decision_is_recorded_once(self):
        ask = self._ask()
        answered = cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        self.assertEqual((answered["id"], answered["status"]),
                         (ask.approval_id, "allowed"))
        # A second click changes no row and reads back as the non-transition it was,
        # rather than overwriting a decision already made.
        self.assertIsNone(
            cp.holds._resolve_tool_ask(ask.approval_id, "denied", "operator"))
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "allowed")

    def test_an_unknown_or_invalid_decision_changes_nothing(self):
        ask = self._ask()
        self.assertIsNone(
            cp.holds._resolve_tool_ask(ask.approval_id, "maybe", "operator"))
        self.assertIsNone(cp.holds._resolve_tool_ask("no-such-id", "allowed", "op"))
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "pending")

    def test_an_ask_past_its_deadline_expires_on_the_next_read(self):
        # Lazy rather than swept by a timer: nothing is blocked, so there is no waiter
        # whose timeout would enforce the window, and a row can simply be read as
        # expired. It also means a restart cannot leave an ask pending forever.
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        ask = self._ask()
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "expired")

    def test_expired_is_distinct_from_denied(self):
        # Both refuse the call; only one of them means a human decided. An agent — or
        # someone reading the record a month later — has to be able to tell.
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        expired = self._ask()
        cp.holds.TOOL_HOLD_TIMEOUT = 3600
        denied = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 2})
        cp.holds._resolve_tool_ask(denied.approval_id, "denied", "operator")
        self.assertEqual(cp.holds._get_tool_ask(expired.approval_id)["status"],
                         "expired")
        self.assertEqual(cp.holds._get_tool_ask(denied.approval_id)["status"],
                         "denied")

    def test_an_expired_ask_cannot_be_decided_afterwards(self):
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        ask = self._ask()
        cp.holds._expire_tool_asks()
        self.assertIsNone(
            cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator"))

    def _audit_rows(self, approval_id):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, server, tool, client, client_class, reason "
                "FROM audit WHERE approval_id=? ORDER BY id", (approval_id,))]

    def test_an_ask_nobody_answered_leaves_a_deny_row(self):
        # The egress expiry writes one through its released waiter; this one wrote
        # nothing, so the trail could not tell a still-pending ask from a lapsed one.
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        ask = self._ask(client="172.30.0.7")
        self.assertEqual(cp.holds._expire_tool_asks(), 1)
        rows = [r for r in self._audit_rows(ask.approval_id) if r["kind"] == "deny"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["stage"], row["server"], row["tool"], row["client"]),
                         ("tool-ask", "mcp-github", "issue_write", "172.30.0.7"))
        self.assertEqual(row["client_class"], cp.policy._client_class("172.30.0.7"))
        self.assertIn("no decision within the tool hold window", row["reason"])
        self.assertIn("will not run", row["reason"])

    def test_every_ask_that_lapsed_is_counted(self):
        for client in ("172.30.0.7", "172.30.0.8"):
            self._ask(client=client)
        # Past due only now: raising an ask retires the lapsed ones itself.
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET deadline=0")
            conn.commit()
        self.assertEqual(cp.holds._expire_tool_asks(), 2)

    def test_a_grant_nobody_redeemed_leaves_a_deny_row_that_says_so(self):
        # The other window, and the one with more to record: a human clicked allow
        # and the agent never came back. Distinct wording, so the record can tell a
        # question nobody answered from an answer nobody collected.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        cp.holds.TOOL_GRANT_TIMEOUT = -3600
        self.assertEqual(cp.holds._expire_tool_asks(), 1)
        rows = [r for r in self._audit_rows(ask.approval_id) if r["kind"] == "deny"]
        self.assertEqual(len(rows), 1)
        self.assertIn("approved but never resumed", rows[0]["reason"])
        self.assertIn("grant lapsed", rows[0]["reason"])

    def test_expiry_is_audited_once_however_often_the_sweep_runs(self):
        # The sweep runs on every read of the queue — once a second from the SSE
        # tick. A row per sweep would bury the one that matters.
        cp.holds.TOOL_HOLD_TIMEOUT = -3600
        ask = self._ask()
        cp.holds._expire_tool_asks()
        cp.holds._expire_tool_asks()
        cp.holds._get_tool_ask(ask.approval_id)
        rows = [r for r in self._audit_rows(ask.approval_id) if r["kind"] == "deny"]
        self.assertEqual(len(rows), 1)

    def test_a_spent_approval_gets_no_expiry_row(self):
        # It ran; nothing lapsed. The row would say the opposite.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        cp.holds._claim_tool_ask(ask.approval_id)
        cp.holds.TOOL_GRANT_TIMEOUT = -3600
        self.assertEqual(cp.holds._expire_tool_asks(), 0)
        self.assertEqual(
            [r for r in self._audit_rows(ask.approval_id) if r["kind"] == "deny"], [])

    def test_an_approval_is_claimable_exactly_once(self):
        # The property that makes lazy execution safe. The gateway runs the call on
        # RESUMPTION, and an agent can resume twice — so without a single-use claim
        # one approval could send the mail twice.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        claimed = cp.holds._claim_tool_ask(ask.approval_id)
        self.assertIsNotNone(claimed)
        self.assertIsNotNone(claimed["claimed_at"])
        self.assertIsNone(cp.holds._claim_tool_ask(ask.approval_id))

    def test_nothing_undecided_or_refused_is_claimable(self):
        pending = self._ask()
        self.assertIsNone(cp.holds._claim_tool_ask(pending.approval_id))
        denied = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 2})
        cp.holds._resolve_tool_ask(denied.approval_id, "denied", "operator")
        self.assertIsNone(cp.holds._claim_tool_ask(denied.approval_id))
        self.assertIsNone(cp.holds._claim_tool_ask("no-such-id"))

    def test_an_approval_that_expired_before_resumption_is_not_claimable(self):
        # Allowed and never collected, past its window: the human's answer does not
        # keep a side effect live indefinitely.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        with cp.store._connect() as conn:
            conn.execute("UPDATE tool_approvals SET status='expired' WHERE id=?",
                         (ask.approval_id,))
            conn.commit()
        self.assertIsNone(cp.holds._claim_tool_ask(ask.approval_id))

    def test_an_unclaimed_grant_expires_on_its_own_window(self):
        # The half the ask window does not cover: a click nobody redeemed. Without
        # this an approval is a STANDING authorization — redeemable by a session the
        # operator has forgotten, against conditions they would no longer approve.
        cp.holds.TOOL_GRANT_TIMEOUT = -3600
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "expired")
        self.assertIsNone(cp.holds._claim_tool_ask(ask.approval_id))

    def test_the_grant_window_runs_from_the_decision_not_from_the_ask(self):
        # Why it is a second number rather than a reuse of the ask window: an ask
        # answered a moment before ITS deadline still gets a full window to be
        # collected in. Sharing the field would give it none.
        cp.holds.TOOL_HOLD_TIMEOUT = 0.05
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        time.sleep(0.1)
        self.assertIsNotNone(cp.holds._claim_tool_ask(ask.approval_id))

    def test_a_stale_grant_is_refused_by_the_write_not_only_by_the_sweep(self):
        # Expiry is lazy, so the claim carries the window in its own UPDATE. Asserted
        # against a row the sweep has deliberately not seen: the predicate is what
        # makes "a stale grant cannot be redeemed" a property of the write.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        with mock.patch.object(cp.holds, "_expire_tool_asks", return_value=0):
            cp.holds.TOOL_GRANT_TIMEOUT = -3600
            self.assertIsNone(cp.holds._claim_tool_ask(ask.approval_id))
        self.assertIsNone(
            cp.holds._get_tool_ask(ask.approval_id)["claimed_at"])

    def test_a_stale_grant_is_not_withdrawn_by_the_write_either(self):
        # The same predicate in the withdrawal's UPDATE: a grant past its window is
        # the sweep's to expire, and must not be recorded as something the agent did.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        with mock.patch.object(cp.holds, "_expire_tool_asks", return_value=0):
            cp.holds.TOOL_GRANT_TIMEOUT = -3600
            self.assertFalse(cp.holds._withdraw_tool_ask(ask.approval_id))
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "expired")

    def test_a_spent_approval_is_never_relabelled_expired(self):
        # The distinction a duplicate resumption depends on: `spent` says the call
        # happened, `expired` says it never will. An aged claimed row must keep saying
        # the first, however long it sits there.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        self.assertIsNotNone(cp.holds._claim_tool_ask(ask.approval_id))
        cp.holds.TOOL_GRANT_TIMEOUT = -3600
        cp.holds._expire_tool_asks()
        row = cp.holds._get_tool_ask(ask.approval_id)
        self.assertEqual(row["status"], "allowed")
        self.assertIsNotNone(row["claimed_at"])

    def test_expiring_a_grant_keeps_the_time_the_human_decided(self):
        # ``resolved_at`` is what the grant cutoff is measured FROM, so the pending
        # branch's habit of stamping it must not follow the row into this one:
        # overwriting it would destroy the record and move the deadline it defines.
        ask = self._ask()
        cp.holds._resolve_tool_ask(ask.approval_id, "allowed", "operator")
        decided_at = cp.holds._get_tool_ask(ask.approval_id)["resolved_at"]
        cp.holds.TOOL_GRANT_TIMEOUT = -3600
        cp.holds._expire_tool_asks()
        row = cp.holds._get_tool_ask(ask.approval_id)
        self.assertEqual(row["status"], "expired")
        self.assertEqual(row["resolved_at"], decided_at)

    def test_an_unknown_id_is_none_rather_than_an_error(self):
        self.assertIsNone(cp.holds._get_tool_ask("no-such-id"))

    def test_the_queue_lists_only_what_is_still_pending(self):
        pending = self._ask()
        decided = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 2})
        cp.holds._resolve_tool_ask(decided.approval_id, "denied", "operator")
        listed = cp.holds._list_tool_asks()
        self.assertEqual([a["id"] for a in listed], [pending.approval_id])
        self.assertEqual(listed[0]["kind"], "tool")

    def test_the_stored_payload_is_what_the_digest_covers(self):
        # One serialization for storage, hashing and display, so "the payload is
        # authoritative" means something: what a human reads is byte-for-byte what the
        # grant is bound to.
        ask = cp.holds._register_tool_ask("mcp-github", "issue_write",
                                          {"b": 2, "a": 1})
        stored = cp.holds._get_tool_ask(ask.approval_id)["args_json"]
        with cp.store._connect() as conn:
            digest = conn.execute(
                "SELECT args_digest FROM tool_approvals WHERE id=?",
                (ask.approval_id,)).fetchone()[0]
        self.assertEqual(stored, '{"a":1,"b":2}')
        self.assertEqual(
            digest, cp.holds._args_digest("mcp-github", "issue_write", stored))


class HoldCapTests(_HoldRegistryTestCase):
    """Four caps, two nouns times two scopes: CARDS protect the operator's attention,
    WAITERS protect the threadpool. Over any of them /authorize must fail CLOSED
    instead of registering another worker-blocking hold.

    These tests reserve a DISTINCT host per approval, so each one is a new card and
    nothing here is grouped. The waiter caps' interesting case is the opposite — a
    joined duplicate, which costs a waiter and no card — and it lives with the rest of
    grouping in ``DuplicateGroupingTests``."""

    def _reserve(self, approval_id, client, host=None):
        # A DISTINCT host per approval unless a test asks otherwise, so these tests
        # exercise the caps and not duplicate grouping: same client + same host is one
        # card by design, and a shared default host would have quietly turned every
        # multi-reserve case below into a single group that no cap ever refuses.
        return cp.holds._reserve_hold(approval_id, threading.Event(), client,
                                host or f"{approval_id}.example.com")

    def test_the_global_card_cap_fails_closed_over_limit(self):
        self._caps(cards=2)
        self.assertIsNone(self._reserve("a", "c1").refused)
        self.assertIsNone(self._reserve("b", "c2").refused)
        reason = self._reserve("c", "c3").refused
        self.assertIsNotNone(reason)
        # The scope names the NOUN as well as the scope, because four caps can refuse
        # and the operator's response differs: too many questions on screen is an
        # attention problem, too many blocked workers is a capacity one. Asserted both
        # ways, so the right cap firing is distinguished from any cap firing.
        self.assertIn("global cards", reason)
        self.assertNotIn("waiters", reason)

    def test_the_global_waiter_cap_fails_closed_over_limit(self):
        # Distinct hosts, so every one of these is also a card — the point being that
        # with the card cap out of the way it is the waiter cap that refuses.
        self._caps(waiters=2)
        self.assertIsNone(self._reserve("a", "c1").refused)
        self.assertIsNone(self._reserve("b", "c2").refused)
        reason = self._reserve("c", "c3").refused
        self.assertIsNotNone(reason)
        self.assertIn("global waiters", reason)

    def test_a_card_cap_at_or_above_its_waiter_cap_is_dead(self):
        """Not a rule the code enforces — a property of the two counts that the shipped
        DEFAULTS are chosen to avoid, and that ``_warn_on_dead_caps`` reports at boot for
        the hand-set values this test cannot see. Cards are always <= waiters, so a card
        cap set equal to its waiter cap can never be the first to refuse. Asserted so that
        raising `CONTROL_MAX_WAITERS` alone, and thereby silencing the card cap without
        meaning to, is a visible fact rather than a discovery."""
        self._caps(cards=3, waiters=3)
        for i in range(3):
            self.assertIsNone(self._reserve(f"d{i}", f"c{i}").refused)
        self.assertIn("global waiters", self._reserve("d3", "c3").refused)
        # And the SHIPPED defaults (saved by the fixture before `_caps` overwrote them)
        # keep both alive, on each axis.
        self.assertLess(self._saved["MAX_PENDING"], self._saved["MAX_WAITERS"])
        self.assertLess(self._saved["MAX_PENDING_PER_CLIENT"],
                        self._saved["MAX_WAITERS_PER_CLIENT"])

    def test_per_client_cap_isolates_clients(self):
        self._caps(cards_per_client=2)
        self.assertIsNone(self._reserve("a1", "A").refused)
        self.assertIsNone(self._reserve("a2", "A").refused)
        over = self._reserve("a3", "A").refused
        self.assertIsNotNone(over)
        self.assertIn("client A", over)
        # A different client is unaffected by A's saturation.
        self.assertIsNone(self._reserve("b1", "B").refused)

    def test_a_per_client_cap_at_zero_or_below_is_disabled(self):
        for cap in ("cards_per_client", "waiters_per_client"):
            for limit in (0, -1):
                with self.subTest(cap=cap, limit=limit):
                    self._wipe()
                    self._caps(**{cap: limit})
                    for i in range(10):
                        self.assertIsNone(self._reserve(f"x{i}", "same-client").refused)

    def test_a_global_cap_at_zero_or_below_refuses_as_policy(self):
        # Refused by configuration: no hold ending can clear it, so not `busy`.
        for noun in ("cards", "waiters"):
            for limit in (0, -1):
                with self.subTest(noun=noun, limit=limit):
                    self._caps(**{noun: limit})
                    before = cp.holds._SATURATION["count"]
                    slot = self._reserve("a", "c1", host=f"{noun}{limit}.example.com")
                    self.assertIsNone(slot.approval_id)
                    self.assertEqual(
                        (slot.refusal, slot.refused),
                        ("policy", f"hold capacity exceeded (global {noun}, {limit} at "
                                   f"once; refuses every hold) — fail-closed"))
                    self.assertEqual(cp.holds._PENDING_EVENTS, {})
                    # The one account still counts it, under the scope alone.
                    self.assertEqual(cp.holds._SATURATION["count"], before + 1)
                    self.assertEqual(cp.holds._SATURATION["last_scope"],
                                     f"global {noun}")
                    self.assertEqual(cp.holds._SATURATION["last_host"],
                                     f"{noun}{limit}.example.com")

    def test_a_full_cap_refuses_as_busy(self):
        # Down to a cap of 1, the smallest that waiting can clear.
        for cap, scope in (("cards", "global cards"), ("waiters", "global waiters"),
                           ("cards_per_client", "client A cards"),
                           ("waiters_per_client", "client A waiters")):
            for limit in (1, 2):
                with self.subTest(cap=cap, limit=limit):
                    self._wipe()
                    self._caps(**{cap: limit})
                    for i in range(limit):
                        self.assertIsNone(self._reserve(f"h{i}", "A").refused)
                    slot = self._reserve("over", "A")
                    self.assertEqual(
                        (slot.refusal, slot.refused),
                        ("busy", f"hold capacity exceeded ({scope}) — fail-closed"))

    def test_an_accepted_slot_carries_no_refusal_kind(self):
        self._caps()  # both per-client caps at 0, which disables them
        new = self._reserve("a", "c1", host="same.example.com")
        joined = self._reserve("b", "c1", host="same.example.com")
        self.assertEqual((new.joined, new.refused, new.refusal), (False, None, None))
        self.assertEqual((joined.joined, joined.refused, joined.refusal),
                         (True, None, None))

    def test_holds_with_no_client_share_one_per_client_budget(self):
        # The routes refuse such a request, so this is for a later caller that forgets
        # the client: counted under one shared entry, never uncounted.
        for cap, noun in (("cards_per_client", "cards"),
                          ("waiters_per_client", "waiters")):
            with self.subTest(cap=cap):
                self._wipe()
                self._caps(**{cap: 2})
                self.assertIsNone(self._reserve("n1", None).refused)
                self.assertIsNone(self._reserve("n2", None).refused)
                over = self._reserve("n3", None)
                self.assertEqual(
                    (over.refusal, over.refused),
                    ("busy", f"hold capacity exceeded (client None {noun}) — "
                             f"fail-closed"))
                self.assertIsNone(self._reserve("c1", "A").refused)

    def test_release_frees_a_global_slot(self):
        self._caps(cards=1)
        self.assertIsNone(self._reserve("a", "c1").refused)
        self.assertIsNotNone(self._reserve("b", "c2").refused)  # full
        cp.holds._release_hold("a")
        self.assertIsNone(self._reserve("b", "c2").refused)  # slot freed

    def test_release_forgets_the_slot(self):
        self._caps(cards=5)
        self._reserve("a", "c1")
        cp.holds._release_hold("a")
        # Released ids are fully forgotten from every registry.
        self.assertNotIn("a", cp.holds._PENDING_EVENTS)
        self.assertNotIn("a", cp.holds._PENDING_CLIENT)
        self.assertNotIn("a", cp.holds._PENDING_WAITERS)
        self.assertNotIn("a", cp.holds._PENDING_DEADLINE)
        self.assertNotIn("a", cp.holds._GROUPS.values())
        # Releasing an already-released id is a harmless no-op.
        cp.holds._release_hold("a")


class DeadCapWarningTests(_HoldRegistryTestCase):
    """``_warn_on_dead_caps`` reports a card cap that can never be the one to refuse.

    The cap ordering was asserted only for the SHIPPED defaults, so an operator raising
    a waiter cap on its own silenced the matching card cap with nothing anywhere saying
    so. The boot line is where that becomes visible, because it is the moment the values
    are read (see "Hold bounds are fail-closed, so their values stay env vars" in
    control-plane/DESIGN.md for why they are read from the environment at all).

    Asserted on the WARNING's presence and on which scope it names, never on its
    wording."""

    def _warnings(self) -> list[str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cp._warn_on_dead_caps()
        return [ln for ln in buf.getvalue().splitlines() if "WARNING" in ln]

    def test_a_global_card_cap_at_its_waiter_cap_warns(self):
        self._caps(cards=8, waiters=8)
        warnings = self._warnings()
        self.assertEqual(len(warnings), 1)
        self.assertIn("global", warnings[0])

    def test_a_per_client_card_cap_above_its_waiter_cap_warns(self):
        self._caps(cards=4, waiters=16, cards_per_client=9, waiters_per_client=8)
        warnings = self._warnings()
        self.assertEqual(len(warnings), 1)
        self.assertIn("per-client", warnings[0])

    def test_the_shipped_defaults_are_silent(self):
        """The fixture saved them before any test overwrote them, so this asserts the
        real deployed configuration and not a value this file chose."""
        for name, value in self._saved.items():
            setattr(cp.holds, name, value)
        self.assertEqual(self._warnings(), [])

    def test_a_zero_waiter_cap_is_not_a_dead_card_cap(self):
        """Zero DISABLES the per-client waiter cap, which leaves the per-client card cap
        as the only bound of its scope — the most alive it ever is. Warning here would
        report a documented setting as a mistake."""
        self._caps(cards=4, waiters=16, cards_per_client=4, waiters_per_client=0)
        self.assertEqual(self._warnings(), [])

    def test_a_zero_card_cap_is_not_warned_about(self):
        """A global zero refuses every hold outright — fail-closed, and a documented way
        to say "stop holding anything". It is not a cap that failed to bind."""
        self._caps(cards=0, waiters=16, cards_per_client=0, waiters_per_client=8)
        self.assertEqual(self._warnings(), [])


class OrphanedHoldSweepTests(_ToolAskTestCase):
    """``_expire_orphaned_holds`` retires the blocking cards a previous process left
    pending, and leaves an audit row for each.

    Built on the tool-ask fixture because one case is a tool ask the sweep must leave
    alone."""

    def setUp(self):
        super().setUp()
        self._wipe_cards()

    def tearDown(self):
        self._wipe_cards()
        super().tearDown()

    @staticmethod
    def _wipe_cards():
        with cp.store._connect() as conn:
            conn.execute("DELETE FROM approvals")
            conn.execute("DELETE FROM repo_approvals")
            conn.execute("DELETE FROM push_approvals")
            conn.execute("DELETE FROM audit WHERE stage='boot-sweep'")
            conn.commit()

    @staticmethod
    def _card(approval_id, status="pending", client="172.30.0.7",
              client_class="sandbox"):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO approvals(id, ts, host, port, proto, client, "
                "client_class, method, url, status) "
                "VALUES (?, 0, 'example.org', 443, 'https', ?, ?, 'CONNECT', "
                "'example.org:443', ?)",
                (approval_id, client, client_class, status))
            conn.commit()

    @staticmethod
    def _status(approval_id):
        with cp.store._connect() as conn:
            return conn.execute("SELECT status, resolved_at FROM approvals "
                                "WHERE id=?", (approval_id,)).fetchone()

    @staticmethod
    def _audit_rows(approval_id):
        with cp.store._connect() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, port, proto, client, client_class, method, "
                "url, reason FROM audit WHERE approval_id=? ORDER BY id",
                (approval_id,))]

    def test_a_pending_card_is_expired_and_leaves_a_deny_row(self):
        self._card("orphan-1")
        self.assertEqual(cp.holds._expire_orphaned_holds(), 1)
        row = self._status("orphan-1")
        self.assertEqual(row["status"], "expired")
        self.assertIsNotNone(row["resolved_at"])
        rows = self._audit_rows("orphan-1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            {k: rows[0][k] for k in ("kind", "stage", "host", "port", "proto",
                                     "client", "method", "url")},
            {"kind": "deny", "stage": "boot-sweep", "host": "example.org",
             "port": 443, "proto": "https", "client": "172.30.0.7",
             "method": "CONNECT", "url": "example.org:443"})
        self.assertIn("previous control-plane process", rows[0]["reason"])

    def test_the_row_keeps_the_class_the_card_was_raised_under(self):
        # Not re-derived from today's CIDR map, which may have changed across the
        # restart: the record is of the decision as it was framed.
        self._card("orphan-2", client="172.30.0.7", client_class="then-class")
        cp.holds._expire_orphaned_holds()
        self.assertEqual(self._audit_rows("orphan-2")[0]["client_class"],
                         "then-class")

    def test_a_decided_card_is_left_alone_and_gets_no_row(self):
        for status in ("allowed", "denied", "expired"):
            self._card(f"done-{status}", status=status)
        self.assertEqual(cp.holds._expire_orphaned_holds(), 0)
        for status in ("allowed", "denied", "expired"):
            self.assertEqual(self._status(f"done-{status}")["status"], status)
            self.assertEqual(self._audit_rows(f"done-{status}"), [])

    def test_a_pending_tool_ask_survives_the_sweep(self):
        # Nothing blocks on an ask, so a restart does not orphan it.
        ask = cp.holds._register_tool_ask("mcp-github", "issue_write", {"n": 1})
        cp.holds._expire_orphaned_holds()
        self.assertEqual(cp.holds._get_tool_ask(ask.approval_id)["status"], "pending")
        self.assertEqual(self._audit_rows(ask.approval_id), [])

    def test_a_second_sweep_writes_nothing_more(self):
        self._card("orphan-3")
        cp.holds._expire_orphaned_holds()
        self.assertEqual(cp.holds._expire_orphaned_holds(), 0)
        self.assertEqual(len(self._audit_rows("orphan-3")), 1)

    @staticmethod
    def _repo_card(approval_id, status="pending"):
        with cp.store._connect() as conn:
            conn.execute(
                "INSERT INTO repo_approvals(id, ts, repo, client, client_class, status) "
                "VALUES (?, 0, 'github.com/acme/widgets', '172.30.0.7', 'sandbox', ?)",
                (approval_id, status))
            conn.commit()

    def test_a_pending_repo_card_is_expired_and_leaves_a_deny_row_with_its_repo(self):
        # A held fetch blocks as a held request does, so a restart orphans it too.
        self._repo_card("repo-orphan")
        self._card("orphan-beside")
        self.assertEqual(cp.holds._expire_orphaned_holds(), 2)
        with cp.store._connect() as conn:
            status = conn.execute("SELECT status, resolved_at FROM repo_approvals "
                                  "WHERE id='repo-orphan'").fetchone()
            row = dict(conn.execute(
                "SELECT kind, stage, host, repo, client, client_class, reason "
                "FROM audit WHERE approval_id='repo-orphan'").fetchone())
        self.assertEqual(status["status"], "expired")
        self.assertIsNotNone(status["resolved_at"])
        self.assertEqual({k: row[k] for k in ("kind", "stage", "host", "repo", "client",
                                              "client_class")},
                         {"kind": "deny", "stage": "boot-sweep", "host": "github.com",
                          "repo": "github.com/acme/widgets", "client": "172.30.0.7",
                          "client_class": "sandbox"})
        self.assertIn("previous control-plane process", row["reason"])

    def test_a_decided_repo_card_is_left_alone(self):
        for status in ("allowed", "denied", "expired"):
            self._repo_card(f"repo-{status}", status=status)
        self.assertEqual(cp.holds._expire_orphaned_holds(), 0)
        with cp.store._connect() as conn:
            self.assertEqual(
                sorted(r[0] for r in conn.execute("SELECT status FROM repo_approvals")),
                ["allowed", "denied", "expired"])
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM audit WHERE approval_id LIKE 'repo-%'"
            ).fetchone()[0], 0)

    def test_a_pending_push_card_is_expired_and_leaves_a_deny_row_with_its_update(self):
        with cp.store._connect() as conn:
            for approval_id, status in (("push-orphan", "pending"),
                                        ("push-done", "allowed")):
                conn.execute(
                    "INSERT INTO push_approvals(id, ts, repo, client, client_class, "
                    "ref, old_sha, new_sha, force, default_branch, commits, subjects, "
                    "files, insertions, deletions, paths, status) VALUES (?, 0, "
                    "'github.com/acme/widgets', '172.30.0.7', 'then-class', "
                    "'refs/heads/x', ?, ?, 1, 'trunk', 1, '[]', 0, 0, 0, '[]', ?)",
                    (approval_id, "a" * 40, "b" * 40, status))
            conn.commit()
        self.assertEqual(cp.holds._expire_orphaned_holds(), 1)
        with cp.store._connect() as conn:
            cards = {r["id"]: r["status"] for r in conn.execute(
                "SELECT id, status FROM push_approvals")}
            rows = [dict(r) for r in conn.execute(
                "SELECT kind, stage, host, repo, client, client_class, approval_id, "
                "reason FROM audit WHERE approval_id LIKE 'push-%'")]
        self.assertEqual(cards, {"push-orphan": "expired", "push-done": "allowed"})
        [row] = rows
        reason = row.pop("reason")
        self.assertEqual(row, {"kind": "deny", "stage": "boot-sweep",
                               "host": "github.com", "repo": "github.com/acme/widgets",
                               "client": "172.30.0.7", "client_class": "then-class",
                               "approval_id": "push-orphan"})
        self.assertTrue(reason.startswith(
            f"refs/heads/x {'a' * 40}..{'b' * 40} (force): left pending by a previous "
            f"control-plane process"), reason)

    @staticmethod
    def _cards_of_every_kind(conn, suffix):
        """Insert one pending card into each table the sweep covers, on ``conn``."""
        conn.execute("INSERT INTO approvals(id, ts, host, status) "
                     "VALUES (?, 0, 'example.org', 'pending')", (f"egress-{suffix}",))
        conn.execute("INSERT INTO repo_approvals(id, ts, repo, status) "
                     "VALUES (?, 0, 'github.com/acme/widgets', 'pending')",
                     (f"repo-{suffix}",))
        conn.execute(
            "INSERT INTO push_approvals(id, ts, repo, ref, old_sha, new_sha, force, "
            "default_branch, commits, subjects, files, insertions, deletions, paths, "
            "status) VALUES (?, 0, 'github.com/acme/widgets', 'refs/heads/x', ?, ?, 0, "
            "'trunk', 1, '[]', 0, 0, 0, '[]', 'pending')",
            (f"push-{suffix}", "a" * 40, "b" * 40))
        conn.commit()

    @staticmethod
    def _expired_and_audited():
        """The ids of the cards expired with a time, and of the sweep's audit rows,
        each sorted with its duplicates kept."""
        with cp.store._connect() as conn:
            return (sorted(r[0] for r in conn.execute(
                        "SELECT id FROM approvals WHERE status='expired' "
                        "AND resolved_at IS NOT NULL "
                        "UNION ALL SELECT id FROM repo_approvals WHERE status='expired' "
                        "AND resolved_at IS NOT NULL "
                        "UNION ALL SELECT id FROM push_approvals WHERE status='expired' "
                        "AND resolved_at IS NOT NULL")),
                    sorted(r[0] for r in conn.execute(
                        "SELECT approval_id FROM audit WHERE stage='boot-sweep'")))

    def test_every_pending_card_is_expired_and_audited_once(self):
        with cp.store._connect() as conn:
            for n in range(3):
                self._cards_of_every_kind(conn, n)
        self.assertEqual(cp.holds._expire_orphaned_holds(), 9)
        expired, audited = self._expired_and_audited()
        self.assertEqual(expired, sorted(f"{kind}-{n}" for n in range(3)
                                         for kind in ("egress", "repo", "push")))
        self.assertEqual(audited, expired)

    def test_a_card_raised_during_the_sweep_is_never_expired_without_a_row(self):
        # A second writer gets in before each statement the sweep runs outside a
        # transaction. Inside one it would only wait on the sweep's write lock.
        connect = cp.store._connect
        injected = []

        class Raced:
            """The sweep's own connection, with that writer ahead of its statements."""

            def __init__(self):
                self._conn = connect()

            def __enter__(self):
                self._conn.__enter__()
                return self

            def __exit__(self, *exc):
                return self._conn.__exit__(*exc)

            def __getattr__(self, name):
                return getattr(self._conn, name)

            def execute(self, *args):
                if not self._conn.in_transaction:
                    with connect() as other:
                        OrphanedHoldSweepTests._cards_of_every_kind(other, len(injected))
                    injected.append(args[0])
                return self._conn.execute(*args)

        # The first connection is the sweep's, its audit rows' included.
        opened = []

        def first_is_raced():
            opened.append(connect() if opened else Raced())
            return opened[-1]

        with mock.patch.object(cp.store, "_connect", first_is_raced):
            swept = cp.holds._expire_orphaned_holds()
        self.assertTrue(injected)
        expired, audited = self._expired_and_audited()
        self.assertTrue(expired)
        self.assertEqual(audited, expired)
        self.assertEqual(swept, len(expired))

    def test_boot_runs_the_sweep(self):
        # The wiring: ``_bootstrap`` is what a restart actually runs.
        self._card("orphan-4")
        with contextlib.redirect_stdout(io.StringIO()):
            cp._bootstrap()
        self.assertEqual(self._status("orphan-4")["status"], "expired")
        self.assertEqual([r["stage"] for r in self._audit_rows("orphan-4")],
                         ["boot-sweep"])


class DuplicateGroupingTests(_HoldRegistryTestCase):
    """A retrying agent asks the same question repeatedly. Those requests share ONE
    card and one decision; they do not share a worker, and they never share an audit
    line."""

    def _reserve(self, approval_id, client="c1", host="example.com",
                 port=443, proto="https"):
        return cp.holds._reserve_hold(approval_id, threading.Event(), client,
                                host, port, proto)

    def test_an_identical_request_joins_the_existing_card(self):
        self._caps(cards_per_client=4)
        first = self._reserve("a")
        self.assertFalse(first.joined)
        second = self._reserve("b")
        self.assertTrue(second.joined)
        # The joiner is told the FIRST card's id and event — "b" never becomes a card.
        self.assertEqual(second.approval_id, "a")
        self.assertIs(second.event, first.event)
        self.assertEqual(list(cp.holds._PENDING_EVENTS), ["a"])
        self.assertNotIn("b", cp.holds._PENDING_EVENTS)

    def test_grouping_is_what_keeps_a_retry_storm_under_the_card_cap(self):
        # The motivating case, as a whole: with a per-client cap of 4, a fifth retry
        # used to be refused outright. It now joins, and the operator sees one card.
        self._caps(cards_per_client=4)
        for i in range(20):
            self.assertIsNone(self._reserve(f"r{i}").refused)
        self.assertEqual(len(cp.holds._PENDING_EVENTS), 1)
        self.assertEqual(cp.holds._PENDING_WAITERS["r0"], 20)

    def test_a_joined_waiter_still_costs_a_global_slot(self):
        # The global cap bounds BLOCKED WORKERS, and a joiner blocks one. If grouping
        # were free here it would be a route around the cap that protects governance
        # for every other sandbox — the one thing it must not become.
        self._caps(waiters=3)
        for i in range(3):
            self.assertIsNone(self._reserve(f"j{i}").refused)
        over = self._reserve("j3")
        self.assertIsNotNone(over.refused)
        self.assertIn("global waiters", over.refused)

    def test_a_joined_waiter_also_costs_a_PER_CLIENT_slot(self):
        """The defect this cap was added for, stated as behaviour.

        Grouping is what decoupled cards from waiters, and the per-client cap kept
        counting cards — so a joiner met no per-client bound at all. The whole of the
        bug is that this test used to be impossible to write: every one of these
        twenty reservations is the SAME request, so it costs one card and twenty
        workers, and only a per-client WAITER cap can see it."""
        self._caps(waiters_per_client=3)
        for i in range(3):
            self.assertIsNone(self._reserve(f"j{i}").refused)
        over = self._reserve("j3")
        self.assertIn("client c1 waiters", over.refused)
        # One card the whole time — which is why the card caps could never have caught
        # this, at any setting.
        self.assertEqual(len(cp.holds._PENDING_EVENTS), 1)

    def test_one_client_storming_cannot_starve_another(self):
        """The consequence, and the reason this was a finding rather than a nuisance:
        the control plane is shared across every sandbox, so one agent retrying one
        host used to fill the global pool from a single card and every other sandbox
        was refused until those holds drained."""
        self._caps(waiters=4, waiters_per_client=2)
        self.assertIsNone(self._reserve("s0", client="storm").refused)
        self.assertIsNone(self._reserve("s1", client="storm").refused)
        self.assertIsNotNone(self._reserve("s2", client="storm").refused)
        # The victim still gets in, which is the entire point.
        self.assertIsNone(self._reserve("v0", client="victim").refused)

    def test_releasing_a_joined_waiter_frees_its_per_client_slot(self):
        # The cap counts live waiters, so it has to fall as they wake — otherwise a
        # client is locked out for the process lifetime by a storm that has drained.
        self._caps(waiters_per_client=2)
        self._reserve("k0")
        self._reserve("k1")
        self.assertIsNotNone(self._reserve("k2").refused)
        cp.holds._release_hold("k0")            # one waiter wakes; the card survives
        self.assertIsNone(self._reserve("k3").refused)

    def test_a_different_client_gets_its_own_card(self):
        # The decision is a function of the host alone, but approving one sandbox's
        # request must never release another's.
        self._caps(cards_per_client=4)
        self.assertFalse(self._reserve("a", client="A").joined)
        self.assertFalse(self._reserve("b", client="B").joined)
        self.assertEqual(len(cp.holds._PENDING_EVENTS), 2)

    def test_port_and_proto_split_a_card_but_method_and_url_do_not(self):
        self._caps()
        self.assertFalse(self._reserve("a", port=443).joined)
        self.assertFalse(self._reserve("b", port=80).joined)
        self.assertFalse(self._reserve("c", proto="http", port=443).joined)
        # ...and method/url are not even arguments: retries vary them (cache-busters,
        # query strings), which is exactly why keying on them would defeat grouping in
        # the case it exists for. Same host/port/proto/client is the same card.
        self.assertTrue(self._reserve("d", port=443).joined)
        self.assertEqual(len(cp.holds._PENDING_EVENTS), 3)

    def test_the_host_key_is_case_insensitive_like_the_matcher(self):
        self._caps()
        self.assertFalse(self._reserve("a", host="Example.COM").joined)
        self.assertTrue(self._reserve("b", host="example.com").joined)

    def test_a_closed_group_is_not_joinable_but_its_waiters_survive(self):
        # What makes "one click decides what it showed": the moment a card is decided
        # it stops accepting joiners, while the workers already on it stay registered
        # so resolve() can still find the event and the global cap still counts them.
        self._caps()
        self._reserve("a")
        self._reserve("b")
        cp.holds._close_group("a")
        self.assertIn("a", cp.holds._PENDING_EVENTS)
        self.assertEqual(cp.holds._PENDING_WAITERS["a"], 2)
        after = self._reserve("c")
        self.assertFalse(after.joined)
        self.assertEqual(after.approval_id, "c")

    def test_the_card_frees_only_when_the_last_waiter_leaves(self):
        self._caps()
        self._reserve("a")
        self._reserve("b")
        self._reserve("c")
        cp.holds._release_hold("a")
        self.assertEqual(cp.holds._PENDING_WAITERS["a"], 2)
        self.assertIn("a", cp.holds._PENDING_EVENTS)
        cp.holds._release_hold("a")
        cp.holds._release_hold("a")
        self.assertNotIn("a", cp.holds._PENDING_EVENTS)
        self.assertNotIn("a", cp.holds._PENDING_WAITERS)
        self.assertEqual(cp.holds._GROUPS, {})

    def test_a_joiner_inherits_the_cards_deadline_rather_than_extending_it(self):
        # Otherwise an agent retrying on a loop pushes the deadline out forever and the
        # countdown on the card is a lie.
        self._caps()
        first = self._reserve("a")
        self.assertEqual(self._reserve("b").deadline, first.deadline)
        self.assertAlmostEqual(first.deadline - time.monotonic(), cp.holds.HOLD_TIMEOUT, delta=5)

    def test_a_refusal_reserves_nothing(self):
        self._caps(cards=1)
        self._reserve("a", host="one.example")
        over = self._reserve("b", host="two.example")
        self.assertIsNotNone(over.refused)
        self.assertIsNone(over.approval_id)
        self.assertIsNone(over.event)
        self.assertNotIn("b", cp.holds._PENDING_EVENTS)
        self.assertNotIn("b", cp.holds._PENDING_WAITERS)
        self.assertEqual(sum(cp.holds._PENDING_WAITERS.values()), 1)


class OwnStoreTests(unittest.TestCase):
    """While this module's tests run, the store is this module's own, in the suite as
    when run alone (tests/test_control_plane_store_isolation.py runs it beside the others)."""

    def test_the_store_is_this_modules_own(self):
        self.assertEqual(cp.store.DB_PATH, _DB)
        self.assertEqual(cp.store.SEED_PATH, _SEED)



def _set_repo_rules(rules):
    """(pattern, action) or (pattern, action, client_class) repo rules, replacing all."""
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM repo_rules")
        conn.executemany(
            "INSERT INTO repo_rules(pattern, action, source, created_at, client_class) "
            "VALUES (?,?, 'test', 0, ?)",
            [r if len(r) == 3 else (*r, CLASS) for r in rules])
        conn.commit()


def _set_repo_leases(leases):
    """(repo, seconds from now) or (repo, seconds, client_class) repo leases."""
    now = time.time()
    with cp.store._connect() as conn:
        conn.execute("DELETE FROM repo_leases")
        conn.executemany(
            "INSERT INTO repo_leases(repo, client_class, approval_id, created_at, "
            "expires_at, granted_by) VALUES (?,?,?,?,?, 'test')",
            [(lease[0], lease[2] if len(lease) == 3 else CLASS, f"card-{i}", now,
              now + lease[1]) for i, lease in enumerate(leases)])
        conn.commit()


class RepoNormaliserTests(unittest.TestCase):
    """``policy._normalize_repo``: the one form a repo is compared, stored and leased
    in, and every shape it refuses rather than repairs."""

    def test_case_folds_and_one_dot_git_goes(self):
        for raw, want in (("github.com/acme/widgets", "github.com/acme/widgets"),
                          ("GitHub.com/Acme/Widgets", "github.com/acme/widgets"),
                          ("github.com/acme/widgets.git", "github.com/acme/widgets"),
                          ("github.com/acme/WIDGETS.GIT", "github.com/acme/widgets"),
                          # One, not every: `widgets.git` is a name GitHub allows.
                          ("github.com/acme/widgets.git.git",
                           "github.com/acme/widgets.git"),
                          ("github.com/a-b/x_y.z", "github.com/a-b/x_y.z")):
            with self.subTest(raw=raw):
                self.assertEqual(cp.policy._normalize_repo(raw), (want, None))

    def test_the_bounds_of_each_segment_are_githubs(self):
        self.assertEqual(cp.policy._normalize_repo(f"github.com/{'a' * 39}/w")[1], None)
        self.assertEqual(cp.policy._normalize_repo(f"github.com/a/{'w' * 100}")[1], None)
        for raw in (f"github.com/{'a' * 40}/w", f"github.com/a/{'w' * 101}"):
            with self.subTest(raw=raw[:30]):
                self.assertIsNone(cp.policy._normalize_repo(raw)[0])

    def test_every_other_shape_is_refused_with_a_reason(self):
        for raw in ("", "gitlab.com/acme/widgets", "github.com.evil/acme/widgets",
                    "github.com/acme", "github.com/acme/widgets/extra",
                    "github.com//widgets", "github.com/acme/", "github.com/acme/.git",
                    "github.com/acme/..", "github.com/acme/.", "github.com/../widgets",
                    "github.com/ac_me/widgets", "github.com/ac.me/widgets",
                    "github.com/acme/wid gets", "github.com/acme/wid%2fgets",
                    "github.com/acme/*", "https://github.com/acme/widgets",
                    "github.com/acme/widgets\u2028", "github.com/acme/widgets "):
            with self.subTest(raw=raw):
                repo, why = cp.policy._normalize_repo(raw)
                self.assertIsNone(repo)
                self.assertTrue(why)

    def test_a_non_ascii_letter_is_refused_before_case_folds_it(self):
        # U+212A KELVIN SIGN lower-cases to ASCII `k`, so a fold before the character
        # check would pass `acKme` as `ackme`; U+0130 folds to `i` plus a combining dot.
        for raw in ("github.com/ac\u212ame/widgets", "github.com/acme/wid\u212aets",
                    "github.com/\u0130cme/widgets", "github.com/acme/w\u00e9"):
            with self.subTest(raw=raw):
                repo, why = cp.policy._normalize_repo(raw)
                self.assertIsNone(repo)
                self.assertIn("outside ASCII", why)
        self.assertIsNone(
            cp.policy._normalize_repo_pattern("github.com/ac\u212ame/*")[0])

    def test_a_lone_surrogate_or_a_non_string_is_refused(self):
        repo, why = cp.policy._normalize_repo("github.com/acme/w\ud800")
        self.assertIsNone(repo)
        self.assertIn("surrogate", why)
        # The reason quotes the input escaped, so it can be served and stored.
        self.assertEqual(cp.store._escaped(why), why)
        for raw in (None, 7, ["github.com/acme/widgets"]):
            with self.subTest(raw=raw):
                self.assertIsNone(cp.policy._normalize_repo(raw)[0])

    def test_a_quoted_input_is_bounded(self):
        _, why = cp.policy._normalize_repo("gitlab.com/" + "x" * 5000)
        self.assertLess(len(why), 600)


class RepoPatternTests(unittest.TestCase):
    """``policy._normalize_repo_pattern`` and ``_repo_covers``: an exact repo or every
    repo of one owner, and nothing between or beyond."""

    def test_an_owner_wildcard_is_normalised(self):
        for raw in ("github.com/acme/*", "  GitHub.com/ACME/*  "):
            with self.subTest(raw=raw):
                self.assertEqual(cp.policy._normalize_repo_pattern(raw),
                                 ("github.com/acme/*", None))
        self.assertEqual(cp.policy._normalize_repo_pattern(" github.com/acme/w.git "),
                         ("github.com/acme/w", None))

    def test_no_other_wildcard_is_a_pattern(self):
        for raw in ("github.com/*/*", "github.com/*/widgets", "github.com/acme/w*",
                    "github.com/acme/**", "*/acme/*", "github.com/*", "gitlab.com/a/*",
                    "github.com/ac_me/*", None):
            with self.subTest(raw=raw):
                pattern, why = cp.policy._normalize_repo_pattern(raw)
                self.assertIsNone(pattern)
                self.assertTrue(why)

    def test_an_owner_wildcard_covers_that_owners_repos_only(self):
        covers = cp.policy._repo_covers
        self.assertTrue(covers("github.com/acme/widgets", "github.com/acme/*"))
        self.assertTrue(covers("github.com/acme/gadgets", "github.com/acme/*"))
        # A longer owner that starts with this one is another owner.
        self.assertFalse(covers("github.com/acme-corp/widgets", "github.com/acme/*"))
        self.assertFalse(covers("github.com/acmes/widgets", "github.com/acme/*"))
        self.assertFalse(covers("github.com/other/widgets", "github.com/acme/*"))

    def test_an_exact_pattern_covers_its_repo_only(self):
        covers = cp.policy._repo_covers
        self.assertTrue(covers("github.com/acme/widgets", "github.com/acme/widgets"))
        self.assertFalse(covers("github.com/acme/widgets2", "github.com/acme/widgets"))
        self.assertFalse(covers("github.com/acme/widget", "github.com/acme/widgets"))
        # Only a whole `/*` segment is a wildcard; a star anywhere else is a literal.
        self.assertFalse(covers("github.com/acmecorp/widgets", "github.com/acme*"))

    def test_a_card_offers_the_repo_then_its_owner(self):
        self.assertEqual(cp.policy._repo_candidates("github.com/acme/widgets"),
                         ["github.com/acme/widgets", "github.com/acme/*"])
        self.assertEqual(cp.policy._repo_scope("github.com/acme/*"),
                         "every repo of the owner")
        self.assertEqual(cp.policy._repo_scope("github.com/acme/widgets"), "exact repo")

    def test_a_rule_takes_allow_or_block_only(self):
        self.assertIsNone(cp.policy._repo_rule_error("allow"))
        self.assertIsNone(cp.policy._repo_rule_error("block"))
        for action in ("deny", "ask", "", "Allow"):
            with self.subTest(action=action):
                self.assertTrue(cp.policy._repo_rule_error(action))


class RepoDecideTests(unittest.TestCase):
    """``policy._repo_ruling``: block, then allow, then a live lease, within the
    asking class; nothing matching is a hold whose reason names other classes."""

    REPO = "github.com/acme/widgets"

    def setUp(self):
        cp.store._init_db()
        _set_repo_rules([])
        _set_repo_leases([])
        self.addCleanup(_set_repo_rules, [])
        self.addCleanup(_set_repo_leases, [])

    def _ruling(self, repo=REPO, client_class=CLASS):
        return cp.policy._repo_ruling(repo, client_class)

    def test_nothing_matching_is_a_hold(self):
        decision, reason, card = self._ruling()
        self.assertEqual((decision, card), ("hold", None))
        self.assertNotIn("matched only for", reason)

    def test_an_allow_allows_and_a_block_denies(self):
        _set_repo_rules([(self.REPO, "allow")])
        self.assertEqual(self._ruling()[0], "allow")
        _set_repo_rules([(self.REPO, "block")])
        self.assertEqual(self._ruling()[0], "deny")

    def test_a_block_beats_an_allow_either_way_round(self):
        for rules in ([(self.REPO, "allow"), ("github.com/acme/*", "block")],
                      [("github.com/acme/*", "allow"), (self.REPO, "block")]):
            with self.subTest(rules=rules):
                _set_repo_rules(rules)
                self.assertEqual(self._ruling()[0], "deny")

    def test_a_block_beats_a_live_lease(self):
        _set_repo_rules([("github.com/acme/*", "block")])
        _set_repo_leases([(self.REPO, 600)])
        decision, reason, card = self._ruling()
        self.assertEqual((decision, card), ("deny", None))
        self.assertIn("blocked by rule", reason)

    def test_a_standing_allow_is_named_over_a_lease(self):
        _set_repo_rules([(self.REPO, "allow")])
        _set_repo_leases([(self.REPO, 600)])
        decision, reason, card = self._ruling()
        self.assertEqual((decision, card), ("allow", None))
        self.assertIn("allowed by rule", reason)

    def test_a_live_lease_allows_and_names_its_card(self):
        _set_repo_leases([(self.REPO, 600)])
        decision, reason, card = self._ruling()
        self.assertEqual((decision, card), ("allow", "card-0"))
        self.assertIn("allowed by lease", reason)

    def test_a_lapsed_lease_allows_nothing(self):
        _set_repo_leases([(self.REPO, -3600)])
        self.assertEqual(self._ruling()[0], "hold")

    def test_a_lease_is_for_its_repo_and_its_class_only(self):
        _set_repo_leases([("github.com/acme/gadgets", 600), (self.REPO, 600, "mcp")])
        self.assertEqual(self._ruling()[0], "hold")

    def test_another_classs_rule_is_only_named(self):
        _set_repo_rules([("github.com/acme/*", "allow", "mcp"),
                         (self.REPO, "block", "other")])
        decision, reason, _ = self._ruling()
        self.assertEqual(decision, "hold")
        self.assertIn("matched only for: mcp, other", reason)

    def test_an_owner_wildcard_covers_one_owner(self):
        _set_repo_rules([("github.com/acme/*", "allow")])
        self.assertEqual(self._ruling()[0], "allow")
        self.assertEqual(self._ruling("github.com/acme-corp/widgets")[0], "hold")


if __name__ == "__main__":
    unittest.main()
