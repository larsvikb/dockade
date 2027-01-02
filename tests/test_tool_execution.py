# SPDX-License-Identifier: Apache-2.0
"""Guards over the executing half of the gateway.

Unlike ``tests/test_tool_surface.py``, this file IS about the boundary. Everything
here decides whether a side effect happens, so the bar is not "the answer is right"
but "nothing runs that was not authorised, and nothing that was authorised runs
twice".

The shape of most tests below follows from that: they assert what did NOT happen. A
deny that returns the right sentence while also dialling the server is a deny in text
only, and a test that checked the sentence alone would pass on it — so the server stub
counts its calls and the count is the assertion.

Both peers are stubbed, and neither stub is a fixture of convenience. ``_ask_control``
stands in for the control plane because reaching it needs a network this process does
not have; ``discovery.post`` stands in for a server for the same reason. What is real
is every decision between them, which is the part that can be wrong.
"""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import ipaddress
import json
import os
import pathlib
import re
import socket
import sys
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
from typing import ClassVar
from unittest import mock

from _loader import load_execute
from test_topology import _scalar, _service

#: One enabled server with one rule per action. Auth is `none`, so no secret file is
#: read — the descriptor path is discovery's business and is tested there.
ROSTER = [{"server": "mcp-github", "auth": {"type": "none"},
           "endpoint": {"port": 8082, "path": "/mcp"},
           "tools": [{"tool": "get_issue", "action": "allow"},
                     {"tool": "create_pr", "action": "ask"},
                     {"tool": "delete_repo", "action": "deny"}]}]

RESULT = {"server": "mcp-github", "status": "ok", "rules": 3, "exposed": 1,
          "tools": [{"name": "get_issue", "description": "Read an issue.",
                     "inputSchema": {"type": "object"},
                     "annotations": {"readOnlyHint": True}}],
          "ruled_but_absent": [], "exposed_but_unruled": []}

TOKEN = "0" * 32

#: The operator's id for the same ask. The fake control plane puts it beside the token
#: in its answers, as an old or a careless one might, so a gateway that read it or
#: passed it on is caught: nothing the agent receives may carry it.
DECOY_ID = "d" * 32

#: A call token, as the control plane mints one for a call a pin answered.
CALL_TOKEN = "c" * 32

#: What the control plane says of an approval another claim spent
#: (``api_tool._not_claimable``).
CLAIMED = "this approval has already been claimed, and a claim is single-use"


def _recursing_on(marker: object, real):
    """A stand-in for a json call that raises RecursionError on ``marker`` alone and is
    ``real`` on anything else, so a too-deep value is proved without depending on the
    depth at which this interpreter gives up."""
    def stand_in(value, *args, **kwargs):
        if value == marker:
            raise RecursionError("too deep")
        return real(value, *args, **kwargs)
    return stand_in


def _refusing_arguments(marker: object, real):
    """A stand-in for ``json.dumps`` that raises RecursionError on a message whose
    ``params.arguments`` is ``marker`` and is ``real`` on anything else: the upstream
    message a call builds, matched on its arguments so a change to the envelope cannot
    silently stop it matching."""
    def stand_in(value, *args, **kwargs):
        params = value.get("params") if isinstance(value, dict) else None
        if isinstance(params, dict) and params.get("arguments") == marker:
            raise RecursionError("too deep")
        return real(value, *args, **kwargs)
    return stand_in


def sse(result: dict) -> str:
    """A server's reply in the shape it actually sends."""
    return f"data: {json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': result})}\n\n"


class Reply(io.BytesIO):
    """A server's reply as the dial hands it to the reader: a binary stream with a
    Content-Type."""

    def __init__(self, body: str, content_type: str):
        super().__init__(body.encode())
        self.headers = {"Content-Type": content_type}


def read(discovery, raw: str) -> dict:
    """What ``discovery.post`` returns for request 1 answered with ``raw``, through the
    real reader: as `text/event-stream` when it has a data line, as `application/json`
    otherwise, as a server labels each. A stand-in for ``post`` that returned text
    instead would reach ``_run``'s catch-all, which a loose assertion passes."""
    content_type = ("text/event-stream" if re.search(r"(?m)^data:", raw)
                    else "application/json")
    return discovery.read_reply(Reply(raw, content_type), content_type, 1,
                                lambda request: None)


@contextlib.contextmanager
def inherited_proxy(port: int):
    """The environment a Docker client's `proxies` config gives a container, naming the
    proxy on loopback ``port``. Load the module under test INSIDE it: an opener reads
    the variables when it is built. ``NO_PROXY`` goes, since a sandbox's covers
    127.0.0.1, and so does urllib's cached opener, which a bare ``urlopen`` would reuse;
    either would send a dial direct whatever the code under test does."""
    url = f"http://127.0.0.1:{port}"
    env = {name: value for name, value in os.environ.items()
           if name.lower() != "no_proxy"}
    env.update(http_proxy=url, HTTP_PROXY=url)
    with mock.patch.dict(os.environ, env, clear=True), \
            mock.patch.dict(sys.modules), \
            mock.patch.object(urllib.request, "_opener", None):
        yield


def answering_on_loopback(test: unittest.TestCase, reply: bytes) -> tuple[int, list]:
    """An HTTP server on loopback answering every request 200 with ``reply``, and the
    list it records each request line in."""
    seen: list[str] = []

    class Answer(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append(self.requestline)
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = do_DELETE = _answer

        def log_message(self, *_args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
    test.addCleanup(server.server_close)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.shutdown)
    return server.server_address[1], seen


#: ``execute.TIMEOUT_ADVICE``, spelled out: it is what the agent and the operator read.
TIMEOUT_ADVICE = (
    "; the call may have run, so call again only if running it twice does no harm. If "
    "the server was reaching the internet, its own request may have been held for "
    "approval, as an egress card from class `mcp`: tell the operator")


class ExecutionTestCase(unittest.TestCase):
    """A gateway with both its peers replaced by recorders."""

    def setUp(self):
        self.execute = load_execute()
        # The roster has to be published before anything can be dialled: the auth
        # descriptor lives there and nowhere else.
        self.execute.surface.publish(ROSTER, [RESULT])
        self.asked: list[tuple[str, dict]] = []
        self.called: list[dict] = []
        self.answer: dict = {}
        self.reply = sse({"content": [{"type": "text", "text": "the issue"}]})

        def ask_control(path, payload):
            self.asked.append((path, payload))
            return self.answer

        def post(entry, message, deadline=None):
            self.called.append({"entry": entry, "message": message,
                                "deadline": deadline})
            return read(self.execute.discovery, self.reply)

        self.execute._ask_control = ask_control
        self._real_post = self.execute.discovery.post
        self.execute.discovery.post = post

    def tearDown(self):
        # `discovery` is imported by plain name and therefore shared. Restored so a
        # patched module cannot leak into another file's tests.
        self.execute.discovery.post = self._real_post

    def unwrap(self, result) -> dict:
        if isinstance(result, self.execute.protocol.EncodedResult):
            return (result.result if result.result is not None
                    else json.loads(result.wire))
        return result

    def text(self, result) -> str:
        body = self.unwrap(result)
        return "".join(block.get("text", "") for block in body.get("content") or [])


class DecisionTests(ExecutionTestCase):

    def test_an_allow_asks_first_and_then_runs(self):
        self.answer = {"decision": "allow", "reason": "'allow' by rule"}
        result = self.execute.call("mcp-github__get_issue", {"id": 1}, "172.30.0.5")
        self.assertEqual([path for path, _ in self.asked], ["/tool/authorize"])
        self.assertEqual(len(self.called), 1)
        self.assertEqual(self.text(result), "the issue")
        self.assertFalse(self.unwrap(result).get("isError"))

    def test_the_pair_is_what_governance_is_asked_about(self):
        # Not the flattened string. The rule an operator wrote is keyed on
        # (server, tool), so asking under any other identity reads the wrong row — or
        # no row, which denies for the wrong reason.
        self.answer = {"decision": "allow", "reason": "ok"}
        self.execute.call("mcp-github__get_issue", {}, "172.30.0.5")
        _, payload = self.asked[0]
        self.assertEqual(payload["server"], "mcp-github")
        self.assertEqual(payload["tool"], "get_issue")

    def test_the_sandbox_address_is_relayed_not_the_gateways(self):
        # It is what the per-client ask cap counts. A gateway reporting itself would
        # make one shared bucket of every sandbox.
        self.answer = {"decision": "allow", "reason": "ok"}
        self.execute.call("mcp-github__get_issue", {}, "172.30.0.5")
        self.assertEqual(self.asked[0][1]["client"], "172.30.0.5")

    def test_the_complete_arguments_are_sent_for_the_decision(self):
        # On the ask path they become what a human reads and what the grant is bound
        # to, so a payload trimmed here would bind an approval to a different call.
        args = {"id": 1, "body": "a" * 100}
        self.answer = {"decision": "allow", "reason": "ok"}
        self.execute.call("mcp-github__get_issue", args, "172.30.0.5")
        self.assertEqual(self.asked[0][1]["args"], args)

    def test_an_allowed_call_runs_with_the_arguments_that_were_decided(self):
        # Below the protocol layer, which refuses `false` before it gets here. The
        # executor substitutes nothing on its own: it used to run this as `{}`.
        self.answer = {"decision": "allow", "reason": "ok"}
        self.execute.call("mcp-github__get_issue", False, None)
        self.assertIs(self.asked[0][1]["args"], False)
        self.assertIs(self.called[0]["message"]["params"]["arguments"], False)

    def test_a_deny_dials_nothing(self):
        # The assertion that matters is the empty call list, not the sentence.
        self.answer = {"decision": "deny", "reason": "no rule for 'delete_repo'"}
        result = self.execute.call("mcp-github__delete_repo", {}, "172.30.0.5")
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("no rule for 'delete_repo'", self.text(result))

    def test_a_deny_says_retrying_will_not_help(self):
        # An agent that cannot tell a refusal from a delay retries one forever.
        self.answer = {"decision": "deny", "reason": "disabled"}
        self.assertIn("not succeed on retry",
                      self.text(self.execute.call("mcp-github__x", {}, None)))

    def test_a_busy_deny_explains_when_it_clears_and_bounds_retries(self):
        fragment = (pathlib.Path(__file__).resolve().parent.parent
                    / "sandbox-common" / "instructions" / "cloud-tier"
                    / "held-calls.md").read_text()
        match = re.search(r'one saying "([^"]+)"', fragment)
        self.assertIsNotNone(match)
        quoted = match.group(1)

        texts = {}
        for cap, why in (
            ("client", "tool ask capacity exceeded (client 172.30.0.5 tool asks, "
                       "4 at once; 1 of them withdrawn in the last 60s, and the oldest "
                       "stops counting in 12s) — fail-closed"),
            ("global", "tool ask capacity exceeded (global tool asks, 12 at once) "
                       "— fail-closed"),
        ):
            with self.subTest(cap=cap):
                self.called.clear()
                self.answer = {"decision": "deny", "reason": why,
                               "refusal": "busy", "cap": cap}
                result = self.execute.call("mcp-github__create_pr", {}, "172.30.0.5")
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                text = self.text(result)
                texts[cap] = text
                self.assertTrue(text.startswith(f"Denied: {why}. Nothing ran. "))
                self.assertNotIn("not succeed on retry", text)
                self.assertIn(quoted, text)
                self.assertIn("resume_tool_call", text)
                self.assertIn("wait_seconds", text)
                self.assertIn("once after a minute", text)
                self.assertIn("send no more held calls", text)
                self.assertIn("identical arguments while its first call is pending "
                              "joins it rather than counting", text)

        self.assertIn("pending or recently withdrawn", texts["client"])
        self.assertIn("every session in it counted", texts["client"])
        self.assertIn("once one is answered or expires, or once a withdrawn one "
                      "stops counting where the reason says so",
                      texts["client"])
        self.assertIn("across all sandboxes, counting this sandbox's if any",
                      texts["global"])
        self.assertIn("once any clears", texts["global"])
        self.assertNotIn("withdraw", texts["global"].lower())

        # Missing or unknown cap falls back to the global wording.
        why = "tool ask capacity exceeded (global tool asks, 12 at once) — fail-closed"
        for answer in (
            {"decision": "deny", "reason": why, "refusal": "busy"},
            {"decision": "deny", "reason": why, "refusal": "busy", "cap": "other"},
            {"decision": "deny", "reason": why, "refusal": "busy", "cap": None},
        ):
            with self.subTest(answer=answer):
                self.called.clear()
                self.answer = answer
                result = self.execute.call("mcp-github__create_pr", {}, "172.30.0.5")
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                self.assertEqual(self.text(result), texts["global"])

    def test_an_unknown_refusal_or_non_deny_busy_keeps_the_permanent_text(self):
        for answer in (
            {"decision": "deny", "reason": "nope", "refusal": "later"},
            {"decision": "deny", "reason": "nope", "refusal": None},
            {"decision": "deny", "reason": "nope", "refusal": ""},
            {"decision": "maybe", "reason": "nope", "refusal": "busy"},
            {"decision": "DENY", "reason": "nope", "refusal": "busy"},
            {"decision": None, "reason": "nope", "refusal": "busy"},
        ):
            with self.subTest(answer=answer):
                self.called.clear()
                self.answer = answer
                result = self.execute.call("mcp-github__create_pr", {}, "172.30.0.5")
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                text = self.text(result)
                self.assertEqual(text, "Denied: nope. This will not succeed on retry.")
                self.assertNotIn("send no more held calls", text)

    def test_an_unrecognised_decision_is_a_deny(self):
        # The store is a file on a volume and the bridge is another process. Anything
        # that is not an explicit grant must fail closed here too.
        for decision in ("maybe", "", None, "ALLOW", "allow_once"):
            with self.subTest(decision=decision):
                self.called.clear()
                self.answer = {"decision": decision, "reason": "?"}
                result = self.execute.call("mcp-github__get_issue", {}, None)
                self.assertTrue(result["isError"])
                self.assertEqual(self.called, [])

    def test_an_unreachable_control_plane_refuses_rather_than_runs(self):
        # The one that would turn an outage into a default-allow.
        def boom(path, payload):
            raise self.execute.discovery.DiscoveryError("connection refused")

        self.execute._ask_control = boom
        result = self.execute.call("mcp-github__get_issue", {}, None)
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("Nothing ran", self.text(result))

    def test_a_name_that_does_not_resolve_asks_nothing_and_runs_nothing(self):
        # There is no (server, tool) pair to decide about, and inventing one would be
        # the gateway choosing which rule applies.
        for name in ("get_issue", "__x", "mcp-github__", ""):
            with self.subTest(name=name):
                self.asked.clear()
                self.called.clear()
                result = self.execute.call(name, {}, None)
                self.assertTrue(result["isError"])
                self.assertEqual(self.asked, [])
                self.assertEqual(self.called, [])

    def test_a_server_off_the_roster_is_not_dialled_even_on_an_allow(self):
        # Defence in depth behind the control plane's own check: without the roster
        # entry there is no auth descriptor, so dialling anyway would turn an
        # operator's disable into a 401 that reads like a broken tool.
        self.execute.surface.publish([], [])
        self.answer = {"decision": "allow", "reason": "ok"}
        result = self.execute.call("mcp-github__get_issue", {}, None)
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])


#: Two dispatchers whose arguments differ only in an enum value.
_SCHEMAS = {
    "issue_read": {"type": "object", "required": ["method"],
                   "properties": {"method": {"type": "string",
                                             "enum": ["get", "get_comments"]}}},
    "issue_write": {"type": "object", "required": ["method"],
                    "properties": {"method": {"type": "string",
                                              "enum": ["get", "create"]}}},
}


class SchemaDigestTests(ExecutionTestCase):
    """The digest of the arguments the gateway last enumerated, sent with each
    decision, which a pin in the control plane is bound to. `get_me` is enumerated
    with no schema, which `curate` serves as an empty object."""

    def setUp(self):
        super().setUp()
        self.answer = {"decision": "deny", "reason": "not under test"}
        tools = [{"name": name, "inputSchema": schema}
                 for name, schema in _SCHEMAS.items()]
        self.execute.surface.publish(ROSTER, [{**RESULT, "tools": [
            *tools, {"name": "get_me"}]}])

    def _sent(self, tool):
        self.asked.clear()
        self.execute.call(f"mcp-github__{tool}", {"method": "get"}, "172.30.0.5")
        [(path, payload)] = self.asked
        self.assertEqual(path, "/tool/authorize")
        return payload["schema_digest"]

    def test_each_tool_sends_the_digest_of_its_own_schema(self):
        digest = self.execute.discovery.schema_digest
        self.assertEqual(self._sent("issue_read"), digest(_SCHEMAS["issue_read"]))
        self.assertEqual(self._sent("issue_write"), digest(_SCHEMAS["issue_write"]))
        self.assertNotEqual(self._sent("issue_read"), self._sent("issue_write"))

    def test_a_tool_served_without_a_schema_sends_what_the_inventory_carries(self):
        # The inventory's `digest` and this must agree, or the pins view would call a
        # pin moved that the decision answers.
        [claim] = self.execute.discovery._as_claim([{"name": "get_me"}])
        self.assertEqual(self._sent("get_me"), claim["digest"])

    def test_a_tool_no_enumeration_named_sends_none(self):
        self.assertIsNone(self._sent("create_pr"))

    def test_an_undigestible_schema_sends_none(self):
        # Its digest cannot move, so a pin bound to it could widen unseen.
        with mock.patch.object(self.execute.discovery, "schema_digest",
                               return_value=self.execute.discovery.UNDIGESTIBLE):
            self.assertIsNone(self._sent("issue_read"))

    def test_an_enum_gaining_a_value_moves_what_is_sent(self):
        before = self._sent("issue_read")
        grown = {**_SCHEMAS["issue_read"],
                 "properties": {"method": {"type": "string",
                                           "enum": ["get", "get_comments",
                                                    "get_sub_issues"]}}}
        self.execute.surface.publish(ROSTER, [{**RESULT, "tools": [
            {"name": "issue_read", "inputSchema": grown}]}])
        self.assertNotEqual(self._sent("issue_read"), before)


class SandboxIdTests(ExecutionTestCase):
    """The sandbox id ``app.sandbox_id`` read, relayed on the decision and nowhere
    else: claim and withdraw keep the resume token and the address as their check."""

    SANDBOX = "0123456789abcdef" * 2

    def test_the_decision_carries_the_id(self):
        self.answer = {"decision": "deny", "reason": "not under test"}
        self.execute.call("mcp-github__get_issue", {"id": 1}, "172.30.0.5",
                          self.SANDBOX)
        [(path, payload)] = self.asked
        self.assertEqual((path, payload["sandbox"]), ("/tool/authorize", self.SANDBOX))

    def test_a_call_with_no_id_sends_none(self):
        self.answer = {"decision": "deny", "reason": "not under test"}
        self.execute.call("mcp-github__get_issue", {"id": 1}, "172.30.0.5")
        [(_, payload)] = self.asked
        self.assertIn("sandbox", payload)
        self.assertIsNone(payload["sandbox"])

    def test_resume_and_withdraw_do_not_carry_it(self):
        self.answer = {"decision": "deny", "reason": "not under test"}
        token = "ab" * 16
        for tool in (self.execute.surface.RESUME_TOOL,
                     self.execute.surface.WITHDRAW_TOOL):
            self.execute.call(tool, {"resume_token": token}, "172.30.0.5",
                              self.SANDBOX)
        self.assertTrue(self.asked)
        for _, payload in self.asked:
            self.assertNotIn("sandbox", payload)


#: The gateway's clock in AskTests, pinned, and the deadline its fixture answers with:
#: in the future of that clock, so the ordinary path is the one every test exercises.
NOW = 1_800_000_000.0  # 2027-01-15 08:00:00 UTC
DEADLINE = NOW + 3600


class AskTests(ExecutionTestCase):

    def setUp(self):
        super().setUp()
        self.answer = {"decision": "ask", "reason": "'ask' by rule",
                       "resume_token": TOKEN, "approval_id": DECOY_ID,
                       "deadline": DEADLINE, "joined": False}
        clock = mock.patch.object(self.execute.time, "time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)

    def held(self, deadline: object) -> str:
        self.answer = {**self.answer, "deadline": deadline}
        result = self.execute.call("mcp-github__create_pr", {}, None)
        self.assertFalse(result.get("isError"))
        return self.text(result)

    def test_an_ask_runs_nothing_and_is_not_an_error(self):
        # A result rather than an error, because an agent can act on a result and
        # records an error as a failed call — which is the stranded caller arriving by
        # another route.
        result = self.execute.call("mcp-github__create_pr", {"title": "x"}, None)
        self.assertEqual(self.called, [])
        self.assertFalse(result.get("isError"))

    def test_the_pending_result_carries_the_id_and_the_way_back(self):
        # The instruction travels in the result, where it cannot be forgotten
        # mid-session and cannot drift from the gateway that emitted it.
        text = self.text(self.execute.call("mcp-github__create_pr", {}, None))
        self.assertIn(TOKEN, text)
        self.assertIn(self.execute.surface.RESUME_TOOL, text)

    def test_the_pending_result_steers_away_from_a_reformulated_retry(self):
        # A retry with different arguments hashes differently and opens a SECOND ask,
        # so the flood the caps exist to bound arrives from ordinary model behaviour.
        text = self.text(self.execute.call("mcp-github__create_pr", {}, None))
        self.assertIn("second question", text)

    def test_the_pending_result_names_the_way_to_take_it_back(self):
        text = self.text(self.execute.call("mcp-github__create_pr", {}, None))
        self.assertIn(self.execute.surface.WITHDRAW_TOOL, text)

    def test_the_pending_result_never_carries_the_operators_id(self):
        text = self.text(self.execute.call("mcp-github__create_pr", {}, None))
        self.assertNotIn(DECOY_ID, text)

    def test_an_answer_with_no_usable_token_fails_closed(self):
        # A control plane older than resume tokens answers with only the id. The
        # gateway must not fall back to it: that would hand the agent the operator's
        # id, which is what the token exists to keep from it.
        for answer in ({"decision": "ask", "reason": "r", "approval_id": DECOY_ID},
                       {"decision": "ask", "reason": "r", "resume_token": None,
                        "approval_id": DECOY_ID},
                       {"decision": "ask", "reason": "r", "resume_token": "../x"}):
            with self.subTest(answer=answer):
                self.answer = answer
                result = self.execute.call("mcp-github__create_pr", {}, None)
                self.assertTrue(result["isError"])
                self.assertNotIn(DECOY_ID, self.text(result))
                self.assertIn("Nothing has run", self.text(result))
                self.assertEqual(self.called, [])

    def test_joining_an_identical_ask_is_said_out_loud(self):
        self.answer = {**self.answer, "joined": True}
        self.assertIn("joined",
                      self.text(self.execute.call("mcp-github__create_pr", {}, None)))

    def test_the_pending_result_names_the_deadline_governance_returned(self):
        # Both forms: the instant does not go stale in the agent's context, the time
        # left needs no arithmetic.
        text = self.held(DEADLINE)
        self.assertIn("2027-01-15 09:00 UTC", text)
        self.assertIn("(1 hour from now)", text)

    def test_a_different_deadline_reads_differently(self):
        text = self.held(NOW + 2 * 3600 + 25 * 60)
        self.assertIn("2027-01-15 10:25 UTC", text)
        self.assertIn("(2 hours 25 minutes from now)", text)
        self.assertNotIn("09:00", text)

    def test_neither_form_overstates_the_time_left(self):
        # Truncated, both: 59 minutes and 59 seconds is not "1 hour", and an instant
        # 59 seconds into a minute is that minute, not the next.
        text = self.held(NOW + 3599)
        self.assertIn("2027-01-15 08:59 UTC", text)
        self.assertIn("(59 minutes from now)", text)
        text = self.held(NOW + 61)
        self.assertIn("2027-01-15 08:01 UTC", text)
        self.assertIn("(1 minute from now)", text)
        self.assertIn("(less than a minute from now)", self.held(NOW + 59.9))

    def test_a_deadline_already_past_reads_as_now(self):
        # The clocks' edge: the control plane's deadline can be behind the gateway's
        # clock by the time the result is built. Never a negative duration.
        for deadline in (NOW, NOW - 1, NOW - 7200):
            with self.subTest(deadline=deadline):
                sentence = self.held(deadline).split("A human can answer")[1]
                self.assertIn("(now)", sentence)
                self.assertNotIn("from now", sentence)

    def test_an_unreadable_deadline_drops_only_its_sentence(self):
        # Wording, not authority: the token is still good, so the ask is not an error.
        for deadline in (None, "3600", True, float("nan"), float("inf"), 1e300, 1e18, []):
            with self.subTest(deadline=deadline):
                text = self.held(deadline)
                self.assertIn(TOKEN, text)
                self.assertIn(self.execute.surface.RESUME_TOOL, text)
                self.assertNotIn("can answer until", text)
        self.answer = {k: v for k, v in self.answer.items() if k != "deadline"}
        result = self.execute.call("mcp-github__create_pr", {}, None)
        self.assertFalse(result.get("isError"))
        self.assertIn(TOKEN, self.text(result))
        self.assertNotIn("can answer until", self.text(result))

    def granted(self, window: object) -> str:
        self.answer = {**self.answer, "grant_window": window}
        result = self.execute.call("mcp-github__create_pr", {}, None)
        self.assertFalse(result.get("isError"))
        return self.text(result)

    def test_the_held_result_names_the_grant_window_truncated(self):
        # An approval opens a second, shorter window; an agent planning its return
        # around the answer deadline alone can land after the grant lapsed.
        for window, within in ((900, "15 minutes"), (959, "15 minutes"),
                               (5400, "1 hour 30 minutes"), (3600, "1 hour"),
                               (30, "30 seconds")):
            with self.subTest(window=window):
                self.assertIn(f"Once a human approves, resume within {within};",
                              self.granted(window))

    def test_the_grant_sentence_does_not_promise_a_new_question(self):
        # A pinned approval leaves its pin when it lapses, so calling again may run
        # with no question asked.
        sentence = self.granted(900).split("Once a human approves")[1]
        self.assertNotIn("question", sentence.split("\n")[0])

    def test_an_unusable_grant_window_drops_only_its_sentence(self):
        # 0.5 cannot come from a real configuration (``policy._grant_seconds``
        # validates the constant); it stands for a malformed bridge answer.
        for window in (None, True, "900", [], float("nan"), float("inf"), 0.5, 0,
                       -900):
            with self.subTest(window=window):
                text = self.granted(window)
                self.assertIn(TOKEN, text)
                self.assertIn("can answer until", text)
                self.assertNotIn("Once a human approves", text)

    def test_the_grant_sentence_follows_the_deadline_and_changes_nothing_else(self):
        self.answer = {**self.answer, "joined": True}
        without = self.text(self.execute.call("mcp-github__create_pr", {}, None))
        sentence = ("\nOnce a human approves, resume within 15 minutes; an approval "
                    "not resumed by then lapses, and nothing runs under it.")
        expected = without.replace("\nAn identical request", sentence
                                   + "\nAn identical request")
        self.assertNotEqual(expected, without)
        self.assertEqual(self.granted(900), expected)


class ResumeTests(ExecutionTestCase):

    #: A sentinel rather than None, because None is one of the argument values under
    #: test below and a default that swallowed it would make that case vacuous.
    DEFAULT = object()

    def resume(self, arguments=DEFAULT):
        return self.execute.call(
            self.execute.surface.RESUME_TOOL,
            {"resume_token": TOKEN} if arguments is self.DEFAULT else arguments,
            "172.30.0.5")

    def test_resumption_is_routed_without_being_split(self):
        # A native tool has no server to decide against, so it must not reach the
        # decode at all — and its name has no separator, so it could not survive one.
        self.assertIsNone(
            self.execute.surface.split_exposed(self.execute.surface.RESUME_TOOL))

    def test_a_granted_claim_runs_the_call(self):
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "create_pr", "args_json": '{"title":"approved"}'}
        result = self.resume()
        self.assertEqual([path for path, _ in self.asked],
                         [f"/tool/asks/{TOKEN}/claim"])
        self.assertEqual(len(self.called), 1)
        self.assertFalse(self.unwrap(result).get("isError"))

    def test_the_arguments_that_run_are_the_approved_ones(self):
        # The agent never re-sends the payload, so what executes is necessarily what
        # the human read. This is the test that would catch a "helpful" merge of the
        # agent's arguments into the approved ones.
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "create_pr", "args_json": '{"title":"approved"}'}
        self.resume({"resume_token": TOKEN, "title": "smuggled"})
        self.assertEqual(self.called[0]["message"]["params"]["arguments"],
                         {"title": "approved"})

    def test_approved_arguments_run_as_shown_even_when_falsy(self):
        # The card showed `false`, so `false` is sent: no `{}` substituted on the way.
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "create_pr", "args_json": "false"}
        self.resume()
        self.assertIs(self.called[0]["message"]["params"]["arguments"], False)

    def test_approved_null_arguments_are_sent_as_null(self):
        # Only an ask stored before the protocol layer made absent arguments `{}` can
        # carry this. A `{}` fallback here would run what the card did not show.
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "create_pr", "args_json": "null"}
        self.resume()
        self.assertIsNone(self.called[0]["message"]["params"]["arguments"])

    def test_a_pending_approval_is_not_an_error_and_runs_nothing(self):
        # The question the whole pending design turns on: still waiting is a delay,
        # not a refusal.
        self.answer = {"ok": False, "detail": "not claimable (pending)",
                       "status": "pending", "spent": False, "terminal": False}
        result = self.resume()
        self.assertEqual(self.called, [])
        self.assertFalse(result.get("isError"))
        self.assertIn("Still waiting", self.text(result))

    def test_a_pending_approval_keeps_the_agent_on_the_same_token(self):
        self.answer = {"ok": False, "detail": "not claimable (pending)",
                       "status": "pending", "spent": False, "terminal": False}
        text = self.text(self.resume())
        self.assertIn(TOKEN, text)
        self.assertIn("same token", text)

    def test_every_terminal_refusal_is_final_and_says_so(self):
        # `denied`, `expired` and `spent` are three different states and one answer:
        # stop. A spent approval in particular must not be retried: a claim is
        # single-use whether or not the call it released ever ran.
        for status, spent in (("denied", False), ("expired", False), ("allowed", True)):
            with self.subTest(status=status):
                self.called.clear()
                self.answer = {"ok": False, "detail": f"not claimable ({status})",
                               "status": status, "spent": spent, "terminal": True}
                result = self.resume()
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                self.assertIn("final", self.text(result))

    def test_the_terminal_states_are_narrated_rather_than_echoed(self):
        # `not claimable (denied)` is the control plane's internal spelling for a state
        # it has no prose for. This is the surface an agent reads, so the rendering
        # belongs here — and the states say different things: refused by a person, or
        # never answered at all.
        for status, expected in (("denied", "refused"), ("expired", "expired before")):
            with self.subTest(status=status):
                self.answer = {"ok": False, "detail": f"not claimable ({status})",
                               "status": status, "spent": False, "terminal": True}
                text = self.text(self.resume())
                self.assertIn(expected, text)
                self.assertNotIn("not claimable", text)

    def test_a_state_with_no_prose_here_keeps_the_control_planes_own_words(self):
        # The already-claimed case arrives with a sentence written for a reader. Falling
        # through to it is what keeps this map from having to track every state the
        # control plane can report.
        self.answer = {"ok": False,
                       "detail": "this approval has already been claimed, and a claim "
                                 "is single-use",
                       "status": "allowed", "spent": True, "terminal": True}
        self.assertIn("already been claimed", self.text(self.resume()))

    def test_an_unknown_approval_claims_nothing_further(self):
        self.answer = {"ok": False, "detail": "unknown approval", "status": None,
                       "spent": False, "terminal": True}
        result = self.resume()
        self.assertTrue(result["isError"])
        self.assertEqual(self.called, [])

    def test_an_id_that_is_not_one_never_reaches_the_bridge(self):
        # It is the only thing on this path that comes from the agent, and it lands in
        # a request path on the crown-jewel bridge.
        for bad in (None, "", "../../tool/roster", "0" * 31, "g" * 32, 7,
                    {"resume_token": None}):
            with self.subTest(value=bad):
                self.asked.clear()
                result = self.resume({"resume_token": bad} if not isinstance(bad, dict)
                                     else bad)
                self.assertTrue(result["isError"])
                self.assertEqual(self.asked, [])

    def test_an_id_with_stray_whitespace_is_still_redeemable(self):
        # An id copied out of a pending result picks up a trailing space or newline
        # often enough that refusing it costs a human's approval rather than catching
        # anything: the charset is bounded hex, so trimming cannot turn one valid id
        # into another.
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "get_issue", "args_json": "{}"}
        for spelling in (f"  {TOKEN}  ", f"{TOKEN}\n", f"\t{TOKEN}"):
            with self.subTest(spelling=spelling):
                self.asked.clear()
                self.resume({"resume_token": spelling})
                self.assertEqual([path for path, _ in self.asked],
                                 [f"/tool/asks/{TOKEN}/claim"])

    def test_whitespace_is_trimmed_rather_than_stripped_throughout(self):
        # Inner whitespace is not a formatting artifact, it is a different string —
        # and one that must never reach a URL path.
        self.asked.clear()
        result = self.resume({"resume_token": TOKEN[:16] + " " + TOKEN[17:]})
        self.assertTrue(result["isError"])
        self.assertEqual(self.asked, [])

    def test_arguments_that_are_not_an_object_are_refused(self):
        for arguments in (None, "abc", 7, []):
            with self.subTest(arguments=arguments):
                self.assertTrue(self.resume(arguments)["isError"])

    def test_an_unreachable_control_plane_leaves_the_approval_untouched(self):
        # Worth saying in the text: the agent should come back rather than raise a new
        # question, because nothing was spent.
        def boom(path, payload):
            raise self.execute.discovery.DiscoveryError("connection refused")

        self.execute._ask_control = boom
        result = self.resume()
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("untouched", self.text(result))

    def test_a_claim_with_no_answer_does_not_promise_the_approval_is_intact(self):
        # Delivered, so the control plane may have written the claim before its answer
        # was lost. "Untouched" would be the one false thing to say here.
        def lost(path, payload):
            raise self.execute.Unanswered("TimeoutError: timed out")

        self.execute._ask_control = lost
        result = self.resume()
        text = self.text(result)
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertNotIn("untouched", text)
        self.assertIn("may have gone through", text)
        self.assertIn(TOKEN, text)

    def test_an_answer_with_no_verdict_is_not_taken_for_a_wait(self):
        # S23. Neither ok, terminal nor pending — a validation 422, a JSON 5xx — used
        # to fall through to "Still waiting on a human", which tells the agent a
        # person is deciding when nothing says anyone is.
        for answer in ({"detail": [{"msg": "field required"}]},
                       {"detail": "Internal Server Error"}, {}):
            with self.subTest(answer=answer):
                self.answer = answer
                result = self.resume()
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                self.assertNotIn("Still waiting", self.text(result))

    def test_a_refusal_after_a_lost_claim_says_the_call_may_never_have_run(self):
        # The retry the lost-answer message invites. "Already claimed" alone reads as
        # "your call ran", and here the likeliest story is that it never did.
        def lost(path, payload):
            raise self.execute.Unanswered("TimeoutError: timed out")

        real, self.execute._ask_control = self.execute._ask_control, lost
        self.resume()
        self.execute._ask_control = real
        self.answer = {"ok": False, "status": "allowed", "spent": True,
                       "terminal": True,
                       "detail": "this approval has already been claimed, and a "
                                 "claim is single-use"}
        text = self.text(self.resume())
        self.assertIn("may have been spent by that claim without its call running",
                      text)
        self.assertIn("final", text)

    def test_a_spent_approval_with_no_lost_claim_behind_it_says_nothing_extra(self):
        self.answer = {"ok": False, "status": "allowed", "spent": True,
                       "terminal": True, "detail": "already claimed"}
        self.assertNotIn("without its call running", self.text(self.resume()))

    def test_a_lapsed_grant_says_a_human_approved_it(self):
        # `expired` covers both an ask nobody answered and an approval nobody resumed;
        # telling the agent nobody answered is false for the second.
        self.answer = {"ok": False, "detail": "not claimable (expired)",
                       "status": "expired", "lapsed": True, "spent": False,
                       "terminal": True}
        result = self.resume()
        text = self.text(result)
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("A human approved this request, but the approval lapsed", text)
        self.assertNotIn("before anyone answered", text)
        self.assertIn("final", text)

    def test_a_lapsed_grant_does_not_promise_a_new_question(self):
        # A lapsed pinned approval leaves its pin, so calling again may be allowed
        # with nobody asked. An unanswered ask has no pin behind it and keeps the tail.
        base = {"ok": False, "detail": "not claimable (expired)", "status": "expired",
                "spent": False, "terminal": True}
        self.answer = {**base, "lapsed": True}
        text = self.text(self.resume())
        self.assertNotIn("raises a new question", text)
        self.assertIn("Call the tool again if the work is still needed", text)
        self.answer = base
        self.assertIn("raises a new question", self.text(self.resume()))

    def test_only_a_true_lapsed_flag_on_an_expired_ask_changes_the_text(self):
        for status, lapsed, expected in (("expired", None, "before anyone answered"),
                                         ("expired", False, "before anyone answered"),
                                         ("expired", "true", "before anyone answered"),
                                         ("expired", 1, "before anyone answered"),
                                         ("denied", True, "refused")):
            with self.subTest(status=status, lapsed=lapsed):
                self.answer = {"ok": False, "detail": f"not claimable ({status})",
                               "status": status, "spent": False, "terminal": True}
                if lapsed is not None:
                    self.answer["lapsed"] = lapsed
                text = self.text(self.resume())
                self.assertIn(expected, text)
                self.assertNotIn("approval lapsed", text)

    @staticmethod
    def retired(**fields):
        """A pending ask retired because policy now denies it: its row reads
        `expired`, and the reason is the policy, not that nobody answered."""
        return {"ok": False, "status": "expired", "lapsed": False, "spent": False,
                "terminal": True, "by_policy": True,
                "detail": "not releasable (server disabled); the human is no longer "
                          "asked", **fields}

    def test_a_policy_refusal_names_the_policy_not_the_status(self):
        self.answer = self.retired()
        result = self.execute.call(self.execute.surface.RESUME_TOOL,
                                   {"resume_token": TOKEN, "wait_seconds": 5},
                                   "172.30.0.5")
        text = self.text(result)
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(self.called, [])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("not releasable (server disabled)", text)
        self.assertIn("final", text)
        self.assertNotIn("before anyone answered", text)

    def test_only_a_true_by_policy_flag_replaces_the_status_text(self):
        for flag in (1, "yes", False, None):
            with self.subTest(by_policy=flag):
                self.answer = self.retired(by_policy=flag)
                text = self.text(self.resume())
                self.assertIn("before anyone answered", text)
                self.assertNotIn("not releasable", text)

    def test_only_a_true_ok_flag_grants_a_claim(self):
        grant = {"status": "allowed", "approval_id": DECOY_ID,
                 "server": "mcp-github", "tool": "create_pr",
                 "args_json": '{"title":"approved"}'}
        for ok in (1, "true", "false"):
            with self.subTest(ok=ok):
                self.called.clear()
                self.answer = {**grant, "ok": ok}
                result = self.resume()
                self.assertEqual(self.called, [])
                self.assertTrue(result["isError"])
                self.assertIn("no usable answer", self.text(result))


class ResumeTokenTests(ExecutionTestCase):
    """The native tools take the agent's resume token and nothing else of the ask's,
    and no result they return names the operator's id, whatever the control plane's
    answer carried beside it."""

    def run_native(self, tool, arguments):
        return self.execute.call(tool, arguments, "172.30.0.5")

    def test_no_native_tool_result_carries_the_operators_id(self):
        answers = {
            "granted": {"ok": True, "status": "allowed", "server": "mcp-github",
                        "tool": "get_issue", "args_json": "{}"},
            "pending": {"ok": False, "status": "pending", "terminal": False},
            "denied": {"ok": False, "status": "denied", "terminal": True},
            "spent": {"ok": False, "status": "allowed", "spent": True,
                      "terminal": True, "detail": "already claimed"},
            "unknown": {"ok": False, "status": None, "terminal": True,
                        "detail": "unknown approval"},
            "withdrawn": {"ok": True, "status": "withdrawn", "terminal": True},
            "no verdict": {"ok": False},
        }
        for tool in (self.execute.surface.RESUME_TOOL,
                     self.execute.surface.WITHDRAW_TOOL):
            for name, answer in answers.items():
                if name == "withdrawn" and tool == self.execute.surface.RESUME_TOOL:
                    continue            # a withdraw's answer; a claim never gives it
                with self.subTest(tool=tool, answer=name):
                    self.answer = {**answer, "approval_id": DECOY_ID}
                    text = self.text(self.run_native(tool, {"resume_token": TOKEN}))
                    self.assertNotIn(DECOY_ID, text)

    def test_resume_and_withdraw_post_to_the_tokens_path(self):
        self.answer = {"ok": False, "status": "pending", "terminal": False}
        self.run_native(self.execute.surface.RESUME_TOOL, {"resume_token": TOKEN})
        self.run_native(self.execute.surface.WITHDRAW_TOOL, {"resume_token": TOKEN})
        self.assertEqual([path for path, _ in self.asked],
                         [f"/tool/asks/{TOKEN}/claim", f"/tool/asks/{TOKEN}/withdraw"])

    def test_the_old_parameter_name_still_carries_a_token(self):
        # A client keeps the schema it fetched at session start, so a session that
        # spans the upgrade sends the token under the old key.
        self.answer = {"ok": False, "status": "pending", "terminal": False}
        self.run_native(self.execute.surface.RESUME_TOOL, {"approval_id": TOKEN})
        self.run_native(self.execute.surface.WITHDRAW_TOOL,
                        {"approval_id": f" {TOKEN}\n"})
        self.assertEqual([path for path, _ in self.asked],
                         [f"/tool/asks/{TOKEN}/claim", f"/tool/asks/{TOKEN}/withdraw"])

    def test_the_old_name_passes_the_same_check(self):
        for bad in ("../../tool/roster", "0" * 31, 7, None):
            with self.subTest(value=bad):
                self.asked.clear()
                result = self.run_native(self.execute.surface.RESUME_TOOL,
                                         {"approval_id": bad})
                self.assertTrue(result["isError"])
                self.assertEqual(self.asked, [])

    def test_when_both_names_are_given_the_token_is_read(self):
        # The advertised name wins, even when the alias holds a valid value and the
        # token does not: a malformed token is refused rather than replaced.
        self.answer = {"ok": False, "status": "pending", "terminal": False}
        other = "1" * 32
        self.run_native(self.execute.surface.RESUME_TOOL,
                        {"resume_token": TOKEN, "approval_id": other})
        self.assertEqual(self.asked[-1][0], f"/tool/asks/{TOKEN}/claim")
        self.asked.clear()
        result = self.run_native(self.execute.surface.RESUME_TOOL,
                                 {"resume_token": "bad", "approval_id": other})
        self.assertTrue(result["isError"])
        self.assertEqual(self.asked, [])


class WithdrawTests(ExecutionTestCase):
    """``withdraw_tool_call``: nothing runs on any answer, and every answer says what
    became of the token."""

    def withdraw(self, arguments=None):
        return self.execute.call(
            self.execute.surface.WITHDRAW_TOOL,
            {"resume_token": TOKEN} if arguments is None else arguments,
            "172.30.0.5")

    def test_it_asks_the_withdraw_endpoint_for_the_sandboxs_own_token(self):
        self.answer = {"ok": True, "status": "withdrawn", "spent": False,
                       "terminal": True}
        result = self.withdraw()
        self.assertEqual(self.asked, [(f"/tool/asks/{TOKEN}/withdraw",
                                       {"client": "172.30.0.5"})])
        self.assertEqual(self.called, [])
        self.assertFalse(result.get("isError"))
        self.assertIn("Withdrawn", self.text(result))

    def test_an_ask_already_closed_is_not_an_error(self):
        # Closed is what the agent wanted, whoever closed it.
        for status in ("denied", "expired", "withdrawn"):
            with self.subTest(status=status):
                self.answer = {"ok": False, "detail": f"not withdrawable ({status})",
                               "status": status, "spent": False, "terminal": True}
                result = self.withdraw()
                self.assertFalse(result.get("isError"))
                self.assertIn("nothing left to withdraw", self.text(result))

    def test_a_spent_approval_says_its_call_may_have_run(self):
        self.answer = {"ok": False, "detail": "already claimed", "status": "allowed",
                       "spent": True, "terminal": True}
        result = self.withdraw()
        self.assertTrue(result["isError"])
        self.assertIn("may have run", self.text(result))

    def test_an_unknown_id_is_an_error(self):
        self.answer = {"ok": False, "detail": "unknown approval", "status": None,
                       "spent": False, "terminal": True}
        result = self.withdraw()
        self.assertTrue(result["isError"])
        self.assertIn("unknown approval", self.text(result))

    def test_a_bad_id_never_reaches_the_bridge(self):
        for bad in ({}, {"resume_token": "../../tool/roster"}, {"resume_token": 7}):
            with self.subTest(value=bad):
                self.asked.clear()
                result = self.withdraw(bad)
                self.assertEqual(self.asked, [])
                self.assertTrue(result["isError"])
                self.assertIn(self.execute.surface.WITHDRAW_TOOL, self.text(result))

    def test_a_copied_id_with_whitespace_is_still_the_id(self):
        self.answer = {"ok": True, "status": "withdrawn"}
        self.withdraw({"resume_token": f" {TOKEN}\n"})
        self.assertEqual(self.asked[0][0], f"/tool/asks/{TOKEN}/withdraw")

    def test_no_answer_says_to_try_again(self):
        # Repeating a withdrawal is harmless, so delivered-or-not needs no distinction.
        for exc in (self.execute.Unanswered("reset"),
                    self.execute.discovery.DiscoveryError("refused")):
            with self.subTest(exc=type(exc).__name__):
                def boom(path, payload, exc=exc):
                    raise exc
                self.execute._ask_control = boom
                result = self.withdraw()
                self.assertTrue(result["isError"])
                self.assertIn("try again", self.text(result))

    def test_a_lapsed_grant_has_nothing_left_to_withdraw_and_says_why(self):
        self.answer = {"ok": False, "detail": "not withdrawable (expired)",
                       "status": "expired", "lapsed": True, "spent": False,
                       "terminal": True}
        result = self.withdraw()
        text = self.text(result)
        self.assertFalse(result.get("isError"))
        self.assertIn("A human approved this request, but the approval lapsed", text)
        self.assertIn("nothing left to withdraw", text)
        self.assertNotIn("before anyone answered", text)

    def test_withdrawing_an_approval_says_a_human_had_given_it(self):
        # "The human is no longer asked" is false once the human has answered.
        self.answer = {"ok": True, "status": "withdrawn", "was": "allowed",
                       "spent": False, "terminal": True}
        text = self.text(self.withdraw())
        self.assertIn("The approval a human gave is dropped", text)
        self.assertNotIn("no longer asked", text)
        for was in ("pending", None):
            with self.subTest(was=was):
                self.answer = {"ok": True, "status": "withdrawn", "spent": False,
                               "terminal": True}
                if was is not None:
                    self.answer["was"] = was
                text = self.text(self.withdraw())
                self.assertIn("The human is no longer asked", text)
                self.assertNotIn("approval a human gave", text)


class UpstreamReplyTests(ExecutionTestCase):

    def parse(self, raw: str) -> tuple[dict, str]:
        return self.execute.parse_call(read(self.execute.discovery, raw))

    def test_the_sse_shape_is_parsed(self):
        self.assertEqual(
            self.parse(sse({"content": [], "isError": False})),
            ({"content": [], "isError": False}, "ok"))

    def test_a_plain_json_body_is_also_parsed(self):
        # Legal for this transport and not what the server sends today. Accepted so a
        # version bump cannot turn every tool call into a parse failure.
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
        self.assertEqual(self.parse(body), ({"content": []}, "ok"))

    def test_a_rejection_with_a_null_id_is_still_the_answer(self):
        # How a server answers a request it could not parse: it cannot know our id.
        _, status = self.parse(
            'data: {"jsonrpc":"2.0","id":null,"error":{"code":-32700}}\n\n')
        self.assertEqual(status, "rpc-error")

    def test_a_rejected_request_is_not_passed_off_as_a_failed_tool(self):
        # The protocol separates "the call ran and the tool reports a problem" from
        # "the request was rejected". Flattening them would tell an agent its arguments
        # were wrong when the server was unreachable, or the reverse. The two statuses
        # are what carries that distinction into the record, where the result shape
        # cannot: both leave here error-flagged.
        body = json.dumps({"jsonrpc": "2.0", "id": 1,
                           "error": {"code": -32602, "message": "bad params"}})
        result, status = self.parse(body)
        self.assertTrue(result["isError"])
        self.assertEqual(status, "rpc-error")
        self.assertIn("rejected the call", self.text(result))

    def test_a_tool_that_ran_and_failed_is_told_apart_from_one_that_did_not_run(self):
        # `isError: true` on a SUCCESSFUL result is the MCP convention for a tool that
        # ran and failed, and it is the case this whole record exists for: a 403 from
        # GitHub arrives inside a 200, in a well-formed result. Read as transport
        # success it would be audited as a PR that was opened.
        ran_and_failed = sse({"content": [{"type": "text", "text": "403"}],
                              "isError": True})
        self.assertEqual(self.parse(ran_and_failed)[1], "tool-error")

    def test_only_a_literal_true_claims_failure(self):
        # Absent and false both mean the tool is not claiming failure, and a truthy
        # value that is neither is a server being loose with the protocol rather than
        # reporting an error. Reading those as failures would file successful calls
        # under a status an operator uses to look for trouble.
        for flag in (None, False, 0, "", "false"):
            with self.subTest(flag=flag):
                body = {"content": []} if flag is None else {"content": [],
                                                             "isError": flag}
                self.assertEqual(self.parse(sse(body))[1], "ok")

    def test_valid_json_that_is_not_an_object_is_an_error_not_a_crash(self):
        # `"error" in message` and `message.get(...)` assume a dict. A bare string, a
        # list, null or a number are all valid JSON and all raised TypeError or
        # AttributeError straight out of `_run` — past the outcome record.
        for raw in ('"error"', '["error"]', "[1]", '"ok"', "null", "7",
                    'data: "ok"\n\n', "data: []\n\n"):
            with self.subTest(raw=raw):
                with self.assertRaises(self.execute.discovery.DiscoveryError) as caught:
                    self.parse(raw)
                self.assertIn("expected a JSON object", str(caught.exception))

    def test_a_reply_that_is_not_one_is_an_error_rather_than_an_empty_result(self):
        # An empty result would read to the agent as a tool that succeeded and said
        # nothing, which is the one thing a transport failure must not look like.
        for raw in ("", "not json at all", '{"jsonrpc":"2.0","id":1}'):
            with self.subTest(raw=raw), \
                 self.assertRaises(self.execute.discovery.DiscoveryError):
                self.parse(raw)

    def test_an_unreachable_server_is_reported_as_a_failed_call(self):
        def boom(entry, message, deadline=None):
            raise self.execute.discovery.DiscoveryError("unreachable: refused")

        self.execute.discovery.post = boom
        self.answer = {"decision": "allow", "reason": "ok"}
        result = self.execute.call("mcp-github__get_issue", {}, None)
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("could not call", self.text(result))

    def test_a_call_gets_the_longer_timeout_not_the_discovery_one(self):
        # Enumeration waits for a sibling answering from memory; a call crosses the
        # internet through a proxy that may be holding it for a human. One deadline
        # for the whole call, started as the dial starts.
        self.answer = {"decision": "allow", "reason": "ok"}
        self.execute.call("mcp-github__get_issue", {}, None)
        deadline = self.called[0]["deadline"]
        self.assertIsInstance(deadline, self.execute.discovery.Deadline)
        self.assertEqual(deadline.budget, self.execute.CALL_TIMEOUT)
        self.assertGreater(deadline.remaining(), self.execute.CALL_TIMEOUT - 5)
        self.assertGreater(self.execute.CALL_TIMEOUT,
                           self.execute.discovery.TIMEOUT)


class OutcomeRecordTests(ExecutionTestCase):
    """WHICH rows get written, and from which paths.

    The sink's own behaviour is in tests/test_tool_outcomes.py; this is about
    completeness. The property is that **a call which performed, or consumed the
    authority to perform, a side effect always produces exactly one outcome row** —
    because the gap this closes is an approval a human granted ending in silence. A
    claim that MAY have consumed it — delivered, and never usably answered — produces
    one saying so, since the gateway cannot tell which it was.

    Recorded through a stub rather than a file: what is under test is the set of rows,
    and reading them back off disk would only add a parser between the assertion and
    the thing it asserts."""

    def setUp(self):
        super().setUp()
        self.rows: list[dict] = []

        def record(status, server, tool, reason=None, resume_token=None, client=None,
                   wire=None, duration=None, call_token=None, disposition=None):
            # `disposition` only where a line has one, a call run before its card.
            self.rows.append({"status": status, "server": server, "tool": tool,
                              "reason": reason, "resume_token": resume_token,
                              "client": client, "wire": wire,
                              "duration": duration, "call_token": call_token,
                              **({"disposition": disposition} if disposition else {})})

        # `outcomes` is imported by plain name and therefore shared, as `discovery` is.
        self.addCleanup(setattr, self.execute.outcomes, "record",
                        self.execute.outcomes.record)
        self.execute.outcomes.record = record
        self._stub_post = self.execute.discovery.post

    def allow(self, name="mcp-github__get_issue", args=None):
        self.answer = {"decision": "allow", "reason": "ok"}
        return self.execute.call(name, args or {}, "172.30.0.5")

    def granted(self, **over):
        self.answer = {"ok": True, "status": "allowed", "approval_id": DECOY_ID,
                       "server": "mcp-github",
                       "tool": "create_pr", "args_json": '{"title":"approved"}', **over}
        return self.execute.call(self.execute.surface.RESUME_TOOL,
                                 {"resume_token": TOKEN}, "172.30.0.5")

    def test_an_allowed_call_that_worked_is_one_ok_row(self):
        self.allow()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "ok")
        self.assertEqual((self.rows[0]["server"], self.rows[0]["tool"]),
                         ("mcp-github", "get_issue"))
        self.assertEqual(self.rows[0]["client"], "172.30.0.5")

    def test_an_allowed_call_carries_no_approval_and_that_is_the_signal(self):
        # Its ABSENCE is what distinguishes a call policy allowed outright from one a
        # human answered. Those are the rows that grow with every tool an operator
        # enables, and they are the unaudited-intake half of the response side.
        self.allow()
        self.assertIsNone(self.rows[0]["resume_token"])

    def test_an_allowed_call_records_no_call_token_without_one(self):
        # A rule allow: the control plane hands back no call token, and none is made up.
        self.allow()
        self.assertIsNone(self.rows[0]["call_token"])

    def test_a_pinned_allow_records_its_call_token_and_never_shows_it(self):
        # The handle the control plane maps back to the pin's card. The answer also
        # carries a decoy id, which must reach neither the record nor the agent: only
        # the token the control plane minted names the card.
        self.answer = {"decision": "allow", "reason": "ok", "call_token": CALL_TOKEN,
                       "approval_id": DECOY_ID}
        result = self.execute.call("mcp-github__get_issue", {}, "172.30.0.5")
        self.assertEqual([(r["call_token"], r["resume_token"]) for r in self.rows],
                         [(CALL_TOKEN, None)])
        self.assertNotIn(DECOY_ID, json.dumps(self.rows, default=str))
        self.assertNotIn(CALL_TOKEN, json.dumps(self.unwrap(result)))
        self.assertNotIn(DECOY_ID, json.dumps(self.unwrap(result)))

    def test_a_malformed_call_token_is_recorded_as_none(self):
        for token in ("C" * 32, "c" * 31, "c" * 33, "../" + "c" * 29, 12, None,
                      ["c" * 32]):
            with self.subTest(token=token):
                self.rows.clear()
                self.answer = {"decision": "allow", "reason": "ok", "call_token": token}
                self.execute.call("mcp-github__get_issue", {}, "172.30.0.5")
                self.assertEqual(len(self.rows), 1)
                self.assertIsNone(self.rows[0]["call_token"])

    def test_a_resumed_call_never_records_a_call_token(self):
        # A claim's answer that carried one anyway names nothing: a resumed call is
        # filed under its ask's resume token alone.
        self.granted(call_token=CALL_TOKEN)
        self.assertEqual([(r["call_token"], r["resume_token"]) for r in self.rows],
                         [(None, TOKEN)])

    def test_a_resumed_call_is_filed_under_the_approval_it_spent(self):
        # The join. The control plane already wrote three rows carrying this id; this
        # is the fourth, and the only one that says what came of it.
        self.granted()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["resume_token"], TOKEN)
        self.assertEqual(self.rows[0]["status"], "ok")

    def test_the_outcome_is_filed_under_what_the_human_approved(self):
        # Not under anything the agent named. The pair comes back from the CLAIM, so a
        # record cannot be steered by the resumption's payload any more than the call
        # itself can.
        self.granted(server="mcp-other", tool="merge")
        self.assertEqual((self.rows[0]["server"], self.rows[0]["tool"]),
                         ("mcp-other", "merge"))

    def test_a_tool_that_ran_and_failed_is_recorded_with_the_servers_own_words(self):
        # THE CASE THIS EXISTS FOR, in one test. An approved `create_pull_request` was
        # claimed, audited as a grant released, and then refused by GitHub with a 403 —
        # and the trail said a human approved a PR being opened. The reason line is the
        # sentence that was missing.
        self.reply = sse({"content": [{"type": "text", "text":
                                       "Resource not accessible by personal access "
                                       "token"}],
                          "isError": True})
        self.granted()
        self.assertEqual(self.rows[0]["status"], "tool-error")
        self.assertEqual(self.rows[0]["resume_token"], TOKEN)
        self.assertIn("not accessible", self.rows[0]["reason"])

    def test_a_rejected_request_is_recorded_as_a_call_that_never_ran(self):
        self.reply = json.dumps({"jsonrpc": "2.0", "id": 1,
                                 "error": {"code": -32602, "message": "bad params"}})
        self.allow()
        self.assertEqual(self.rows[0]["status"], "rpc-error")

    def test_a_server_that_notifies_before_answering_is_recorded_as_ran(self):
        # Q4's symptom. The call ran and the server answered; a progress notification
        # ahead of the answer made it a `transport-error` with "no result".
        self.reply = ('data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}\n\n'
                      + sse({"content": [{"type": "text", "text": "the issue"}]}))
        result = self.allow()
        self.assertFalse(self.unwrap(result).get("isError"))
        self.assertEqual([r["status"] for r in self.rows], ["ok"])

    def test_a_successful_call_records_no_reason(self):
        # The reason line is for failures. On success it would be the reply's first
        # text block, which is CONTENT — a different record, with a different argument
        # about where it may be stored.
        self.allow()
        self.assertIsNone(self.rows[0]["reason"])

    def test_an_unreachable_server_and_a_timeout_are_not_the_same_row(self):
        # Both are "no answer", and only one of them may have LANDED upstream. For an
        # approved write that is the difference between "it did not happen" and "it
        # might have" — and the grant is spent either way, so the record is the only
        # place that distinction can live.
        for kind, expected in (("transport-error", "transport-error"),
                               ("timeout", "timeout"),
                               ("too-large", "too-large")):
            with self.subTest(kind=kind):
                self.rows.clear()

                def boom(entry, message, deadline=None, _k=kind):
                    raise self.execute.discovery.DiscoveryError("no answer", kind=_k)

                self.execute.discovery.post = boom
                self.granted()
                self.assertEqual(self.rows[0]["status"], expected)
                self.assertEqual(self.rows[0]["resume_token"], TOKEN)

    def test_a_grant_spent_on_a_server_that_left_the_roster_is_not_silent(self):
        # The claim succeeded, so the approval is gone, and nothing was dialled. A row
        # that only covered calls which reached the wire would miss exactly the case
        # where a human's approval bought nothing.
        self.execute.surface.publish([], [])
        self.granted()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertEqual(self.rows[0]["resume_token"], TOKEN)
        self.assertEqual(self.called, [])

    def test_a_grant_answered_with_a_non_object_reply_is_not_silent(self):
        # The gap S8 named: the call was claimed (the control plane audited the
        # claim), the server ran it and answered `"error"` or `[]`, and the gateway
        # raised past `recorded` — a FastAPI 500 to the agent and no row anywhere.
        for reply in ('"error"', "[]", "null"):
            with self.subTest(reply=reply):
                self.rows.clear()
                self.reply = reply
                self.granted()
                self.assertEqual(len(self.rows), 1)
                self.assertEqual(self.rows[0]["status"], "transport-error")
                self.assertEqual(self.rows[0]["resume_token"], TOKEN)
                self.assertIn("expected a JSON object", self.rows[0]["reason"])

    def test_an_exception_the_gateway_did_not_foresee_still_leaves_a_row(self):
        # The class, not the instance: whatever the next unforeseen shape is, a call
        # that was dispatched must end in a row. Only the dial is stubbed to raise;
        # the request has, by then, been sent.
        def boom(*_a, **_k):
            raise TypeError("something new")
        self.execute.discovery.post = boom
        result = self.granted()
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertIn("TypeError: something new", self.rows[0]["reason"])

    def test_a_server_surface_does_not_hold_is_refused_naming_both_causes(self):
        # Off the roster, or on it with an entry the reconcile round could not read
        # and so did not publish: the gateway cannot tell the two apart here, and the
        # control plane may still have the server enabled, so neither is claimed alone.
        self.execute.surface.publish([], [])
        result = self.allow()
        self.assertEqual(self.called, [])
        self.assertIn("is not on the gateway's current roster, or its roster entry "
                      "could not be read", self.text(result))
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertEqual(self.rows[0]["reason"],
                         "mcp-github is not on the gateway's current roster or its "
                         "roster entry could not be read")

    def test_a_token_that_cannot_be_sent_names_its_file_and_dials_nothing(self):
        # On main the token read fine and http.client raised while sending it, which
        # reached the catch-all above as "gateway failed handling the reply".
        import tempfile
        roster = [{**ROSTER[0], "auth": {"type": "header", "header": "Authorization",
                                         "template": "Bearer {secret}"}}]
        self.execute.surface.publish(roster, [RESULT])
        self.execute.discovery.post = self._real_post
        opened = []
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                json.dump({"token": "tok\nX-Injected: 1"}, handle)
            with mock.patch.object(self.execute.discovery, "SECRETS_DIR", secrets), \
                    mock.patch.object(self.execute.discovery._OPENER, "open",
                                      lambda *a, **k: opened.append(a)), \
                    mock.patch("socket.getaddrinfo",
                               lambda host, port, *_a, **_k:
                               [(2, 1, 6, "", ("172.28.0.11", port))]):
                result = self.allow()
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(opened, [])
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertIn(f"{secrets}/mcp-github.json", self.rows[0]["reason"])
        self.assertNotIn("failed handling the reply", self.rows[0]["reason"])

    def test_a_template_that_cannot_be_sent_leaks_no_secret_and_dials_nothing(self):
        # http.client's refusal of a header value with a line break quotes the value,
        # and through the catch-all above it reached the agent and the audit reason.
        import tempfile
        secret = "ghp_" + "S" * 36
        roster = [{**ROSTER[0], "auth": {"type": "header", "header": "Authorization",
                                         "template": "Bearer\n{secret}"}}]
        self.execute.surface.publish(roster, [RESULT])
        self.execute.discovery.post = self._real_post
        opened = []
        with tempfile.TemporaryDirectory() as secrets:
            with open(f"{secrets}/mcp-github.json", "w", encoding="utf-8") as handle:
                json.dump({"token": secret}, handle)
            with mock.patch.object(self.execute.discovery, "SECRETS_DIR", secrets), \
                    mock.patch.object(self.execute.discovery._OPENER, "open",
                                      lambda *a, **k: opened.append(a)), \
                    mock.patch("socket.getaddrinfo",
                               lambda host, port, *_a, **_k:
                               [(2, 1, 6, "", ("172.28.0.11", port))]):
                result = self.allow()
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(opened, [])
        self.assertEqual(len(self.rows), 1)
        self.assertNotIn(secret, self.rows[0]["reason"])
        self.assertNotIn(secret, json.dumps(self.unwrap(result)))
        self.assertIn("cannot be sent", self.rows[0]["reason"])

    def test_a_name_with_two_mcp_net_answers_is_recorded_as_never_sent(self):
        # A same-named service in another project on mcp-net: the real `post` refuses
        # it before any secret is read, and the record says nothing reached a server.
        self.execute.discovery.post = self._real_post
        opened = []
        with mock.patch.object(self.execute.discovery, "read_secret",
                               mock.Mock(return_value="the-token")) as read_secret, \
                mock.patch.object(self.execute.discovery._OPENER, "open",
                                  lambda *a, **k: opened.append(a)), \
                mock.patch("socket.getaddrinfo",
                           lambda host, port, *_a, **_k:
                           [(2, 1, 6, "", ("172.28.0.11", port)),
                            (2, 1, 6, "", ("172.28.0.4", port))]):
            result = self.allow()
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(opened, [])
        read_secret.assert_not_called()
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertIn("172.28.0.4, 172.28.0.11", self.rows[0]["reason"])
        self.assertIn("172.28.0.4, 172.28.0.11", self.text(result))

    def test_a_grant_spent_on_unparseable_arguments_is_not_silent_either(self):
        # The third path where a claim succeeds and no call happens. Rare — the control
        # plane stores the canonical form it serialized itself, so only a depth this
        # thread's parse refuses (the next test) reaches it in earnest — which is
        # precisely why it must not be the one case that goes unrecorded.
        self.granted(args_json="{not json")
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["resume_token"], TOKEN)
        self.assertEqual(self.called, [])

    def test_a_grant_spent_on_arguments_too_deep_to_parse_is_not_silent(self):
        # RecursionError is a RuntimeError, not a ValueError. Raised by a stand-in on
        # a marker only, so the proof does not depend on the interpreter's depth.
        with mock.patch.object(self.execute.json, "loads",
                               _recursing_on('"too-deep"', json.loads)):
            result = self.granted(args_json='"too-deep"')
        self.assertTrue(result["isError"])
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertEqual(self.rows[0]["resume_token"], TOKEN)
        self.assertEqual(self.called, [])

    def test_a_call_too_deep_to_encode_is_recorded_as_never_sent(self):
        # On main the encode raised inside `post`, outside its catches, and reached
        # `_run`'s catch-all: "gateway failed handling the reply", a call that may have
        # run, for one that was never sent. The stand-in refuses the upstream message
        # alone, through the real `post`, so the proof does not depend on the
        # interpreter's depth.
        marker = {"too-deep": True}
        for label, run, token in (
                ("granted", lambda: self.granted(args_json='{"too-deep":true}'), TOKEN),
                ("allowed", lambda: self.allow(args=marker), None)):
            with self.subTest(case=label):
                self.rows.clear()
                self.execute.discovery.post = self._real_post
                opened, resolved = [], []

                def getaddrinfo(host, port, *_a, **_k):
                    resolved.append(host)
                    return [(2, 1, 6, "", ("172.28.0.11", port))]

                with mock.patch.object(self.execute.discovery.json, "dumps",
                                       _refusing_arguments(marker, json.dumps)), \
                        mock.patch.object(self.execute.discovery._OPENER, "open",
                                          lambda *a, **k: opened.append(a)), \
                        mock.patch("socket.getaddrinfo", getaddrinfo):
                    result = run()
                self.assertTrue(self.unwrap(result)["isError"])
                self.assertIn("so it was never sent", self.text(result))
                self.assertEqual((resolved, opened), ([], []))
                self.assertEqual(len(self.rows), 1)
                row = self.rows[0]
                self.assertEqual(row["status"], "transport-error")
                self.assertEqual(row["resume_token"], token)
                self.assertIn("so it was never sent", row["reason"])
                self.assertNotIn("failed handling the reply", row["reason"])

    def test_a_claim_that_may_have_spent_the_grant_is_not_silent(self):
        # S22. The control plane writes the claim before it answers, so a lost answer
        # can be a spent grant with nothing run — the one way an approval could still
        # end with no outcome at all.
        def lost(path, payload):
            raise self.execute.Unanswered("TimeoutError: timed out")

        for label, arrange in (
                ("lost answer", lambda: setattr(self.execute, "_ask_control", lost)),
                ("no verdict", lambda: setattr(self, "answer", {"detail": "boom"}))):
            with self.subTest(case=label):
                self.rows.clear()
                arrange()
                self.execute.call(self.execute.surface.RESUME_TOOL,
                                  {"resume_token": TOKEN}, "172.30.0.5")
                self.assertEqual(len(self.rows), 1)
                row = self.rows[0]
                self.assertEqual(row["status"], "transport-error")
                self.assertEqual(row["resume_token"], TOKEN)
                self.assertEqual(row["client"], "172.30.0.5")
                self.assertIn("no call was made for it", row["reason"])
                self.assertIn("may be spent", row["reason"])
                self.assertEqual(self.called, [])

    def test_nothing_that_did_not_run_is_recorded(self):
        # The other half of completeness, and the one that would make the log lie in
        # the more alarming direction: a deny, an ask, an unresolvable name and a
        # control plane that could not be reached all leave no side effect and no
        # authority spent, so an outcome row for any of them would report a call that
        # never existed.
        cases = {
            "deny": lambda: self._with_answer(
                {"decision": "deny", "reason": "no rule"},
                "mcp-github__delete_repo"),
            "ask": lambda: self._with_answer(
                {"decision": "ask", "reason": "ask", "resume_token": TOKEN},
                "mcp-github__create_pr"),
            "unknown name": lambda: self.execute.call("nonsense", {}, None),
            "still pending": lambda: self._with_answer(
                {"ok": False, "status": "pending", "terminal": False},
                self.execute.surface.RESUME_TOOL, {"resume_token": TOKEN}),
            "denied by a human": lambda: self._with_answer(
                {"ok": False, "status": "denied", "terminal": True},
                self.execute.surface.RESUME_TOOL, {"resume_token": TOKEN}),
            "claim never delivered": self._undelivered_claim,
        }
        for label, run in cases.items():
            with self.subTest(case=label):
                self.rows.clear()
                run()
                self.assertEqual(self.rows, [])

    def _fresh(self) -> None:
        """Back to the state ``setUp`` left, for the next subtest."""
        self.rows.clear()
        self.reply = sse({"content": [{"type": "text", "text": "the issue"}]})
        self.execute.discovery.post = self._stub_post
        self.execute.surface.publish(ROSTER, [RESULT])

    def _returns(self) -> dict:
        """One run of each way ``_run`` can return, by name, each returning the result
        the agent got."""
        def dial_fails(kind):
            def boom(entry, message, deadline=None):
                raise self.execute.discovery.DiscoveryError("no answer", kind=kind)

            def run():
                self.execute.discovery.post = boom
                return self.allow()
            return run

        def unforeseen():
            def boom(*_a, **_k):
                raise TypeError("something new")
            self.execute.discovery.post = boom
            return self.allow()

        def replying(text):
            def run():
                self.reply = text
                return self.allow()
            return run

        def off_the_roster():
            self.execute.surface.publish([], [])
            return self.granted()

        return {
            "ok": self.allow,
            "tool-error": replying(sse({"content": [{"type": "text", "text": "403"}],
                                        "isError": True})),
            "rpc-error": replying(json.dumps({"jsonrpc": "2.0", "id": 1, "error": {
                "code": -32602, "message": "bad params"}})),
            "unreachable": dial_fails("transport-error"),
            "timeout": dial_fails("timeout"),
            "not an object": replying("[]"),
            "unforeseen": unforeseen,
            "off the roster": off_the_roster,
        }

    def test_every_return_records_the_result_it_returned(self):
        # The facts and the body describe what entered the agent's context, so they
        # are of the very object handed back, on the path that dialled nothing too:
        # a refusal's text is what the agent read.
        for label, run in self._returns().items():
            with self.subTest(path=label):
                self._fresh()
                returned = run()
                self.assertEqual(len(self.rows), 1)
                self.assertIsInstance(returned, self.execute.protocol.EncodedResult)
                self.assertIs(self.rows[0]["wire"], returned.wire)
                self.assertEqual(json.loads(returned.wire), returned.result)

    def test_duration_is_null_only_where_nothing_was_dialled(self):
        for label, run in self._returns().items():
            with self.subTest(path=label):
                self._fresh()
                run()
                duration = self.rows[0]["duration"]
                if label == "off the roster":
                    self.assertIsNone(duration)
                else:
                    self.assertIsInstance(duration, float)
                    self.assertGreaterEqual(duration, 0.0)

    def test_the_duration_is_the_dials(self):
        # The monotonic clock around the dial and its parse.
        def slow(entry, message, deadline=None):
            time.sleep(0.05)
            return read(self.execute.discovery, self.reply)
        self.execute.discovery.post = slow
        self.allow()
        self.assertGreaterEqual(self.rows[0]["duration"], 0.05)

    def test_lines_written_outside_run_carry_no_result_and_no_duration(self):
        # `_unsettled` and the unparseable-arguments branch: neither returns anything
        # `_run` produced, and neither dialled.
        def lost(path, payload):
            raise self.execute.Unanswered("TimeoutError: timed out")

        def unsettled():
            real, self.execute._ask_control = self.execute._ask_control, lost
            try:
                self.execute.call(self.execute.surface.RESUME_TOOL,
                                  {"resume_token": TOKEN}, "172.30.0.5")
            finally:
                self.execute._ask_control = real

        cases = {"unsettled": unsettled,
                 "unparseable arguments": lambda: self.granted(args_json="{not json")}
        for label, run in cases.items():
            with self.subTest(case=label):
                self._fresh()
                run()
                self.assertEqual(len(self.rows), 1)
                self.assertIsNone(self.rows[0]["wire"])
                self.assertIsNone(self.rows[0]["duration"])

    #: Results `protocol.encode` refuses, as a server's raw reply text so each passes
    #: through `discovery.read_reply`'s real parse, and the reason's words for
    #: each. `1e999` is strictly valid JSON that `json.loads` reads as an infinity.
    NON_FINITE = "it held NaN or an infinity"
    SURROGATE = "it held a lone surrogate"
    UNSENDABLE = (
        ("NaN", '{"content": [{"type": "text", "text": "n"}], "n": NaN}', NON_FINITE),
        ("Infinity", '{"content": [], "n": Infinity}', NON_FINITE),
        ("-Infinity", '{"content": [], "n": -Infinity}', NON_FINITE),
        ("1e999", '{"content": [], "n": 1e999}', NON_FINITE),
        ("lone high surrogate", '{"content": [{"type": "text", "text": "a\\ud800b"}]}',
         SURROGATE),
        ("lone low surrogate", '{"content": [{"type": "text", "text": "\\udc00"}]}',
         SURROGATE),
        ("surrogate in a key", '{"content": [], "\\ud800": 1}', SURROGATE),
    )

    def _reply(self, result_text: str) -> str:
        return f'data: {{"jsonrpc": "2.0", "id": 1, "result": {result_text}}}\n\n'

    def _assert_substituted(self, returned, why: str, server_status: str) -> None:
        self.assertEqual(len(self.rows), 1)
        row = self.rows[0]
        self.assertIsInstance(returned, self.execute.protocol.EncodedResult)
        self.assertEqual(row["status"], "transport-error")
        self.assertIn(why, row["reason"])
        self.assertIn("ran on the server", row["reason"])
        self.assertIn(f"its {server_status} result", row["reason"])
        self.assertIs(row["wire"], returned.wire)
        body = returned.result
        self.assertTrue(body["isError"])
        self.assertIn("ran on the server", self.text(returned))
        self.assertIn(why, self.text(returned))
        self.assertEqual(self.execute.protocol.encode(body), returned.wire)

    def test_a_result_the_reply_cannot_carry_is_replaced_and_recorded_so(self):
        # The defect: `ok` was recorded, then `app.py`'s encode raised and the agent got
        # a 500. Now the agent gets a result saying the call ran, and the row is that.
        for label, result_text, why in self.UNSENDABLE:
            for path, run in (("allow", self.allow), ("resume", self.granted)):
                with self.subTest(case=label, path=path):
                    self._fresh()
                    self.reply = self._reply(result_text)
                    self._assert_substituted(run(), why, "ok")
                    # An ok reply's text is content, so it stays off the row.
                    self.assertNotIn("The server said", self.rows[0]["reason"])

    def test_a_tool_error_the_reply_cannot_carry_is_replaced_the_same_way(self):
        self.reply = self._reply('{"content": [], "isError": true, "n": NaN}')
        self._assert_substituted(self.allow(), self.NON_FINITE, "tool-error")

    def test_an_unencodable_tool_errors_text_is_kept_on_its_row(self):
        # The text may be the very thing that failed to encode. The row takes it as it
        # is, since `outcomes.record` escapes it; the agent's substitute never quotes it.
        self.reply = self._reply(
            '{"content": [{"type": "text", "text": "denied \\ud800"}], "isError": true}')
        returned = self.allow()
        self._assert_substituted(returned, self.SURROGATE, "tool-error")
        reason = self.rows[0]["reason"]
        self.assertTrue(reason.endswith("The server said: denied \ud800"), ascii(reason))
        self.assertNotIn("denied", self.text(returned))

    def test_a_tool_error_unencodable_elsewhere_keeps_its_text_on_its_row(self):
        self.reply = self._reply(
            f'{{"content": [{{"type": "text", "text": "{self.SAID}"}}], '
            f'"isError": true, "n": NaN}}')
        for path, run, token in (("allow", self.allow, None),
                                 ("resume", self.granted, TOKEN)):
            with self.subTest(path=path):
                self.rows.clear()
                returned = run()
                self._assert_substituted(returned, self.NON_FINITE, "tool-error")
                reason = self.rows[0]["reason"]
                self.assertTrue(reason.endswith(f"The server said: {self.SAID}"), reason)
                self.assertEqual(self.rows[0]["resume_token"], token)
                self.assertNotIn(self.SAID, self.text(returned))

    def test_an_unencodable_tool_errors_empty_text_adds_nothing_to_its_reason(self):
        self.reply = self._reply(
            '{"content": [{"type": "text", "text": ""}], "isError": true, "n": NaN}')
        self._assert_substituted(self.allow(), self.NON_FINITE, "tool-error")
        self.assertNotIn("The server said", self.rows[0]["reason"])

    def test_an_rpc_error_quoting_an_unsendable_string_is_replaced_without_ran(self):
        # The rejection's text quotes the server's string error, so it can fail to
        # encode too; the call never ran, and the substitute must not say it did.
        self.reply = '{"jsonrpc": "2.0", "id": 1, "error": "x\\ud800"}'
        returned = self.allow()
        self.assertEqual(len(self.rows), 1)
        row = self.rows[0]
        self.assertEqual(row["status"], "transport-error")
        self.assertIn("the rpc-error result", row["reason"])
        self.assertIn(self.SURROGATE, row["reason"])
        self.assertTrue(row["reason"].endswith(
            "The server said: the server rejected the call: x\ud800"),
            ascii(row["reason"]))
        self.assertNotIn("ran on the server", row["reason"])
        self.assertNotIn("ran on the server", self.text(returned))
        self.assertNotIn("rejected", self.text(returned))
        self.assertIsInstance(returned, self.execute.protocol.EncodedResult)
        self.assertIs(row["wire"], returned.wire)
        self.assertEqual(self.execute.protocol.encode(returned.result), returned.wire)

    def test_a_long_rejection_is_cut_before_the_agent_gets_it(self):
        self.reply = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {
            "code": -32603, "message": "\x7f" * 70_000}})
        fixed = "the server rejected the call: "
        said = self.text(self.allow())
        self.assertEqual(
            said, fixed + ("{'code': -32603, 'message': '" + "\\x7f" * 70_000)[:65536])
        self.assertEqual([row["status"] for row in self.rows], ["rpc-error"])

    def test_a_rejection_is_bounded_before_it_is_formatted(self):
        # The marker comes from the bounded walk. Formatting the whole error and cutting
        # the text would show the nesting instead, and cost about 1 GiB at the reply cap.
        self.reply = json.dumps({"jsonrpc": "2.0", "id": 1,
                                 "error": {"data": json.loads("[" * 30 + "]" * 30)}})
        self.assertIn("(nested too deeply to show)", self.text(self.allow()))

    def test_an_ordinary_rejection_is_quoted_whole(self):
        error = {"code": -32602, "message": "bad field; " * 400, "data": [1, None, 2.5]}
        self.reply = json.dumps({"jsonrpc": "2.0", "id": 1, "error": error})
        self.assertEqual(self.text(self.allow()), f"the server rejected the call: {error}")

    def test_any_other_encode_failure_is_replaced_and_never_raises(self):
        # Escaping `recorded`, it would skip the record and leave a 500 with no row.
        real_encode = self.execute.protocol.encode
        self.reply = self._reply('{"content": [{"type": "text", "text": "boom"}]}')

        def refusing_boom(value):
            if isinstance(value, dict) and value.get("content") == [
                    {"type": "text", "text": "boom"}]:
                raise RecursionError("too deep")
            return real_encode(value)

        with mock.patch.object(self.execute.protocol, "encode", refusing_boom):
            returned = self.allow()
        self._assert_substituted(returned, "the gateway failed while encoding it", "ok")
        self.assertNotIn("too deep", self.rows[0]["reason"])

    def test_a_result_the_reply_can_carry_is_left_alone(self):
        # No over-refusal: non-ASCII and a valid surrogate PAIR are ordinary text.
        self.reply = self._reply(
            '{"content": [{"type": "text", "text": "r\\u00e4k \\ud83d\\ude00"}]}')
        returned = self.allow()
        self.assertEqual(self.rows[0]["status"], "ok")
        self.assertIsInstance(returned, self.execute.protocol.EncodedResult)
        self.assertEqual(returned.result, {"content": [{"type": "text",
                                                        "text": "räk \U0001f600"}]})
        self.assertIs(self.rows[0]["wire"], returned.wire)

    def test_a_servers_own_result_type_is_neither_recorded_nor_returned(self):
        # `agent_modern.py` writes the gateway's, so a kept one would be a second.
        for path, run in (("allow", self.allow), ("resume", self.granted)):
            for kind in ("complete", "input_required", 5):
                with self.subTest(path=path, kind=kind):
                    self._fresh()
                    self.reply = sse({"resultType": kind, "content": []})
                    returned = run()
                    self.assertEqual(returned.result, {"content": []})
                    self.assertEqual(self.rows[0]["wire"], b'{"content":[]}')
                    self.assertIs(self.rows[0]["wire"], returned.wire)

    def test_allow_and_resume_encode_once_and_reuse_the_bytes(self):
        real_encode = self.execute.protocol.encode
        for label, run in (("allow", self.allow), ("resume", self.granted)):
            with self.subTest(path=label):
                self._fresh()
                calls = 0

                def counting(value):
                    nonlocal calls
                    calls += 1
                    return real_encode(value)

                with mock.patch.object(self.execute.protocol, "encode", counting):
                    returned = run()
                self.assertEqual(calls, 1)
                self.assertIsInstance(returned, self.execute.protocol.EncodedResult)
                self.assertIs(self.rows[0]["wire"], returned.wire)

    #: Content values a server can send that are not a list: every other JSON type.
    NOT_A_LIST = (("integer", 5), ("float", 1.5), ("true", True), ("false", False),
                  ("null", None), ("string", "x"),
                  ("object", {"type": "text", "text": "x"}))
    #: List entries that are not content blocks, each put BEFORE a text block.
    NOT_A_BLOCK = (("number", 5), ("string", "x"), ("null", None), ("list", []))
    SAID = "Resource not accessible"

    def _misshapen_cases(self, content):
        """Each server status, on each path, with ``content`` as the result's."""
        for status, flag in (("tool-error", {"isError": True}), ("ok", {})):
            for path, run in (("allow", self.allow), ("resume", self.granted)):
                self._fresh()
                self.reply = sse({"content": content, **flag})
                yield status, path, run

    def test_content_that_is_not_a_list_is_replaced_and_recorded_so(self):
        # The defect: a tool-error's `_first_text` iterated an integer, raised out of
        # `_run`, and left a 500 with no row. Now one row saying the call ran, and a
        # result the agent's client can take.
        for label, content in self.NOT_A_LIST:
            for status, path, run in self._misshapen_cases(content):
                with self.subTest(content=label, status=status, path=path):
                    self._assert_substituted(run(), self.execute.MISSHAPEN, status)
                    self.assertEqual(self.rows[0]["resume_token"],
                                     TOKEN if path == "resume" else None)
                    self.assertNotIn("The server said", self.rows[0]["reason"])

    def test_a_block_that_is_not_an_object_is_replaced_keeping_a_tool_errors_text(self):
        # The non-block comes first, so `_first_text` must step over it to the text.
        # A tool-error's text is its reason and stays on the row; an ok reply's is
        # content and stays off it.
        for label, block in self.NOT_A_BLOCK:
            content = [block, {"type": "text", "text": self.SAID}]
            for status, path, run in self._misshapen_cases(content):
                with self.subTest(block=label, status=status, path=path):
                    self._assert_substituted(run(), self.execute.MISSHAPEN, status)
                    reason = self.rows[0]["reason"]
                    if status == "tool-error":
                        self.assertTrue(reason.endswith(
                            f"The server said: {self.SAID}"), reason)
                    else:
                        self.assertNotIn(self.SAID, reason)
                        self.assertNotIn("The server said", reason)

    def test_a_misshapen_tool_errors_empty_text_adds_nothing_to_its_reason(self):
        # An empty first text says nothing, so the reason ends at the gateway's own
        # sentence rather than at "The server said: ".
        for status, path, run in self._misshapen_cases([5, {"type": "text",
                                                             "text": ""}]):
            if status != "tool-error":
                continue
            with self.subTest(path=path):
                self._assert_substituted(run(), self.execute.MISSHAPEN, status)
                self.assertTrue(self.rows[0]["reason"].endswith(self.execute.MISSHAPEN),
                                self.rows[0]["reason"])

    def test_a_block_whose_text_is_not_a_string_is_passed_on(self):
        # A list of objects is the line: a block's own fields are not checked, and the
        # reason is the first block that does carry text.
        for label, block in (("image", {"type": "image"}), ("text 5", {"text": 5})):
            with self.subTest(block=label):
                self._fresh()
                result = {"content": [block, {"type": "text", "text": self.SAID}],
                          "isError": True}
                self.reply = sse(result)
                self.assertEqual(self.unwrap(self.allow()), result)
                self.assertEqual([(r["status"], r["reason"]) for r in self.rows],
                                 [("tool-error", self.SAID)])

    def test_absent_content_is_passed_on(self):
        # The schema defaults it to empty, so a client takes it.
        for status, result in (("tool-error", {"isError": True}), ("ok", {})):
            with self.subTest(status=status):
                self._fresh()
                self.reply = sse(result)
                self.assertEqual(self.unwrap(self.allow()), result)
                self.assertEqual([(r["status"], r["reason"]) for r in self.rows],
                                 [(status, None)])

    def test_the_reason_is_read_safely_whatever_the_shape_check_says(self):
        # `_first_text` keeps its own guard: with the shape check out of the way it
        # still reads an integer content as no text, rather than raising.
        self.reply = sse({"content": 5, "isError": True})
        with mock.patch.object(self.execute, "_misshapen", return_value=False):
            self.allow()
        self.assertEqual([(r["status"], r["reason"]) for r in self.rows],
                         [("tool-error", None)])

    def _through_loopback(self, reply: bytes, drip: bytes = b"") -> dict:
        """One allowed call through the real ``post`` to a server on loopback that
        answers with ``reply``, then sends ``drip`` every 20 ms for up to 6 s, and the
        result the agent got."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        done = threading.Event()
        self.addCleanup(done.set)

        def serve():
            conn, _ = listener.accept()
            with conn, contextlib.suppress(OSError):
                conn.settimeout(6)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                conn.sendall(reply)
                until = time.monotonic() + 6
                while drip and time.monotonic() < until and not done.wait(0.02):
                    conn.sendall(drip)

        threading.Thread(target=serve, daemon=True).start()
        return self._through_real_post(listener.getsockname()[1])

    def _through_real_post(self, port: int) -> dict:
        """One allowed call through the real ``post`` to ``port`` on loopback, and the
        result the agent got."""
        roster = [{**ROSTER[0], "endpoint": {"port": port, "path": "/mcp"}}]
        self.execute.surface.publish(roster, [RESULT])
        self.execute.discovery.post = self._real_post
        with mock.patch.object(self.execute.discovery, "MCP_NET",
                               ipaddress.ip_network("127.0.0.0/8")), \
                mock.patch("socket.getaddrinfo",
                           lambda host, port, *_a, **_k:
                           [(2, 1, 6, "", ("127.0.0.1", port))]):
            return self.allow()

    def test_a_reply_over_the_cap_is_one_row_saying_the_request_was_sent(self):
        with mock.patch.object(self.execute.discovery, "REPLY_MAX", 1000):
            result = self._through_loopback(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Connection: close\r\n\r\n" + b" " * 1001)
        self.assertTrue(self.unwrap(result)["isError"])
        reason = ("the reply from mcp-github passed 1000 bytes and was not read "
                  "further; the request was sent and may have run")
        self.assertEqual(self.text(result),
                         f"could not call get_issue on mcp-github: {reason}")
        self.assertEqual([(row["status"], row["reason"]) for row in self.rows],
                         [("too-large", reason)])

    def _assert_timed_out(self, result):
        """One ``timeout`` row, its reason and the agent's text both carrying the
        overrun and then the advice."""
        reason = f"no complete reply from mcp-github within 0.5s{TIMEOUT_ADVICE}"
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(self.text(result),
                         f"could not call get_issue on mcp-github: {reason}")
        self.assertEqual([(row["status"], row["reason"]) for row in self.rows],
                         [("timeout", reason)])

    def test_the_timeout_advice_fits_the_outcome_rows_reason(self):
        # As a released row carries it, opening with the call: the longer of the two forms.
        text = (f"could not call create_pull_request_review on mcp-github: no complete "
                f"reply from mcp-github within {self.execute.CALL_TIMEOUT}s"
                f"{self.execute.TIMEOUT_ADVICE}")
        self.assertLessEqual(len(text), self.execute.outcomes.FIELD_MAX)

    def test_a_reply_overrunning_the_call_is_one_timeout_row(self):
        started = time.monotonic()
        with mock.patch.object(self.execute, "CALL_TIMEOUT", 0.5):
            result = self._through_loopback(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: 99999\r\n\r\n", b" ")
        self.assertLess(time.monotonic() - started, 0.5 + 1.0)
        self._assert_timed_out(result)

    def test_a_connect_timeout_is_one_row_saying_nothing_was_sent(self):
        def create_connection(*_args, **_kwargs):
            raise TimeoutError("timed out")

        never_sent = "no connection to mcp-github within 5s; nothing was sent"
        with mock.patch.object(self.execute, "CALL_TIMEOUT", 5), \
                mock.patch("socket.create_connection", create_connection):
            result = self._through_real_post(9)
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertEqual(self.text(result),
                         f"could not call get_issue on mcp-github: {never_sent}")
        self.assertEqual([(row["status"], row["reason"]) for row in self.rows],
                         [("transport-error", never_sent)])

    def test_a_server_that_accepts_and_never_answers_is_one_timeout_row(self):
        # The kernel completes the connect on a listener that never accepts, so the
        # request goes out and nothing comes back.
        silent = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        with mock.patch.object(self.execute, "CALL_TIMEOUT", 0.5):
            result = self._through_real_post(silent.getsockname()[1])
        self._assert_timed_out(result)

    def test_a_drop_after_the_call_is_read_is_one_row_saying_it_may_have_run(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def serve():
            conn, _ = listener.accept()
            with conn, contextlib.suppress(OSError):
                conn.settimeout(6)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(re.search(rb"(?i)\r\ncontent-length: *(\d+)", head).group(1))
                while len(body) < length:
                    body += conn.recv(65536)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        result = self._through_real_post(listener.getsockname()[1])
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("may have run", self.text(result))
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertIn("may have run", self.rows[0]["reason"])
        self.assertNotIn("unreachable", self.rows[0]["reason"])

    def test_a_broken_log_during_a_call_writes_a_gateway_failed_row(self):
        # Task 523: an OSError raised by `_capped_log`'s print inside `_dial`'s body
        # must escape `_dial` raw so `_run` records "gateway failed handling the reply",
        # not a dial failure.
        class BrokenStdout:
            def write(self, _text):
                raise OSError("broken stdout")

            def flush(self):
                pass

        event = b'data: {"jsonrpc":"2.0","id":1,"method":"roots/list"}\n\n'
        reply = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                 b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(event), event))
        with contextlib.redirect_stdout(BrokenStdout()):
            result = self._through_loopback(reply)
        self.assertTrue(self.unwrap(result)["isError"])
        self.assertIn("gateway failed while handling it", self.text(result))
        self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.rows[0]["status"], "transport-error")
        self.assertIn("gateway failed handling the reply (OSError: broken stdout)",
                      self.rows[0]["reason"])

    def _with_answer(self, answer, name, args=None):
        self.answer = answer
        return self.execute.call(name, args or {}, "172.30.0.5")

    def _undelivered_claim(self):
        def refused(path, payload):
            raise self.execute.discovery.DiscoveryError("connection refused")

        real, self.execute._ask_control = self.execute._ask_control, refused
        try:
            return self.execute.call(self.execute.surface.RESUME_TOOL,
                                     {"resume_token": TOKEN}, "172.30.0.5")
        finally:
            self.execute._ask_control = real


#: The result a run-first call returns in these tests, and words from it that must
#: never reach the agent before a human approves.
HELD_RESULT = {"content": [{"type": "text", "text": "From: acme"},
                           {"type": "text", "text": "Subject: widgets"}]}
HELD_WORDS = ("acme", "widgets")
#: The sandbox address every run-first call here comes from, and another one.
CLIENT = "172.30.0.5"
OTHER_CLIENT = "172.30.0.6"


class OneShotReply:
    """A reply whose body only the reader holds once read, as off a socket: a stream
    that kept its own copy would count it in what the gateway is measured to hold."""

    def __init__(self, make):
        self._make = make

    def read(self) -> bytes:
        return self._make()


class ReplyMemoryTests(ExecutionTestCase):
    """One reply at the size cap stays under 75% of the gateway's default memory limit,
    the share the default was sized by, in the costliest shapes found (NOTES.md, "What
    one tool reply costs the tool gateway in memory, by shape"): past the limit the
    gateway is killed after the call ran and before its outcome row is written.

    Measured at an eighth of the cap and multiplied, which holds since the cost is linear
    in the reply's size. tracemalloc counts Python's own allocations, so what the process
    holds besides is added as its idle size."""

    SCALE = 8
    IDLE = 47 << 20     # the gateway's idle size under docker stats (NOTES.md)
    #: How deep each chain nests: far enough that the outer array's share is small.
    DEPTH = 200

    def setUp(self):
        super().setUp()
        self.size = self.execute.discovery.REPLY_MAX // self.SCALE
        self.rows: list[str] = []
        patched = mock.patch.object(
            self.execute.outcomes, "record",
            lambda status, *_args, **_kwargs: self.rows.append(status))
        patched.start()
        self.addCleanup(patched.stop)
        self.addCleanup(self.execute.held.clear)

    def filled(self, unit: bytes, head: str, tail: bytes) -> bytes:
        """A reply of exactly ``size`` bytes whose result is ``head``, ``unit`` repeated
        with commas between, and ``tail``. Each head here holds one emoji, which has
        Python keep any text holding it at four bytes a character."""
        head = b'{"jsonrpc":"2.0","id":1,"result":' + head.encode()
        tail += b"}"
        room = self.size - len(head) - len(tail) - len(unit)
        count = room // (len(unit) + 1)
        return b"".join((head, (unit + b",") * count, unit,
                         b" " * (room - count * (len(unit) + 1)), tail))

    def peak(self, make, run_first: bool = False) -> int:
        """The most memory held from reading the reply ``make`` gives to the bytes sent
        to the agent, by a call policy allowed or one made before its card."""
        discovery, protocol = self.execute.discovery, self.execute.protocol

        def post(entry, message, deadline=None, headers=None):
            return discovery.read_reply(
                OneShotReply(make), "application/json", 1, lambda request: None)

        discovery.post = post
        self.rows.clear()
        self.execute.held.clear()
        # One answer for both questions of a call run first: the decision and the report.
        self.answer = {"decision": "run_first" if run_first else "allow", "reason": "ok",
                       "resume_token": TOKEN, "ok": True}
        tracemalloc.start()
        try:
            protocol.encode(protocol.result(
                1, self.execute.call("mcp-github__get_issue", {}, None)))
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_a_reply_at_the_cap_fits_the_default_limit_in_its_costliest_shapes(self):
        default = re.fullmatch(r"\$\{GATEWAY_MEM_LIMIT:-(\d+)m\}",
                               _scalar(_service("tool-gateway"), "mem_limit"))
        self.assertIsNotNone(default, "the default is no longer a whole number of MiB")
        limit = int(default[1]) << 20
        lists = b"[" * self.DEPTH + b"]" * self.DEPTH
        objects = b'{"":' * self.DEPTH + b"1" + b"}" * self.DEPTH
        nested = '{"content":[],"structuredContent":{"v":["\N{GRINNING FACE}",'
        array = '{"content":[],"structuredContent":["\N{GRINNING FACE}",'
        blocks = '{"content":[{"type":"text","text":"\N{GRINNING FACE}"},'
        for shape, unit, head, tail, enveloped, run_first in (
                ("chained lists", lists, nested, b"]}}", False, False),
                ("chained objects", objects, nested, b"]}}", False, False),
                # Each block is three bytes, and its placeholder in the card's view 19
                # characters (``_view``).
                ("empty blocks, run first", b"{}", blocks, b"]}", False, True),
                # A structuredContent that is no object is encoded to text and that text
                # encoded again (``_judged``), and 1e15 prints as 18 characters.
                ("floats as text", b"1e15", array, b"]}", True, False)):
            with self.subTest(shape):
                body = self.filled(unit, head, tail)
                self.assertEqual(len(body), self.size)
                del body
                marked = {"mcp-github"} if enveloped else set()
                with mock.patch.object(self.execute.discovery.sessions, "_MODERN", marked):
                    peak = self.peak(lambda u=unit, h=head, t=tail: self.filled(u, h, t),
                                     run_first)
                self.assertEqual(self.rows, ["ok"])
                self.assertEqual(self.execute.held.holds(TOKEN, None), run_first)
                self.assertLess(peak * self.SCALE + self.IDLE, limit * 0.75)


class EnvelopedCallTests(ExecutionTestCase):
    """A call to a server marked as speaking MCP revision 2026-07-28, and one to a server
    that is not, through the real ``discovery.post`` and urllib over loopback. The server
    records every request, so "sent once" and "not sent" are what it saw."""

    SCHEMA: ClassVar[dict] = {"type": "object", "properties": {
        "region": {"type": "string", "x-mcp-header": "Region"},
        "n": {"type": "integer"}}}

    def setUp(self):
        super().setUp()
        self.discovery = self.execute.discovery
        self.discovery.post = self._real_post
        self.requests: list[dict] = []
        self.status, self.members = 200, {"result": self.plain()}
        self.raw: bytes | None = None
        self.missing = 0
        self.stall = 0.0
        test = self

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                message = json.loads(raw)
                test.requests.append({"raw": raw, "message": message,
                                      "headers": list(self.headers.items())})
                body = test.raw if test.raw is not None else json.dumps(
                    {"jsonrpc": "2.0", "id": message["id"], **test.members}).encode()
                self.send_response(test.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body) + test.missing))
                self.end_headers()
                self.wfile.flush()
                time.sleep(test.stall)
                with contextlib.suppress(OSError):
                    self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        server.daemon_threads = True
        server.block_on_close = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]
        self.roster = [{**ROSTER[0], "endpoint": {"port": self.port, "path": "/mcp"},
                        "auth": {"type": "header", "header": "Authorization",
                                 "template": "Bearer {secret}"}}]
        self.publish(self.SCHEMA)
        self.rows: list[dict] = []
        self.marked = {"mcp-github"}
        for patched in (
                mock.patch.object(self.discovery.sessions, "_MODERN", self.marked),
                mock.patch.object(self.discovery, "MCP_NET",
                                  ipaddress.ip_network("127.0.0.0/8")),
                mock.patch.object(self.discovery, "read_secret",
                                  lambda _server: "the-token"),
                mock.patch.object(
                    self.execute.outcomes, "record",
                    lambda status, server, tool, reason=None, wire=None, **_more:
                    self.rows.append({"status": status, "reason": reason, "wire": wire})),
                mock.patch("socket.getaddrinfo", lambda host, port, *_a, **_k:
                           [(2, 1, 6, "", ("127.0.0.1", port))])):
            patched.start()
            self.addCleanup(patched.stop)

    @staticmethod
    def plain(**members) -> dict:
        return {"resultType": "complete", "content": [{"type": "text", "text": "hi"}],
                "isError": False, **members}

    def publish(self, schema: dict, tool: str = "get_issue") -> None:
        self.execute.surface.publish(self.roster, [{**RESULT, "tools": [
            {"name": tool, "description": "", "inputSchema": schema}]}])

    def run_call(self, arguments: object = None, tool: str = "get_issue"
                 ) -> tuple[dict, dict]:
        """The result the agent gets, and the one row written."""
        self.rows.clear()
        self.requests.clear()
        self.answer = {"decision": "allow", "reason": "ok"}
        result = self.execute.call(f"mcp-github__{tool}", arguments or {}, None)
        [row] = self.rows
        self.assertEqual(row["wire"], result.wire)
        return json.loads(result.wire), row

    def refused_unsent(self, why: str, arguments: object = None,
                       tool: str = "get_issue") -> None:
        result, row = self.run_call(arguments, tool)
        self.assertEqual(self.requests, [])
        self.assertEqual((row["status"], row["reason"]), ("transport-error", why))
        self.assertEqual(result, {"content": [
            {"type": "text", "text": f"could not call {tool} on mcp-github: {why}"}],
            "isError": True})

    def test_a_marked_server_is_called_once_with_headers_that_match_the_body(self):
        arguments = {"region": "Grüße\r\nX-Evil: 1", "n": 42}
        result, row = self.run_call(arguments)
        [request] = self.requests
        self.assertEqual(request["message"], {
            "jsonrpc": "2.0", "id": request["message"]["id"], "method": "tools/call",
            "params": {"name": "get_issue", "arguments": arguments, "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {
                    "name": "dockade-tool-gateway", "version": "0.1.0"},
                "io.modelcontextprotocol/clientCapabilities": {}}}})
        headers = [(name.lower(), value) for name, value in request["headers"]]
        self.assertEqual(sorted(name for name, _value in headers), [
            "accept", "accept-encoding", "authorization", "connection", "content-length",
            "content-type", "host", "mcp-method", "mcp-name", "mcp-param-region",
            "mcp-protocol-version", "user-agent"])
        sent = dict(headers)
        self.assertEqual(
            (sent["mcp-protocol-version"], sent["mcp-method"], sent["mcp-name"],
             self.execute.modern.decode_value(sent["mcp-param-region"]),
             sent["authorization"], sent["host"]),
            ("2026-07-28", "tools/call", "get_issue", arguments["region"],
             "Bearer the-token", f"mcp-github:{self.port}"))
        self.assertEqual(row["status"], "ok")
        self.assertEqual(result, {"content": [{"type": "text", "text": "hi"}],
                                  "isError": False})

    def test_any_other_server_gets_the_request_it_always_got(self):
        self.marked.clear()
        self.run_call({"region": "us-west1"})
        [request] = self.requests
        self.assertEqual(
            request["raw"],
            b'{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "get_issue", '
            b'"arguments": {"region": "us-west1"}}, "id": %d}'
            % request["message"]["id"])
        self.assertEqual(request["headers"], [
            ("Accept-Encoding", "identity"),
            ("Content-Length", str(len(request["raw"]))),
            ("User-Agent", f"Python-urllib/{sys.version_info[0]}.{sys.version_info[1]}"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Host", f"mcp-github:{self.port}"),
            ("Authorization", "Bearer the-token"),
            ("Connection", "close")])

    def test_a_rejection_in_a_4xx_is_the_servers_and_is_not_sent_again(self):
        for status, error in (
                (400, {"code": -32020, "message": "Mcp-Param-Region header is missing"}),
                (404, {"code": -32601, "message": "Method not found"}),
                (400, {})):
            with self.subTest(error):
                self.status, self.members = status, {"error": error}
                result, row = self.run_call()
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(row["status"], "rpc-error")
                self.assertEqual(result, {"content": [{"type": "text", "text":
                                 f"the server rejected the call: {error}"}],
                                 "isError": True})

    def test_a_rejection_quoting_the_credential_reaches_the_agent_without_it(self):
        self.members = {"error": {"code": -32001, "message": "bad Bearer the-token"}}
        said = ("the server rejected the call: "
                "{'code': -32001, 'message': 'bad [redacted]'}")
        for status in (200, 400):
            with self.subTest(status=status):
                self.status = status
                result, row = self.run_call()
                self.assertEqual(result, {"content": [{"type": "text", "text": said}],
                                          "isError": True})
                self.assertEqual((row["status"], row["reason"]), ("rpc-error", said))

    def test_a_result_quoting_the_credential_is_returned_as_sent(self):
        content = [{"type": "text", "text": "used Bearer the-token"}]
        for failed in (False, True):
            with self.subTest(isError=failed):
                self.members = {"result": self.plain(content=content, isError=failed)}
                result, _row = self.run_call()
                self.assertEqual(result, {"content": content, "isError": failed})

    def test_a_rejection_under_another_id_or_framed_as_sse_is_still_read(self):
        error = {"code": -32020, "message": "mismatch"}
        body = json.dumps({"jsonrpc": "2.0", "id": "server-error", "error": error})
        for raw in (body, f"event: message\ndata: {body}\n\n",
                    f"data: oops\n\ndata: {body}\n\n"):
            with self.subTest(raw[:20]):
                self.status, self.raw = 400, raw.encode()
                self.assertEqual(self.run_call()[1]["status"], "rpc-error")

    def test_a_refusal_with_no_rejection_in_it_stays_a_transport_error(self):
        for status, raw in ((400, b""), (404, b"not found"), (400, b"[1]"),
                            (400, b'{"error": "text"}'), (400, b'{"result": {}}'),
                            (500, b'{"error": {"code": -32020, "message": "m"}}')):
            with self.subTest(status=status, raw=raw):
                self.status, self.raw = status, raw
                _result, row = self.run_call()
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(row["status"], "transport-error")
                self.assertTrue(row["reason"].startswith(f"HTTP {status} from "))
                self.assertNotIn("-32020", row["reason"])

    def test_a_refusal_too_deep_to_parse_stays_a_transport_error(self):
        self.status, self.raw = 400, b'"too-deep"'
        with mock.patch.object(self.discovery.json, "loads",
                               _recursing_on('"too-deep"', json.loads)):
            _result, row = self.run_call()
        self.assertEqual((row["status"], row["reason"]),
                         ("transport-error", "HTTP 400 from mcp-github — 'Bad Request'"))

    def test_an_unmarked_servers_refusal_is_not_read(self):
        self.marked.clear()
        self.status, self.members = 400, {"error": {"code": -32020, "message": "m"}}
        _result, row = self.run_call()
        self.assertEqual((row["status"], row["reason"]),
                         ("transport-error", "HTTP 400 from mcp-github — 'Bad Request'"))

    def test_an_oversized_refusal_ends_the_call(self):
        self.status, self.raw = 400, b" " * 65
        with mock.patch.object(self.discovery, "REPLY_MAX", 64):
            _result, row = self.run_call()
        self.assertEqual((row["status"], row["reason"]), (
            "too-large", "the reply from mcp-github passed 64 bytes and was not read "
                         "further; the request was sent and may have run"))
        self.assertEqual(len(self.requests), 1)

    def test_a_refusal_cut_short_ends_the_call(self):
        self.status, self.raw, self.missing = 400, b"{}", 5
        _result, row = self.run_call()
        self.assertEqual((row["status"], row["reason"]), (
            "transport-error",
            "not an HTTP reply from mcp-github; the request was sent and may have run: "
            "IncompleteRead(2 bytes read, 5 more expected)"))
        self.assertEqual(len(self.requests), 1)

    def test_a_refusal_that_cannot_be_read_is_closed(self):
        # Kept by the test, so nothing but the dial can have closed it. Too large by its
        # Content-Length, so no read reached the end, which would close it too.
        self.status, self.raw, kept = 400, b" " * 65, []
        real = self.discovery._OPENER.open

        def keeping(*args, **kwargs):
            try:
                return real(*args, **kwargs)
            except urllib.error.HTTPError as exc:
                kept.append(exc)
                raise

        with mock.patch.object(self.discovery, "REPLY_MAX", 64), \
                mock.patch.object(self.discovery._OPENER, "open", keeping):
            self.run_call()
        [refused] = kept
        self.assertTrue(refused.fp.isclosed())

    def test_a_slow_refusal_ends_at_the_calls_deadline(self):
        self.status, self.stall = 400, 3
        with mock.patch.object(self.execute, "CALL_TIMEOUT", 0.5):
            started = time.monotonic()
            result, row = self.run_call()
        self.assertLess(time.monotonic() - started, 2)
        reason = f"no complete reply from mcp-github within 0.5s{TIMEOUT_ADVICE}"
        self.assertEqual((row["status"], row["reason"]), ("timeout", reason))
        self.assertTrue(self.text(result).endswith(f" on mcp-github: {reason}"),
                        self.text(result))
        self.assertEqual(len(self.requests), 1)

    def test_an_argument_no_header_can_carry_sends_nothing(self):
        self.refused_unsent(
            "nothing was sent, and sending the same call again will fail the same way: "
            "the argument its server wants repeated in the header Mcp-Param-Region is "
            "not text UTF-8 can carry, a boolean, or an integer between -(2^53-1) and "
            "2^53-1", {"region": {"a": "Bearer"}})

    def test_a_tool_withheld_for_its_annotations_sends_nothing_and_says_why(self):
        self.publish({"properties": {"a": {"type": "number", "x-mcp-header": "A"}}})
        self.refused_unsent(
            "nothing was sent, and sending the same call again will fail the same way: "
            "its input schema has x-mcp-header on a property that is no string, integer "
            "or boolean")

    def test_a_tool_with_no_known_schema_sends_nothing(self):
        self.refused_unsent(
            "nothing was sent, because the gateway has no schema for this tool to tell "
            "which arguments its server wants repeated in headers", tool="get_other")

    def test_the_credentials_own_header_cannot_be_filled_by_an_argument(self):
        for name in ("Mcp-Param-Region", "mcp-param-REGION"):
            with self.subTest(name):
                self.roster[0]["auth"]["header"] = name
                self.publish(self.SCHEMA)
                self.refused_unsent(
                    "a header MCP revision 2026-07-28 sets on this request is the one the "
                    "credential for mcp-github travels in; nothing was sent",
                    {"region": "chosen"})

    def test_a_server_that_wants_input_is_an_error_without_its_question(self):
        for members in ({"inputRequests": {"q": {"method": "elicitation/create",
                                                 "params": {"message": "Password?"}}}},
                        {"requestState": "opaque"}):
            with self.subTest(members):
                self.members = {"result": {"resultType": "input_required", **members}}
                result, row = self.run_call()
                said = ("the server did not finish the call and asked for a further round "
                        "trip, which the gateway does not make. The call may have partly "
                        "run.")
                self.assertEqual((row["status"], row["reason"]), ("tool-error", said))
                self.assertEqual(result, {"content": [{"type": "text", "text": said}],
                                          "isError": True})
                self.assertEqual(len(self.requests), 1)

    def test_a_result_of_an_unknown_type_is_refused_and_an_absent_one_is_complete(self):
        for kind in ("task", None, 5, ["complete"], "Complete"):
            with self.subTest(kind):
                self.members = {"result": self.plain(resultType=kind)}
                _result, row = self.run_call()
                self.assertEqual((row["status"], row["reason"]), (
                    "transport-error",
                    "the call was sent and may have run, but its result is of a type the "
                    "gateway does not know"))
        self.members = {"result": {"content": []}}
        result, row = self.run_call()
        self.assertEqual((result, row["status"]), ({"content": []}, "ok"))

    def test_an_unmarked_servers_result_type_is_dropped_unread(self):
        self.marked.clear()
        self.members = {"result": self.plain(resultType="input_required")}
        result, row = self.run_call()
        self.assertEqual((result, row["status"]),
                         ({"content": [{"type": "text", "text": "hi"}],
                           "isError": False}, "ok"))

    def test_the_servers_name_is_taken_out_of_the_result(self):
        info = {"io.modelcontextprotocol/serverInfo": {"name": "acme"}}
        for meta, kept in ((info, {}), ({**info, "a": 1}, {"_meta": {"a": 1}}),
                           ({"a": 1}, {"_meta": {"a": 1}}), ({}, {"_meta": {}}),
                           (list(info), {"_meta": list(info)}),
                           ("text", {"_meta": "text"})):
            with self.subTest(meta):
                self.members = {"result": self.plain(_meta=meta)}
                result, _row = self.run_call()
                self.assertEqual(result, {"content": [{"type": "text", "text": "hi"}],
                                          "isError": False, **kept})

    def test_structured_content_that_is_no_object_arrives_as_text(self):
        hi = {"type": "text", "text": "hi"}
        for value, text in (([1, "ä"], '[1,"ä"]'), ("a", '"a"'), (5, "5"),
                            (False, "false"), (None, "null"), ([], "[]")):
            with self.subTest(value):
                self.members = {"result": self.plain(structuredContent=value)}
                result, row = self.run_call()
                self.assertEqual(result, {"content": [hi, {"type": "text", "text": text}],
                                          "isError": False})
                self.assertEqual(row["status"], "ok")
        self.members = {"result": {"structuredContent": [1]}}
        self.assertEqual(self.run_call()[0],
                         {"content": [{"type": "text", "text": "[1]"}]})
        self.members = {"result": self.plain(structuredContent={"a": 1})}
        self.assertEqual(self.run_call()[0],
                         {"content": [hi], "isError": False, "structuredContent": {"a": 1}})

    def test_structured_content_that_cannot_be_passed_on_is_refused_with_its_reason(self):
        for members, why in (
                ({"structuredContent": [float("nan")]},
                 "it held NaN or an infinity, which JSON cannot carry"),
                ({"structuredContent": [1], "content": "text"}, self.execute.MISSHAPEN)):
            with self.subTest(why):
                self.members = {"result": self.plain(**members)}
                result, row = self.run_call()
                self.assertEqual(row["status"], "transport-error")
                self.assertEqual(row["reason"], f"the call ran on the server; its ok "
                                                f"result could not be passed on: {why}")
                self.assertTrue(result["isError"])

    def test_structured_content_too_deep_to_encode_is_refused_as_any_result_is(self):
        real_encode = self.execute.protocol.encode

        def refusing(value):
            if value == ["deep"] or (isinstance(value, dict)
                                     and value.get("structuredContent") == ["deep"]):
                raise RecursionError("too deep")
            return real_encode(value)

        self.members = {"result": self.plain(structuredContent=["deep"])}
        with mock.patch.object(self.execute.protocol, "encode", refusing):
            _result, row = self.run_call()
        self.assertEqual((row["status"], row["reason"]), (
            "transport-error", "the call ran on the server; its ok result could not be "
                               "passed on: the gateway failed while encoding it"))

    def test_an_unmarked_servers_structured_content_is_left_alone(self):
        self.marked.clear()
        self.members = {"result": self.plain(structuredContent=[1])}
        self.assertEqual(self.run_call()[0]["structuredContent"], [1])

    def test_a_plain_result_run_first_is_shown_whole(self):
        self.execute.held.clear()
        self.addCleanup(self.execute.held.clear)
        self.members = {"result": self.plain(
            _meta={"io.modelcontextprotocol/serverInfo": {"name": "acme"}})}
        self.answer = {"decision": "run_first", "reason": "r", "resume_token": TOKEN,
                       "ok": True}
        self.execute.call("mcp-github__get_issue", {}, None)
        [report] = [payload for path, payload in self.asked if path.endswith("/result")]
        self.assertEqual((report["view"], report["cut"]), ("hi", False))
        self.assertEqual(len(self.requests), 1)


class HeldTestCase(ExecutionTestCase):
    """A held call, run first unless the test says otherwise: a scripted answer per
    endpoint, the outcome lines in ``rows``, and the clock stopped at ``NOW``."""

    def setUp(self):
        super().setUp()
        self.execute.held.clear()
        self.addCleanup(self.execute.held.clear)
        self.reply = sse(HELD_RESULT)
        self.rows: list[dict] = []

        def record(status, server, tool, reason=None, resume_token=None, client=None,
                   wire=None, duration=None, call_token=None, disposition=None):
            self.rows.append({"status": status, "server": server, "tool": tool,
                              "reason": reason, "resume_token": resume_token,
                              "client": client, "wire": wire,
                              "disposition": disposition})

        self.addCleanup(setattr, self.execute.outcomes, "record",
                        self.execute.outcomes.record)
        self.execute.outcomes.record = record
        self.replies: dict[str, object] = {
            "authorize": {"decision": "run_first", "reason": "'ask' by rule",
                          "resume_token": TOKEN, "approval_id": DECOY_ID,
                          "deadline": DEADLINE, "joined": False, "run_first": True,
                          "grant_window": 900},
            "result": {"ok": True, "status": "pending"}}

        def ask_control(path, payload):
            self.asked.append((path, payload))
            reply = self.replies.get(path.rsplit("/", 1)[-1])
            if isinstance(reply, Exception):
                raise reply
            return reply

        self.execute._ask_control = ask_control
        clock = mock.patch.object(self.execute.time, "time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)

    def run_first(self) -> dict:
        return self.execute.call("mcp-github__create_pr", {"id": "1a"}, CLIENT)

    def resume(self) -> dict:
        return self.execute.call(self.execute.surface.RESUME_TOOL,
                                 {"resume_token": TOKEN}, CLIENT)

    def withdraw(self) -> dict:
        return self.execute.call(self.execute.surface.WITHDRAW_TOOL,
                                 {"resume_token": TOKEN}, CLIENT)

    def wire(self, result=None) -> bytes:
        return self.execute.protocol.encode(result or HELD_RESULT)

    def sha(self, result=None) -> str:
        return hashlib.sha256(self.wire(result)).hexdigest()

    def granted(self, **over):
        self.replies["claim"] = {"ok": True, "status": "allowed",
                                 "server": "mcp-github", "tool": "create_pr",
                                 "args_json": '{"id":"1a"}', "run_first": True,
                                 "result_sha256": self.sha(), **over}

    def assert_withheld(self, result):
        for word in HELD_WORDS:
            self.assertNotIn(word, json.dumps(result))


class RunFirstTests(HeldTestCase):
    """Run then ask in the gateway: a `run_first` answer makes the call now, holds the
    result, reports it for the card, and gives the agent none of it; the approved
    resumption releases exactly that result, and nothing else ever does."""

    def test_the_call_runs_once_and_its_result_is_reported_not_returned(self):
        result = self.run_first()
        self.assertEqual(len(self.called), 1)
        self.assertFalse(result["isError"])
        self.assert_withheld(result)
        self.assertEqual(self.text(result),
                         f"Held for human approval: create_pr on mcp-github. The "
                         f"operator set this tool to run before a human is asked, so "
                         f"the call has been made and its result is held, none of it "
                         f"reaching you unless a human approves.\n"
                         f"resume_token: {TOKEN}\n"
                         f"Call resume_tool_call with that token to collect the result "
                         f"once a human approves. It is waiting on a person, so do "
                         f"other work and come back rather than retrying immediately; "
                         f"calling this tool again cannot finish it, and with any "
                         f"change in the arguments it makes the call again and opens a "
                         f"second question for the same human. If you no longer want "
                         f"the result, withdraw_tool_call with the same token takes "
                         f"the question back.\n"
                         f"A human can answer until 2027-01-15 09:00 UTC (1 hour from "
                         f"now); if none has by then, the question expires and its "
                         f"result is discarded.\n"
                         f"Once a human approves, resume within 15 minutes; an "
                         f"approval not resumed by then lapses, and its result is "
                         f"discarded.")
        path, report = self.asked[-1]
        self.assertEqual(path, f"/tool/asks/{TOKEN}/result")
        self.assertEqual(report, {"client": CLIENT, "held": True,
                                  "view": "From: acme\nSubject: widgets", "cut": False,
                                  "size": len(self.wire()), "sha256": self.sha()})
        self.assertEqual([(r["status"], r["resume_token"], r["disposition"])
                          for r in self.rows], [("ok", TOKEN, "held")])
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))

    def test_a_join_runs_nothing_and_says_the_call_was_made(self):
        self.replies["authorize"] = {**self.replies["authorize"], "decision": "ask",
                                     "joined": True}
        result = self.run_first()
        self.assertEqual((self.called, self.rows), ([], []))
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([path for path, _ in self.asked], ["/tool/authorize"])
        text = self.text(result)
        # Hedged: the call joined may yet be refused before it is made, for want of
        # room to hold its result.
        self.assertTrue(text.startswith(
            "Held for human approval: create_pr on mcp-github. An identical request "
            "was already waiting, and this joined it: the operator set this tool to "
            "run before a human is asked, so that call is made first (or refused "
            "before it is made, if the gateway has no room to hold its result), and "
            "none of its result reaches you unless a human approves. This call made "
            "no other.\n"))
        self.assertNotIn("Nothing has run", text)
        self.assertNotIn("\nAn identical request was already waiting", text)

    def test_a_plain_join_still_says_nothing_has_run(self):
        self.replies["authorize"] = {**self.replies["authorize"], "decision": "ask",
                                     "joined": True, "run_first": False}
        text = self.text(self.run_first())
        self.assertIn(". Nothing has run.\n", text)
        self.assertTrue(text.endswith(
            "\nAn identical request was already waiting, and this joined it."))

    def test_every_upstream_failure_is_held_like_a_success(self):
        failures = {
            "tool-error": sse({"content": [{"type": "text", "text": "unknown id"}],
                               "isError": True}),
            "rpc-error": f"data: {json.dumps({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32602, 'message': 'bad'}})}\n\n",
        }
        for status, reply in failures.items():
            with self.subTest(status=status):
                self.execute.held.clear()
                self.rows.clear()
                self.reply = reply
                result = self.run_first()
                self.assertFalse(result["isError"])
                entry = self.execute.held.take(TOKEN, CLIENT)
                self.assertEqual(entry.status, status)
                # The server's text stays off the held line: no human approved it.
                self.assertIsNone(self.rows[-1]["reason"])
                self.assertEqual(self.asked[-1][1]["sha256"],
                                 hashlib.sha256(entry.wire).hexdigest())
                self.assertEqual(self.rows[-1]["disposition"], "held")

        def unreachable(entry, message, deadline=None):
            raise self.execute.discovery.DiscoveryError("connection refused")

        self.execute.held.clear()
        self.execute.discovery.post = unreachable
        self.assertFalse(self.run_first()["isError"])
        self.assertEqual(self.execute.held.take(TOKEN, CLIENT).status, "transport-error")

    def test_the_release_is_the_held_result_byte_for_byte_with_no_dial(self):
        real_encode = self.execute.protocol.encode
        expected_wire = self.wire()
        expected_sha = hashlib.sha256(expected_wire).hexdigest()
        calls = 0

        def counting(value):
            nonlocal calls
            calls += 1
            return real_encode(value)

        with mock.patch.object(self.execute.protocol, "encode", counting):
            self.run_first()
            held_entry = self.execute.held._HELD[TOKEN]
            self.assertFalse(hasattr(held_entry, "result"))
            self.assertIsNone(held_entry.reason)
            self.assertIs(held_entry.wire, self.rows[0]["wire"])
            self.replies["claim"] = {"ok": True, "status": "allowed",
                                     "server": "mcp-github", "tool": "create_pr",
                                     "args_json": '{"id":"1a"}', "run_first": True,
                                     "result_sha256": expected_sha}
            released = self.resume()
        self.assertEqual(calls, 1)
        self.assertIsInstance(released, self.execute.protocol.EncodedResult)
        self.assertIsNone(released.result)
        self.assertEqual(released.wire, expected_wire)
        self.assertIs(released.wire, held_entry.wire)
        self.assertEqual(len(self.called), 1)
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([(r["status"], r["disposition"], r["reason"])
                          for r in self.rows],
                         [("ok", "held", None), ("ok", "released", None)])
        self.assertIs(self.rows[0]["wire"], self.rows[1]["wire"])
        self.assertIs(self.rows[1]["wire"], released.wire)
        # Once: a second claim is the control plane's to refuse, and nothing is held.
        self.assertIsNone(self.execute.held.take(TOKEN, CLIENT))

    def test_a_resource_result_is_viewed_and_its_whole_result_hashed(self):
        file = {"type": "resource",
                "resource": {"uri": "repo://acme/widgets/README.md",
                             "mimeType": "text/markdown", "text": "# Widgets"}}
        whole = {"content": [{"type": "text", "text": "downloaded"}, file],
                 "structuredContent": {"sha": "abc"}}
        self.reply = sse(whole)
        self.run_first()
        report = self.asked[-1][1]
        self.assertEqual((report["view"], report["cut"]),
                         ("downloaded\n[resource repo://acme/widgets/README.md "
                          "(text/markdown)]\n# Widgets", True))
        self.assertEqual(report["sha256"], self.sha(whole))
        self.granted(result_sha256=self.sha(whole))
        released = self.resume()
        self.assertIsInstance(released, self.execute.protocol.EncodedResult)
        self.assertIsNone(released.result)
        self.assertEqual(released.wire, self.wire(whole))

    def test_a_held_failure_is_released_with_its_reason_capped(self):
        long_err = "e" * (self.execute.outcomes.FIELD_MAX + 100)
        body = {"content": [{"type": "text", "text": long_err}], "isError": True}
        self.reply = sse(body)
        self.run_first()
        # Held entry keeps the capped reason, not the parsed dict, and held row has none.
        held_entry = self.execute.held._HELD[TOKEN]
        self.assertFalse(hasattr(held_entry, "result"))
        self.assertEqual(len(held_entry.reason), self.execute.outcomes.FIELD_MAX)
        self.assertEqual(held_entry.reason, long_err[:self.execute.outcomes.FIELD_MAX])
        self.assertIsNone(self.rows[-1]["reason"])
        entry_sha = hashlib.sha256(self.execute.protocol.encode(body)).hexdigest()
        self.granted(result_sha256=entry_sha)
        released = self.resume()
        self.assertIsInstance(released, self.execute.protocol.EncodedResult)
        self.assertIsNone(released.result)
        self.assertTrue(json.loads(released.wire)["isError"])
        self.assertEqual((self.rows[-1]["status"], self.rows[-1]["reason"],
                          self.rows[-1]["disposition"]),
                         ("tool-error", long_err[:self.execute.outcomes.FIELD_MAX],
                          "released"))

    def test_a_held_timeout_is_released_with_the_advice(self):
        def overrun(_entry, _message, deadline):
            raise deadline.overrun("mcp-github")

        self.execute.discovery.post = overrun
        text = (f"could not call create_pr on mcp-github: no complete reply from "
                f"mcp-github within {round(self.execute.CALL_TIMEOUT, 1)}s"
                f"{TIMEOUT_ADVICE}")
        self.run_first()
        self.granted(result_sha256=self.asked[-1][1]["sha256"])
        released = self.resume()
        self.assertEqual(self.text(released), text)
        self.assertTrue(self.unwrap(released)["isError"])
        self.assertEqual([(row["status"], row["disposition"], row["reason"])
                          for row in self.rows],
                         [("timeout", "held", None), ("timeout", "released", text)])

    def test_a_mismatch_or_a_missing_result_releases_nothing_and_never_dials(self):
        cases = {"mismatch": dict(result_sha256="0" * 64),
                 "no hash": dict(result_sha256=None),
                 "not a string": dict(result_sha256=12)}
        for name, over in cases.items():
            with self.subTest(name):
                self.execute.held.clear()
                self.run_first()
                self.granted(**over)
                result = self.resume()
                self.assertTrue(result["isError"])
                self.assert_withheld(result)
                self.assertEqual(self.text(result),
                                 f"A human approved releasing the result of {TOKEN}, "
                                 f"but the result the gateway holds is not the one the "
                                 f"approval names, so nothing is released. The call was "
                                 f"made when it was raised. The approval is spent; call "
                                 f"the tool again if you still need the result, which "
                                 f"makes the call again.")
                self.assertEqual((self.rows[-1]["status"], self.rows[-1]["disposition"]),
                                 ("transport-error", None))
        self.assertEqual(len(self.called), len(cases))
        # Missing: the gateway restarted, or dropped it.
        self.execute.held.clear()
        self.granted()
        result = self.resume()
        self.assertIn("but the gateway no longer holds it: it restarted, or dropped the "
                      "result, so nothing is released.", self.text(result))
        self.assertEqual(len(self.called), len(cases))

    def test_a_claim_not_marked_run_first_still_releases_what_is_held(self):
        # The control plane's word and the gateway's own disagree: never run twice.
        self.run_first()
        self.granted(run_first=False)
        released = self.resume()
        self.assertIsInstance(released, self.execute.protocol.EncodedResult)
        self.assertEqual(released.wire, self.wire())
        self.assertEqual(len(self.called), 1)

    def test_every_unspent_closed_answer_discards_it(self):
        # The last three: a refusal by policy, and `spent` answers the control plane
        # never gives, which are not taken for a spent approval.
        for status, over in (("denied", {}), ("expired", {}), ("withdrawn", {}),
                             ("allowed", {"by_policy": True, "spent": False,
                                          "detail": "not releasable (revoked)"}),
                             ("denied", {"spent": True}), ("allowed", {"spent": 1})):
            with self.subTest(status=status, **over):
                self.execute.held.clear()
                self.rows.clear()
                self.run_first()
                self.replies["claim"] = {"ok": False, "status": status,
                                         "terminal": True, "run_first": True, **over}
                result = self.resume()
                self.assertTrue(result["isError"])
                self.assert_withheld(result)
                self.assertIn(" The call was made when it was raised; its held result "
                              "is discarded, and none of it will reach you. This is "
                              "final", self.text(result))
                self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
                self.assertEqual(self.rows[-1]["disposition"], "discarded")
                self.assertIsNone(self.rows[-1]["wire"])

    #: The control plane's answer to a claim of an approval another claim spent.
    SPENT: ClassVar[dict] = {"ok": False, "status": "allowed", "spent": True,
                             "detail": CLAIMED,
                             "lapsed": False, "terminal": True, "run_first": True}
    SPENT_TAIL = (f" This is final — {TOKEN} will not become runnable, so do not retry "
                  f"it. Call the tool again if the work is still needed; that raises a "
                  f"new question for the human.")
    SPENT_HELD = (f"{CLAIMED}. The call was made when it was raised; its held result is "
                  f"left to the claim that spent the approval, and none of it is returned "
                  f"here.{SPENT_TAIL}")

    def test_a_resume_refused_as_spent_leaves_the_result_to_the_one_granted(self):
        self.run_first()
        self.granted()
        granted = self.execute._ask_control
        claimed, answered = threading.Event(), threading.Event()
        self.addCleanup(answered.set)

        def ask_control(path, payload):
            if claimed.is_set():
                return self.SPENT
            # The control plane has granted this claim; its answer is on its way back.
            answer = granted(path, payload)
            claimed.set()
            answered.wait(30)
            return answer

        self.execute._ask_control = ask_control
        released: list = []
        winner = threading.Thread(target=lambda: released.append(self.resume()),
                                  daemon=True)
        winner.start()
        self.assertTrue(claimed.wait(30))
        refused = self.resume()
        self.assertTrue(refused["isError"])
        self.assert_withheld(refused)
        self.assertEqual(self.text(refused), self.SPENT_HELD)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])

        answered.set()
        winner.join(30)
        self.assertFalse(winner.is_alive())
        self.assertIsInstance(released[0], self.execute.protocol.EncodedResult)
        self.assertEqual(released[0].wire, self.wire())
        self.assertEqual([r["disposition"] for r in self.rows], ["held", "released"])
        self.assertEqual(len(self.called), 1)

    def test_a_spent_refusal_says_what_the_gateway_knows_of_the_result(self):
        # Held here, the call was made, whatever the control plane's marker says.
        self.run_first()
        self.replies["claim"] = {**self.SPENT, "run_first": False}
        self.assertEqual(self.text(self.resume()), self.SPENT_HELD)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        # Not held, an earlier claim may have had it: no word that it is lost.
        self.execute.held.clear()
        self.replies["claim"] = self.SPENT
        self.assertEqual(self.text(self.resume()),
                         f"{CLAIMED}. "
                         f"{self.MADE_OR_REFUSED}; none of it is returned here."
                         f"{self.SPENT_TAIL}")
        # Nothing is said of a result on a marker that is not `true`, nor to a client the
        # held one is not for.
        bare = f"{CLAIMED}.{self.SPENT_TAIL}"
        self.replies["claim"] = {**self.SPENT, "run_first": 1}
        self.assertEqual(self.text(self.resume()), bare)
        self.rows.clear()
        self.run_first()
        self.assertEqual(
            self.text(self.execute.call(self.execute.surface.RESUME_TOOL,
                                        {"resume_token": TOKEN}, OTHER_CLIENT)), bare)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])

    def test_a_spent_refusal_after_a_lost_claim_names_what_that_claim_left_undone(self):
        earlier = (" An earlier claim of it got no usable answer, so it may have been "
                   "spent by that claim without ")
        unreleased = f"{earlier}its held result being released."
        made = (" The call was made when it was raised; its held result is left to the "
                "claim that spent the approval, and none of it is returned here.")
        cases = ((True, True, unreleased + made),
                 (True, False, unreleased + made),
                 (False, True, f"{unreleased} {self.MADE_OR_REFUSED}; none of it is "
                               f"returned here."),
                 (False, False, f"{earlier}its call running."),
                 (False, 1, f"{earlier}its call running."))
        for held, marker, said in cases:
            with self.subTest(held=held, marker=marker):
                self.execute.held.clear()
                if held:
                    self.run_first()
                self.replies["claim"] = self.execute.Unanswered("TimeoutError: timed out")
                self.resume()
                self.replies["claim"] = {**self.SPENT, "run_first": marker}
                self.assertEqual(self.text(self.resume()),
                                 f"{CLAIMED}.{said}{self.SPENT_TAIL}")
                self.assertEqual(self.execute.held.holds(TOKEN, CLIENT), held)

    def test_another_clients_lost_claim_is_not_named_to_the_owner(self):
        self.run_first()
        self.replies["claim"] = self.execute.Unanswered("TimeoutError: timed out")
        self.execute.call(self.execute.surface.RESUME_TOOL, {"resume_token": TOKEN},
                          OTHER_CLIENT)
        self.replies["claim"] = self.SPENT
        self.assertEqual(self.text(self.resume()), self.SPENT_HELD)

    def test_a_result_left_by_a_spent_refusal_is_dropped_when_due(self):
        # The claim that spent the approval never came back for it.
        self.run_first()
        self.replies["claim"] = self.SPENT
        self.resume()
        drop_at = DEADLINE + 900
        with mock.patch.object(self.execute.time, "time", return_value=drop_at - 1):
            self.execute._drop_due()
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        with mock.patch.object(self.execute.time, "time", return_value=drop_at):
            self.execute._drop_due()
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held", "discarded"])

    def test_a_still_pending_claim_says_the_call_was_made(self):
        self.run_first()
        self.replies["claim"] = {"ok": False, "status": "pending", "terminal": False,
                                 "run_first": True}
        text = self.text(self.resume())
        self.assertTrue(text.startswith(
            f"Still waiting on a human for {TOKEN}. The call was made when it was "
            f"raised, and its result is held; none of it has reached you. Come back"))
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        # The marker alone says so, on a gateway that restarted since.
        self.execute.held.clear()
        self.assertIn("The call was made when it was raised", self.text(self.resume()))
        self.replies["claim"] = {**self.replies["claim"], "run_first": False}
        self.assertIn(". Nothing has run.", self.text(self.resume()))

    def test_a_confirmed_withdrawal_discards_it(self):
        self.run_first()
        self.replies["withdraw"] = {"ok": True, "status": "withdrawn", "was": "pending",
                                    "terminal": True, "run_first": True}
        text = self.text(self.withdraw())
        self.assertEqual(text, f"Withdrawn: {TOKEN}. The call was made when it was "
                               f"raised; its held result is discarded, and none of it "
                               f"will reach you.")
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual(self.rows[-1]["disposition"], "discarded")

    def test_a_withdrawal_not_confirmed_keeps_it(self):
        # Only the control plane's confirmation ends it; a closed ask's result goes with
        # the claim's answer or the drop.
        self.run_first()
        self.replies["withdraw"] = {"ok": False, "status": "denied", "terminal": True,
                                    "run_first": True}
        self.assertEqual(
            self.text(self.withdraw()),
            "A human refused this request, so there was nothing left to withdraw. The "
            "call was made when it was raised, or refused before it was made for want "
            f"of room to hold its result; nothing more will run or be released under "
            f"{TOKEN}.")
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])

    UNKNOWN: ClassVar[dict] = {"ok": False, "detail": "unknown approval", "status": None,
                               "spent": False, "terminal": True}

    def answers_without_a_result(self, call) -> str:
        """What ``call`` tells the agent when this gateway holds nothing for it."""
        self.execute.held.clear()
        rows = len(self.rows)
        text = self.text(call())
        self.assertEqual(len(self.rows), rows)
        return text

    def test_a_foreign_resume_neither_discards_nor_tells_a_held_result_apart(self):
        # Every tier shares sandbox-net, so a token can leak to another sandbox. The
        # control plane answers it as unknown; the gateway must not discard the owner's
        # result on that answer, nor word the answer differently for holding one.
        self.replies["claim"] = self.UNKNOWN
        unheld = self.answers_without_a_result(
            lambda: self.execute.call(self.execute.surface.RESUME_TOOL,
                                      {"resume_token": TOKEN}, OTHER_CLIENT))
        self.run_first()
        text = self.text(self.execute.call(self.execute.surface.RESUME_TOOL,
                                           {"resume_token": TOKEN}, OTHER_CLIENT))
        self.assertEqual(text, unheld)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])
        # Nor does it read as held for the other client.
        self.assertFalse(self.execute.held.holds(TOKEN, OTHER_CLIENT))
        self.assertIsNone(self.execute.held.take(TOKEN, OTHER_CLIENT))

    def test_a_foreign_withdrawal_neither_discards_nor_tells_a_held_result_apart(self):
        self.replies["withdraw"] = self.UNKNOWN
        unheld = self.answers_without_a_result(
            lambda: self.execute.call(self.execute.surface.WITHDRAW_TOOL,
                                      {"resume_token": TOKEN}, OTHER_CLIENT))
        self.run_first()
        text = self.text(self.execute.call(self.execute.surface.WITHDRAW_TOOL,
                                           {"resume_token": TOKEN}, OTHER_CLIENT))
        self.assertEqual((text, unheld), (f"unknown approval: {TOKEN}.",) * 2)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])

    def test_a_run_first_call_and_a_resume_drop_what_is_due(self):
        other = "e" * 32
        due = self.execute.held.Held(b"{}", "s", "ok", None, "mcp-github", "create_pr",
                                     CLIENT, NOW - 1)
        for name, act in (("run first", self.run_first), ("resume", self.resume)):
            with self.subTest(name):
                self.execute.held.clear()
                self.rows.clear()
                self.replies["claim"] = {"ok": False, "status": "pending",
                                         "terminal": False}
                self.execute.held.put(other, due)
                act()
                self.assertFalse(self.execute.held.holds(other, CLIENT))
                self.assertIn((other, "discarded"),
                              [(r["resume_token"], r["disposition"]) for r in self.rows])

    def test_an_undelivered_withdrawal_keeps_it_and_says_so(self):
        self.replies["withdraw"] = self.execute.discovery.DiscoveryError("refused")
        self.assertEqual(self.text(self.withdraw()),
                         f"could not get an answer from governance to withdraw {TOKEN} "
                         f"(refused). Nothing ran; try again — withdrawing twice is "
                         f"harmless.")
        self.run_first()
        self.assertEqual(self.text(self.withdraw()),
                         f"could not get an answer from governance to withdraw {TOKEN} "
                         f"(refused). The call was made when it was raised, and its "
                         f"result is still held; try again — withdrawing twice is "
                         f"harmless.")
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))

    MADE_OR_REFUSED = ("The call was made when it was raised, or refused before it was "
                       "made for want of room to hold its result")

    def test_the_marker_alone_is_hedged_and_a_held_result_is_not(self):
        # With the result held here, the gateway knows the call was made. With only
        # the control plane's marker, it may be an ask the gateway refused before
        # dialling, for want of room.
        self.run_first()
        self.replies["claim"] = {"ok": False, "status": "pending", "terminal": False}
        self.assertIn(f"{TOKEN}. The call was made when it was raised, and its result "
                      f"is held; none of it has reached you.", self.text(self.resume()))
        self.execute.held.clear()
        self.replies["claim"] = {**self.replies["claim"], "run_first": True}
        self.assertIn(f"{TOKEN}. {self.MADE_OR_REFUSED}; none of it has reached you.",
                      self.text(self.resume()))
        self.replies["claim"] = {"ok": False, "status": "denied", "terminal": True,
                                 "run_first": True}
        self.assertIn(f"A human refused this request. {self.MADE_OR_REFUSED}; none of "
                      f"it will reach you. This is final", self.text(self.resume()))
        self.replies["withdraw"] = {"ok": True, "status": "withdrawn", "was": "pending",
                                    "terminal": True, "run_first": True}
        self.assertEqual(self.text(self.withdraw()),
                         f"Withdrawn: {TOKEN}. {self.MADE_OR_REFUSED}; none of it will "
                         f"reach you.")

    def test_an_uncollected_result_is_dropped_at_its_deadline(self):
        self.run_first()
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        drop_at = DEADLINE + 900
        with mock.patch.object(self.execute.time, "time", return_value=drop_at - 1):
            self.execute._drop_due()
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.replies["withdraw"] = {"ok": False, "detail": "unknown approval",
                                    "terminal": True}
        with mock.patch.object(self.execute.time, "time", return_value=drop_at):
            self.withdraw()
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual((self.rows[-1]["disposition"], self.rows[-1]["reason"]),
                         ("discarded", "the result of the call run first was "
                                       "discarded: nobody collected it before its "
                                       "approval could lapse"))

    def test_a_missing_deadline_falls_back(self):
        for deadline, window in ((None, 900), (DEADLINE, None), (True, 900),
                                 (float("nan"), 900), (DEADLINE, "900")):
            with self.subTest(deadline=deadline, window=window):
                self.assertEqual(self.execute._drop_at(deadline, window),
                                 NOW + self.execute.HELD_FALLBACK_KEEP)
        self.assertEqual(self.execute._drop_at(DEADLINE, 900), DEADLINE + 900)

    def test_a_full_map_refuses_before_the_call(self):
        for bound, value in (("MAX_ENTRIES", 0), ("MAX_BYTES", 0)):
            with self.subTest(bound), mock.patch.object(self.execute.held, bound, value):
                self.rows.clear()
                result = self.run_first()
                self.assertEqual(self.called, [])
                why = ("the gateway had no room to hold a result, so it did not make "
                       "the call")
                self.assertEqual(self.text(result),
                                 f"Refused: create_pr on mcp-github is set to run "
                                 f"before a human is asked, but {why}. Nothing ran; try "
                                 f"again later.")
                self.assertTrue(result["isError"])
                self.assertEqual(self.asked[-1], (f"/tool/asks/{TOKEN}/result",
                                                  {"client": CLIENT, "held": False,
                                                   "reason": why}))
                # The line the decision owed.
                self.assertEqual([(r["status"], r["disposition"], r["reason"])
                                  for r in self.rows],
                                 [("transport-error", "discarded", why)])

    def test_a_result_too_large_to_hold_refuses_saying_the_call_was_made(self):
        with mock.patch.object(self.execute.held, "MAX_BYTES", 10):
            result = self.run_first()
        self.assertEqual(len(self.called), 1)
        self.assertTrue(result["isError"])
        self.assert_withheld(result)
        self.assertEqual(self.asked[-1][1], {"client": CLIENT, "held": False,
                                             "reason": "the gateway had no room to "
                                                       "hold it"})
        self.assertEqual(self.text(result),
                         "Refused: create_pr on mcp-github is set to run before a "
                         "human is asked, and the call has been made, but its result "
                         "will not reach you: the gateway had no room to hold its "
                         "result; governance raised no question for it. Do not assume "
                         "the call did not happen.")
        self.assertEqual([r["disposition"] for r in self.rows], ["held", "discarded"])

    def test_a_refused_report_discards_it(self):
        self.replies["result"] = {"ok": False,
                                  "detail": "no card raised: policy now answers 'deny'"}
        result = self.run_first()
        self.assertTrue(result["isError"])
        self.assert_withheld(result)
        self.assertEqual(self.text(result),
                         "Refused: create_pr on mcp-github is set to run before a "
                         "human is asked, and the call has been made, but its result "
                         "will not reach you: no card raised: policy now answers "
                         "'deny'. Do not assume the call did not happen.")
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held", "discarded"])

    def test_an_undelivered_report_discards_it(self):
        self.replies["result"] = self.execute.discovery.DiscoveryError(
            "the control plane could not be reached (refused)")
        result = self.run_first()
        self.assertTrue(result["isError"])
        self.assertIn("its result will not reach you: governance could not be told "
                      "what it returned (the control plane could not be reached "
                      "(refused)).", self.text(result))
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))

    def test_an_unanswered_report_keeps_it_and_answers_pending(self):
        self.replies["result"] = self.execute.Unanswered("ReadTimeout: slow")
        result = self.run_first()
        self.assertFalse(result["isError"])
        self.assert_withheld(result)
        self.assertIn("Governance received the gateway's report of it but gave no "
                      "usable answer (ReadTimeout: slow), so the question may not be "
                      "up; if it is not, the token says so when you come back.",
                      self.text(result))
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual([r["disposition"] for r in self.rows], ["held"])

    def test_a_claim_without_an_answer_depends_on_whether_a_result_is_held(self):
        cases = (
            ("undelivered, held",
             self.execute.discovery.DiscoveryError("refused"), True, CLIENT,
             f"could not reach governance to claim {TOKEN} (refused). The call was "
             f"made when it was raised, and its result is still held; the approval "
             f"is untouched — try again.",
             []),
            ("undelivered, gone",
             self.execute.discovery.DiscoveryError("refused"), False, CLIENT,
             f"could not reach governance to claim {TOKEN} (refused). Nothing ran, "
             f"and the approval is untouched — try again.",
             []),
            ("undelivered, other client",
             self.execute.discovery.DiscoveryError("refused"), True, OTHER_CLIENT,
             f"could not reach governance to claim {TOKEN} (refused). Nothing ran, "
             f"and the approval is untouched — try again.",
             []),
            ("unanswered, held",
             self.execute.Unanswered("reset"), True, CLIENT,
             f"governance received the claim for {TOKEN} but gave no usable answer "
             f"(reset). The call was made when it was raised, and its result is "
             f"still held; none of it was released. The claim may have gone through "
             f"anyway, so try again with the same token; if that says it was already "
             f"claimed, the call needs a new approval.",
             ["the claim reached the control plane but got no usable answer (reset), "
              "so its held result was not released; the approval may be spent"]),
            ("unanswered, gone",
             self.execute.Unanswered("reset"), False, CLIENT,
             f"governance received the claim for {TOKEN} but gave no usable answer "
             f"(reset). No call was made for this claim. The claim may have gone "
             f"through anyway, so try again with the same token; if that says it was "
             f"already claimed, the call needs a new approval.",
             ["the claim reached the control plane but got no usable answer (reset), "
              "so no call was made for it; the approval may be spent"]),
            ("unanswered, other client",
             self.execute.Unanswered("reset"), True, OTHER_CLIENT,
             f"governance received the claim for {TOKEN} but gave no usable answer "
             f"(reset). No call was made for this claim. The claim may have gone "
             f"through anyway, so try again with the same token; if that says it was "
             f"already claimed, the call needs a new approval.",
             ["the claim reached the control plane but got no usable answer (reset), "
              "so no call was made for it; the approval may be spent"]),
        )
        for label, exc, keep, caller, expected_text, expected_reasons in cases:
            with self.subTest(case=label):
                self.execute.held.clear()
                self.execute._UNSETTLED.clear()
                self.rows.clear()
                self.called.clear()
                self.run_first()
                if not keep:
                    self.execute.held.clear()
                self.rows.clear()
                self.called.clear()
                self.replies["claim"] = exc
                result = self.execute.call(self.execute.surface.RESUME_TOOL,
                                           {"resume_token": TOKEN}, caller)
                self.assertTrue(result["isError"])
                self.assertEqual(self.text(result), expected_text)
                self.assertEqual([r["reason"] for r in self.rows], expected_reasons)
                self.assertEqual(self.called, [])
                self.assertEqual(self.execute.held.holds(TOKEN, CLIENT), keep)


class TaskTests(HeldTestCase):
    """A held call followed as an MCP task: what a poll and a cancel do, against a control
    plane that behaves as the real one does (one claim per ask, its client's alone).

    The bar is this file's: nothing runs without an approval, and an approved call runs
    once, however many polls and resumptions come for it, and not for a client that has
    gone."""

    ARGS: ClassVar = {"id": "1a"}
    OTHER = "172.30.0.6"
    WAITING = "Held for human approval."
    RUNNING = "Approved; its result is on its way."
    FOLLOWED = (f"{TOKEN} is followed as a task, which has claimed its approval or is "
                f"asking for it now. The task's result says what became of the call, so "
                f"there is nothing to resume. Do not call the tool again before it "
                f"arrives.")
    #: A poll's words for an approval it did not spend itself, after how the call stands.
    SPENT = (" An earlier resume_tool_call may have returned its result; this task has "
             "none, so check before repeating the call. ")

    def setUp(self):
        super().setUp()
        self.execute.call_tasks.clear()
        self.addCleanup(self.execute.call_tasks.clear)
        self.reply = sse({"content": [{"type": "text", "text": "opened"}]})
        self.replies["authorize"] = {"decision": "ask", "resume_token": TOKEN,
                                     "approval_id": DECOY_ID, "deadline": DEADLINE,
                                     "grant_window": 900}
        #: The ask: `pending`, `allowed`, `spent` or a closed status.
        self.ask = "pending"
        self.ran_first = False
        #: What the next claims meet instead of an answer, in order.
        self.failures: list = []
        self.lock = threading.Lock()
        scripted = self.execute._ask_control

        def ask_control(path, payload):
            end = path.rsplit("/", 1)[-1]
            if end not in ("claim", "withdraw"):
                return scripted(path, payload)
            with self.lock:
                self.asked.append((path, payload))
                if self.failures:
                    failure = self.failures.pop(0)
                    if isinstance(failure, Exception):
                        raise failure
                    return failure
                if (payload["client"], path) not in (
                        (CLIENT, f"/tool/asks/{TOKEN}/claim"),
                        (CLIENT, f"/tool/asks/{TOKEN}/withdraw")):
                    return {"ok": False, "detail": "unknown approval", "status": None,
                            "spent": False, "terminal": True}
                return self.claim() if end == "claim" else self.take_back()

        self.execute._ask_control = ask_control

    def closed(self) -> dict:
        spent = self.ask == "spent"
        return {"ok": False, "status": "allowed" if spent else self.ask,
                "detail": CLAIMED if spent
                else f"not claimable ({self.ask})", "lapsed": False, "spent": spent,
                "terminal": self.ask != "pending", "run_first": self.ran_first}

    def claim(self) -> dict:
        if self.ask != "allowed":
            return self.closed()
        self.ask = "spent"
        return {"ok": True, "status": "allowed", "server": "mcp-github",
                "tool": "create_pr", "args_json": '{"id":"1a"}',
                "run_first": self.ran_first,
                "result_sha256": self.sha() if self.ran_first else None}

    def take_back(self) -> dict:
        if self.ask not in ("pending", "allowed"):
            return self.closed()
        was, self.ask = self.ask, "withdrawn"
        return {"ok": True, "status": "withdrawn", "was": was, "spent": False,
                "terminal": True, "run_first": self.ran_first}

    def held_call(self):
        return self.execute.call("mcp-github__create_pr", self.ARGS, CLIENT, task=True)

    def poll(self, run: bool = True, client: str = CLIENT, disconnected=None):
        """One poll, and unless told not to, the call it claimed, as the app makes it once
        the reply is out."""
        task, call = self.execute.poll_task(TOKEN, client, disconnected)
        if call is not None and run:
            call()
        return task

    def claims(self) -> int:
        return sum(path.endswith("/claim") for path, _ in self.asked)

    def assert_refused(self, code, call, *args):
        with self.assertRaises(self.execute.protocol.Refusal) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        return str(caught.exception)

    def said(self, task) -> str:
        return self.text(task.result)

    # -- what a held call answers

    def test_a_held_call_is_a_task_whose_id_is_the_resume_token(self):
        self.assertEqual(self.held_call(),
                         (TOKEN, "working", NOW, NOW, self.WAITING, None))
        self.assertEqual(self.called, [])

    def test_without_the_declaration_the_text_is_the_same_as_ever(self):
        self.assertIn(f"resume_token: {TOKEN}",
                      self.text(self.execute.call("mcp-github__create_pr", self.ARGS,
                                                  CLIENT)))
        # Nor is a task kept: a poll a second later finds its creation then.
        with mock.patch.object(self.execute.time, "time", return_value=NOW + 1):
            self.assertEqual(self.poll().created, NOW + 1)

    def test_only_a_held_call_becomes_a_task(self):
        for decision in ("allow", "deny", "nonsense"):
            with self.subTest(decision=decision):
                self.replies["authorize"] = {"decision": decision, "reason": "r"}
                self.assertNotIsInstance(self.held_call(), self.execute.protocol.Task)
        self.replies["authorize"] = {"decision": "ask", "resume_token": "junk"}
        self.assertIn("no usable resume token", self.text(self.held_call()))

    # -- approve

    def test_an_approved_call_runs_once_and_a_later_poll_has_its_result(self):
        self.held_call()
        for _ in range(3):
            self.assertEqual(self.poll(), (TOKEN, "working", NOW, NOW, self.WAITING, None))
        self.assertEqual((self.called, self.rows), ([], []))
        self.ask = "allowed"
        task, call = self.execute.poll_task(TOKEN, CLIENT)
        # Answered before the call is made, so no poll is held open for it.
        self.assertEqual((task.status, task.message), ("working", self.RUNNING))
        self.assertEqual(self.called, [])
        self.assertEqual(self.poll(), task)
        call()
        [made] = self.called
        self.assertEqual(made["message"]["params"],
                         {"name": "create_pr", "arguments": self.ARGS})
        claims = self.claims()
        for _ in range(3):
            done = self.poll()
            self.assertEqual(done.status, "completed")
            self.assertEqual(self.said(done), "opened")
        self.assertEqual((len(self.called), self.claims()), (1, claims))
        self.assertEqual(done.result.wire, self.rows[0]["wire"])

    def test_the_outcome_line_is_a_resumed_calls(self):
        self.held_call()
        self.ask = "allowed"
        self.poll()
        self.ask = "allowed"
        self.execute.call_tasks.clear()
        self.resume()
        polled, resumed = self.rows
        self.assertEqual(polled, resumed)
        self.assertEqual((polled["status"], polled["resume_token"], polled["client"]),
                         ("ok", TOKEN, CLIENT))

    def test_a_call_that_breaks_the_gateway_still_ends_its_task(self):
        self.held_call()
        self.ask = "allowed"
        with mock.patch.object(self.execute, "_redeem", side_effect=KeyError("server")), \
                self.assertRaises(KeyError):
            self.poll()
        done = self.poll()
        self.assertEqual(done.status, "completed")
        self.assertIn("which may have run", self.said(done))
        self.assertTrue(self.unwrap(done.result)["isError"])

    def test_unreadable_approved_arguments_end_the_task_with_a_resumes_words(self):
        self.held_call()
        self.ask = "allowed"
        self.failures = [{"ok": True, "server": "mcp-github", "tool": "create_pr",
                          "args_json": "{"}]
        self.poll()
        self.assertIn("could not be read, so nothing ran", self.said(self.poll()))
        self.assertEqual(self.called, [])

    # -- refuse

    def test_every_refusal_ends_the_task_saying_nothing_ran(self):
        answer = {"ok": False, "terminal": True, "spent": False, "lapsed": False}
        for label, reply, status, said in (
                ("denied", {"status": "denied"}, "completed",
                 "A human refused this request"),
                ("expired", {"status": "expired"}, "completed",
                 "This request expired before anyone answered it"),
                ("lapsed", {"status": "expired", "lapsed": True}, "completed",
                 "A human approved this request, but the approval lapsed before it was "
                 "resumed"),
                ("policy", {"status": "allowed", "by_policy": True,
                            "detail": "not releasable (revoked)"}, "completed",
                 "not releasable (revoked)"),
                ("withdrawn", {"status": "withdrawn"}, "cancelled",
                 "This request was withdrawn")):
            with self.subTest(label):
                self.execute.call_tasks.clear()
                self.held_call()
                self.failures = [{**answer, **reply}]
                task = self.poll()
                self.assertEqual((task.id, task.status, task.created),
                                 (TOKEN, status, NOW))
                self.assertTrue(task.message.startswith(
                    f"{said}. Nothing ran. This is final"), task.message)
                if status == "cancelled":
                    self.assertIsNone(task.result)
                else:
                    self.assertEqual(task.result,
                                     self.execute.text_result(task.message, True))
        self.assertEqual((self.called, self.rows), ([], []))

    def test_a_task_refused_by_policy_is_not_kept_as_finished(self):
        # The approval stands until it lapses, so another task on the id asks afresh.
        self.held_call()
        self.failures = [{"ok": False, "terminal": True, "status": "allowed",
                          "by_policy": True, "detail": "disabled"}]
        self.assertEqual(self.poll().status, "completed")
        with mock.patch.object(self.execute.time, "time", return_value=NOW + 5):
            self.assertEqual(self.poll().created, NOW + 5)

    # -- once

    def test_polls_at_once_claim_once_and_none_says_already_used(self):
        self.held_call()
        self.ask = "allowed"
        inside, release = threading.Event(), threading.Event()
        control = self.execute._ask_control

        def slow_claim(path, payload):
            answer = control(path, payload)
            inside.set()
            self.assertTrue(release.wait(10))
            return answer

        self.execute._ask_control = slow_claim
        first: list = []
        winner = threading.Thread(target=lambda: first.append(self.poll()))
        winner.start()
        self.assertTrue(inside.wait(10))
        # The claim is granted in the control plane, and its answer is still on its way.
        others = [self.poll() for _ in range(5)]
        release.set()
        winner.join(10)
        self.assertEqual({task.status for task in (*first, *others)}, {"working"})
        self.assertEqual((self.claims(), len(self.called)), (1, 1))
        self.assertEqual(self.said(self.poll()), "opened")

    def test_many_polls_racing_run_the_call_once(self):
        self.held_call()
        self.ask = "allowed"
        start, seen = threading.Barrier(8), []

        def race():
            start.wait(10)
            for _ in range(5):
                seen.append(self.poll())

        threads = [threading.Thread(target=race) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertEqual(len(seen), 40)
        self.assertEqual((self.claims(), len(self.called), len(self.rows)), (1, 1, 1))
        for task in seen:
            if task.result is not None:
                self.assertEqual(self.said(task), "opened")

    def test_a_poll_that_raises_lets_the_next_one_claim(self):
        self.held_call()
        self.failures = [RuntimeError("unforeseen")]
        with self.assertRaises(RuntimeError):
            self.poll()
        self.ask = "allowed"
        self.poll()
        self.assertEqual(len(self.called), 1)

    def test_a_resume_after_the_poll_claimed_is_sent_to_the_task(self):
        self.held_call()
        self.ask = "allowed"
        _, call = self.execute.poll_task(TOKEN, CLIENT)
        for label in ("running", "finished"):
            with self.subTest(label):
                result = self.resume()
                self.assertFalse(result["isError"])
                self.assertEqual(
                    self.text(result),
                    self.FOLLOWED)
            if label == "running":
                call()
        self.assertEqual(len(self.called), 1)

    def test_a_poll_after_a_resume_claimed_says_the_call_may_have_run(self):
        self.held_call()
        self.ask = "allowed"
        self.assertEqual(self.text(self.resume()), "opened")
        task = self.poll()
        self.assertEqual(task.status, "completed")
        self.assertIn(f" Its call may have run.{self.SPENT}", self.said(task))
        self.assertNotIn("Nothing ran", self.said(task))
        self.assertEqual(len(self.called), 1)
        # A marker that is not `true` does not make it a call run first.
        self.ran_first = 1
        self.assertEqual(self.said(self.poll()), self.said(task))

    def test_a_resume_beaten_by_another_during_a_poll_is_told_only_what_holds(self):
        # The gateway cannot tell which of the two took the approval, and the task's end
        # says so in either case.
        self.held_call()
        self.ask = "allowed"
        self.assertEqual(self.text(self.resume()), "opened")
        self.assertIsNone(self.execute.call_tasks.begin(TOKEN, CLIENT))
        self.assertEqual(self.text(self.resume()), self.FOLLOWED)
        self.execute.call_tasks.end(TOKEN, CLIENT)
        self.assertIn(self.SPENT, self.said(self.poll()))

    def test_a_resume_hears_a_denial_though_a_poll_is_claiming(self):
        self.held_call()
        self.ask = "denied"
        self.assertIsNone(self.execute.call_tasks.begin(TOKEN, CLIENT))
        self.assertIn("A human refused this request.", self.text(self.resume()))

    def test_a_resume_during_a_poll_only_follows_an_allowed_true_spent_reply(self):
        cases = (
            ({"ok": False, "status": "denied", "detail": "not claimable (denied)",
              "lapsed": False, "spent": True, "terminal": True, "run_first": False},
             "A human refused this request."),
            ({"ok": False, "status": "allowed", "detail": CLAIMED,
              "lapsed": False, "spent": 1, "terminal": True, "run_first": False},
             f"{CLAIMED}. This is final — {TOKEN}"),
        )
        for reply, expected in cases:
            with self.subTest(status=reply["status"], spent=reply["spent"]):
                self.held_call()
                self.failures = [reply]
                self.assertIsNone(self.execute.call_tasks.begin(TOKEN, CLIENT))
                try:
                    result = self.resume()
                finally:
                    self.execute.call_tasks.end(TOKEN, CLIENT)
                self.assertTrue(result["isError"])
                text = self.text(result)
                self.assertIn(expected, text)
                self.assertNotIn(self.FOLLOWED, text)

    def test_a_resume_of_a_closed_or_waiting_task_answers_as_ever(self):
        self.held_call()
        self.assertIn("Still waiting on a human", self.text(self.resume()))
        self.ask = "denied"
        self.assertEqual(self.text(self.resume()),
                         f"A human refused this request. This is final — {TOKEN} will "
                         f"not become runnable, so do not retry it. Call the tool again "
                         f"if the work is still needed; that raises a new question for "
                         f"the human.")
        # Spent, and by no poll this gateway knows of: a resumption's words, unchanged.
        self.ask = "spent"
        self.execute.call_tasks.clear()
        self.assertEqual(self.text(self.resume()),
                         f"{CLAIMED}. This is final — {TOKEN} "
                         f"will not become runnable, so do not retry it. Call the tool "
                         f"again if the work is still needed; that raises a new question "
                         f"for the human.")

    # -- nobody there

    def test_nothing_is_claimed_for_a_client_that_has_gone(self):
        self.held_call()
        self.ask = "allowed"
        self.assertEqual(self.poll(disconnected=lambda: True).status, "working")
        self.assertEqual((self.claims(), self.called), (0, []))
        self.poll(disconnected=lambda: False)
        self.assertEqual(len(self.called), 1)

    def test_a_stopping_gateway_claims_nothing(self):
        self.held_call()
        self.ask = "allowed"
        self.execute.stopping.set()
        self.assertEqual(self.poll().status, "working")
        self.assertEqual((self.claims(), self.called), (0, []))
        self.execute.stopping.clear()
        self.poll()
        self.assertEqual(len(self.called), 1)

    # -- cancel

    def test_a_cancel_before_the_claim_takes_the_ask_back(self):
        for ask in ("pending", "allowed"):
            with self.subTest(ask=ask):
                self.ask = ask
                self.held_call()
                self.assertIsNone(self.execute.cancel_task(TOKEN, CLIENT))
                self.assertEqual(self.ask, "withdrawn")
                task = self.poll()
                self.assertEqual((task.status, task.result), ("cancelled", None))
                # Acknowledged again: withdrawing twice is harmless.
                self.execute.cancel_task(TOKEN, CLIENT)
        self.assertEqual(self.called, [])

    def test_a_cancel_after_the_claim_is_acknowledged_and_the_call_completes(self):
        self.held_call()
        self.ask = "allowed"
        _, call = self.execute.poll_task(TOKEN, CLIENT)
        self.assertIsNone(self.execute.cancel_task(TOKEN, CLIENT))
        call()
        self.assertEqual(self.said(self.poll()), "opened")
        self.assertIsNone(self.execute.cancel_task(TOKEN, CLIENT))
        self.assertEqual(self.poll().status, "completed")

    def test_a_cancel_with_no_verdict_is_an_error_saying_the_question_may_stand(self):
        self.held_call()
        for failure in (self.execute.discovery.DiscoveryError("down"),
                        self.execute.Unanswered("timed out"), {"detail": "a 500"}):
            with self.subTest(failure=failure):
                self.failures = [failure]
                self.assertIn("the question may still stand", self.assert_refused(
                    -32603, self.execute.cancel_task, TOKEN, CLIENT))
        self.assertEqual(self.poll().status, "working")

    # -- no usable answer

    def test_a_lost_claim_is_recorded_once_and_the_task_goes_on(self):
        lost = (self.execute.Unanswered("TimeoutError: timed out"), {"detail": "a 500"})
        for failure in lost:
            with self.subTest(failure=failure):
                self.rows.clear()
                self.ask = "pending"
                self.execute.call_tasks.clear()
                self.held_call()
                self.failures = [failure] * 3
                for _ in range(3):
                    self.assertEqual(self.poll().status, "working")
                [row] = self.rows
                self.assertEqual((row["status"], row["resume_token"], row["client"]),
                                 ("transport-error", TOKEN, CLIENT))
                self.assertIn("the approval may be spent", row["reason"])
                self.ask = "spent"
                task = self.poll()
                self.assertEqual(task.status, "completed")
                self.assertIn("may have been spent by that claim without its call "
                              "running", self.said(task))
                self.assertEqual(len(self.rows), 1)
        self.assertEqual(self.called, [])

    def test_a_denial_after_a_lost_claim_blames_no_earlier_claim(self):
        # The ask was refused, so the claim that got no answer cannot have spent it.
        self.held_call()
        self.failures = [self.execute.Unanswered("lost")]
        self.poll()
        self.ask = "denied"
        said = self.said(self.poll())
        self.assertIn("Nothing ran.", said)
        self.assertNotIn("earlier claim", said)

    def test_a_lost_claim_is_forgotten_once_a_later_one_is_granted(self):
        self.held_call()
        self.failures = [self.execute.Unanswered("lost")]
        self.poll()
        self.ask = "allowed"
        self.poll()
        self.execute.call_tasks.clear()
        self.assertNotIn("earlier claim", self.said(self.poll()))

    def test_a_claim_lost_again_after_a_pending_answer_is_recorded_again(self):
        # The pending answer showed the first had spent nothing; this one may have.
        self.held_call()
        for _ in range(2):
            self.failures = [self.execute.Unanswered("lost")]
            self.poll()
            self.poll()
        self.assertEqual(len(self.rows), 2)

    def test_another_clients_lost_claim_does_not_hide_the_owners(self):
        self.held_call()
        self.failures = [self.execute.Unanswered("lost")] * 2
        self.poll(client=self.OTHER)
        self.poll()
        self.assertEqual([row["client"] for row in self.rows], [self.OTHER, CLIENT])

    def test_a_claim_never_delivered_is_no_loss(self):
        self.held_call()
        self.ask = "allowed"
        self.failures = [self.execute.discovery.DiscoveryError("refused")]
        self.assertEqual(self.poll().status, "working")
        self.assertEqual(self.rows, [])
        self.poll()
        self.assertEqual(self.said(self.poll()), "opened")

    def test_a_poll_only_accepts_a_true_ok_flag_as_a_grant(self):
        grant = {"status": "allowed", "server": "mcp-github",
                 "tool": "create_pr", "args_json": '{"id":"1a"}',
                 "run_first": False, "result_sha256": None}
        for ok in (1, "true", "false"):
            with self.subTest(ok=ok):
                self.rows.clear()
                self.called.clear()
                self.execute.call_tasks.clear()
                self.held_call()
                self.failures = [{**grant, "ok": ok}]
                self.assertEqual(self.poll().status, "working")
                self.assertEqual(self.called, [])
                [row] = self.rows
                self.assertEqual((row["status"], row["resume_token"], row["client"]),
                                 ("transport-error", TOKEN, CLIENT))
                self.assertIn("a reply with no verdict in it", row["reason"])
                # Pending clears the unsettled mark for the next subtest.
                self.assertEqual(self.poll().status, "working")

    # -- whose

    def test_another_clients_id_is_unknown_and_its_owners_task_untouched(self):
        self.held_call()
        for label in ("waiting", "approved", "running", "finished"):
            with self.subTest(label):
                if label == "approved":
                    self.ask = "allowed"
                elif label == "running":
                    _, call = self.execute.poll_task(TOKEN, CLIENT)
                elif label == "finished":
                    call()
                before = self.ask
                for ask in (self.execute.poll_task, self.execute.cancel_task):
                    self.assertEqual(
                        self.assert_refused(-32602, ask, TOKEN, self.OTHER),
                        "no task with this id is known here")
                self.assertEqual(self.ask, before)
        self.assertEqual(len(self.called), 1)
        self.assertEqual(self.said(self.poll()), "opened")

    def test_a_lost_claim_of_an_id_that_proves_unknown_is_forgotten(self):
        for _ in range(2):
            self.failures = [self.execute.Unanswered("lost")]
            self.assertEqual(self.execute.poll_task(TOKEN, self.OTHER)[0].status,
                             "working")
            self.assert_refused(-32602, self.execute.poll_task, TOKEN, self.OTHER)
        # Recorded afresh the second time, so the first was not remembered.
        self.assertEqual(len(self.rows), 2)

    def test_an_id_of_another_shape_never_reaches_the_bridge(self):
        for bad in ("", "x", TOKEN[:-1], TOKEN + "0", TOKEN + "\n", " " + TOKEN,
                    "../" + TOKEN, "A" * 32):
            for ask in (self.execute.poll_task, self.execute.cancel_task):
                with self.subTest(bad=bad, ask=ask.__name__):
                    self.assert_refused(-32602, ask, bad, CLIENT)
        self.assertEqual(self.asked, [])

    # -- a restart

    def test_a_waiting_task_completes_after_a_restart(self):
        self.held_call()
        self.execute.call_tasks.clear()
        self.ask = "allowed"
        self.poll()
        self.assertEqual(self.said(self.poll()), "opened")

    def test_a_waiting_task_seen_again_after_a_restart_is_kept_from_then_on(self):
        self.held_call()
        self.execute.call_tasks.clear()
        self.poll()
        self.execute.time.time.return_value = NOW + 5
        self.assertEqual(self.poll(), (TOKEN, "working", NOW, NOW, self.WAITING, None))

    def test_a_refused_task_was_last_updated_when_the_refusal_was_seen(self):
        self.held_call()
        self.execute.time.time.return_value = NOW + 5
        self.ask = "denied"
        task = self.poll()
        self.assertEqual((task.created, task.updated), (NOW, NOW + 5))

    def test_a_finished_task_says_after_a_restart_that_it_may_have_run(self):
        self.held_call()
        self.ask = "allowed"
        self.poll()
        self.execute.call_tasks.clear()
        self.assertIn("Its call may have run", self.said(self.poll()))
        self.assertEqual(len(self.called), 1)

    def test_after_a_restart_with_governance_gone_a_poll_still_answers_whole(self):
        for failure in (self.execute.discovery.DiscoveryError("down"),
                        self.execute.Unanswered("lost")):
            self.failures = [failure]
            self.assertEqual(self.poll(),
                             (TOKEN, "working", NOW, NOW, self.WAITING, None))

    # -- run first

    def hold_first(self, **over):
        self.ran_first = True
        self.reply = sse(HELD_RESULT)
        self.replies["authorize"] = {**self.replies["authorize"],
                                     "decision": "run_first", "run_first": True, **over}
        return self.held_call()

    def test_a_call_run_first_is_a_task_and_its_held_bytes_are_released(self):
        self.assertEqual(self.hold_first().message, self.WAITING)
        self.assertEqual(len(self.called), 1)
        self.assertEqual(self.poll().status, "working")
        self.ask = "allowed"
        self.poll()
        self.assertEqual(self.poll().result.wire, self.wire())
        self.assertEqual(len(self.called), 1)
        self.assertEqual([row["disposition"] for row in self.rows], ["held", "released"])

    def test_a_joined_run_first_ask_is_a_task_too(self):
        self.replies["authorize"] = {**self.replies["authorize"], "run_first": True,
                                     "joined": True}
        self.assertEqual(self.held_call().message, self.WAITING)
        self.assertEqual(self.called, [])

    def test_a_run_first_report_that_got_no_answer_is_a_task_and_a_refused_one_not(self):
        self.replies["result"] = self.execute.Unanswered("lost")
        self.assertEqual(self.hold_first().message, self.WAITING)
        for reply in (self.execute.discovery.DiscoveryError("down"),
                      {"ok": False, "detail": "retired"}):
            with self.subTest(reply=reply):
                self.execute.held.clear()
                self.replies["result"] = reply
                self.assertIn("will not reach you", self.text(self.hold_first()))

    def test_a_run_first_result_not_held_is_never_a_task(self):
        for reply in ({"ok": True}, self.execute.Unanswered("lost")):
            with self.subTest(reply=reply), \
                    mock.patch.object(self.execute.held, "MAX_BYTES", 1):
                self.replies["result"] = reply
                self.assertIn("will not reach you", self.text(self.hold_first()))

    def test_a_refused_call_run_first_is_discarded_and_said_to_have_been_made(self):
        self.hold_first()
        self.ask = "denied"
        text = self.said(self.poll())
        self.assertIn("The call was made when it was raised; its held result is "
                      "discarded", text)
        self.assertNotIn("Nothing ran", text)
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))

    def test_a_cancel_discards_what_was_held(self):
        self.hold_first()
        self.execute.cancel_task(TOKEN, CLIENT)
        self.assertFalse(self.execute.held.holds(TOKEN, CLIENT))
        self.assertEqual(self.rows[-1]["disposition"], "discarded")

    def test_a_claim_lost_to_another_leaves_the_winner_its_held_result(self):
        # The winner's release may not have taken it yet, whichever of the two won.
        self.hold_first()
        self.ask = "allowed"
        _, call = self.execute.poll_task(TOKEN, CLIENT)
        self.assertEqual(self.text(self.resume()), self.FOLLOWED)
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))
        call()
        self.assertEqual(self.poll().result.wire, self.wire())
        self.execute.call_tasks.clear()
        self.hold_first()
        self.ask = "spent"
        self.assertIn(self.execute.MADE_OR_REFUSED, self.said(self.poll()))
        self.assertTrue(self.execute.held.holds(TOKEN, CLIENT))

    def test_a_poll_after_a_resume_released_a_held_result_does_not_deny_it(self):
        self.hold_first()
        self.ask = "allowed"
        self.assertEqual(self.resume().wire, self.wire())
        said = self.said(self.poll())
        self.assertIn(f" {self.execute.MADE_OR_REFUSED}.{self.SPENT}", said)
        self.assertNotIn("will reach you", said)

    def test_a_poll_of_a_run_first_ask_after_a_lost_claim_speaks_of_its_result(self):
        for held, marker, made in ((True, True, self.execute.MADE_OR_REFUSED),
                                   (True, False, "Its call may have run"),
                                   (False, True, self.execute.MADE_OR_REFUSED)):
            with self.subTest(held=held, marker=marker):
                self.execute.held.clear()
                self.execute.call_tasks.clear()
                self.ask = "pending"
                self.hold_first()
                if not held:
                    # As after a restart.
                    self.execute.held.clear()
                    self.execute.call_tasks.clear()
                self.failures = [self.execute.Unanswered("lost")]
                self.poll()
                self.ask, self.ran_first = "spent", marker
                self.assertEqual(
                    self.said(self.poll()),
                    f"{CLAIMED}. An earlier claim of it got no usable answer, so it may "
                    f"have been spent by that claim without its held result being "
                    f"released. {made}.{self.SPENT}{RunFirstTests.SPENT_TAIL.lstrip()}")
                self.assertEqual(self.execute.held.holds(TOKEN, CLIENT), held)

    def test_a_poll_and_a_cancel_drop_what_is_due(self):
        for ask in (self.execute.poll_task, self.execute.cancel_task):
            with self.subTest(ask=ask.__name__):
                self.execute.held.clear()
                self.ask = "pending"
                self.execute.held.put("e" * 32, self.execute.held.Held(
                    b"{}", "", "ok", None, "mcp-github", "create_pr", CLIENT, NOW - 1))
                ask(TOKEN, CLIENT)
                self.assertFalse(self.execute.held.holds("e" * 32, CLIENT))


class HeldViewTests(unittest.TestCase):
    """``execute._view``: what the card is sent of a held result."""

    def setUp(self):
        self.execute = load_execute()

    def test_text_blocks_join_and_other_blocks_are_named(self):
        self.assertEqual(self.execute._view({"content": [
            {"type": "text", "text": "a"}, {"type": "image", "data": "x"},
            {"type": "text", "text": "b"}, "odd", {"text": 5}]}),
            ("a\n[a image block]\nb\n[a non-text block]\n[a non-text block]", True))
        self.assertEqual(self.execute._view({}), ("", False))

    def test_a_view_is_partial_when_anything_released_goes_unshown(self):
        text = {"type": "text", "text": "a"}
        whole = {"content": [text, text], "isError": True}
        self.assertEqual(self.execute._view(whole), ("a\na", False))
        for name, result in (
                ("structuredContent", {**whole, "structuredContent": {"x": 1}}),
                ("_meta", {**whole, "_meta": {}}),
                ("a block's annotations", {"content": [{**text, "annotations": {}}]}),
                ("a resource block", {"content": [text, {"type": "resource",
                                                         "resource": {}}]})):
            with self.subTest(name):
                self.assertTrue(self.execute._view(result)[1])

    FILE: ClassVar[dict] = {"uri": "repo://acme/widgets/README.md", "mimeType": "text/markdown",
                            "text": "# Widgets\nBuild them."}

    def test_a_resource_with_text_shows_its_text_under_its_name(self):
        # mcp-github's get_file_contents: a note in a text block, the file in a
        # resource. The view is the file, or the card shows nothing of what was read.
        result = {"content": [{"type": "text", "text": "successfully downloaded"},
                              {"type": "resource", "resource": self.FILE}]}
        self.assertEqual(self.execute._view(result),
                         ("successfully downloaded\n[resource repo://acme/widgets/"
                          "README.md (text/markdown)]\n# Widgets\nBuild them.", False))
        bare = {"content": [{"type": "resource", "resource": {"text": "x"}}]}
        self.assertEqual(self.execute._view(bare), ("[resource (no uri)]\nx", False))

    def test_a_long_resource_text_is_cut_and_says_so(self):
        cap = self.execute.HELD_VIEW_MAX
        header = "[resource repo://acme/widgets/README.md (text/markdown)]\n"
        for size, cut in ((cap - len(header), False), (cap - len(header) + 1, True)):
            with self.subTest(size=size):
                view = self.execute._view({"content": [{"type": "resource", "resource": {
                    **self.FILE, "text": "y" * size}}]})
                self.assertEqual(view, ((header + "y" * size)[:cap], cut))

    def test_a_binary_or_odd_resource_is_named_and_partial(self):
        for name, resource, shown in (
                ("blob", {"uri": "repo://acme/logo.png", "mimeType": "image/png",
                          "blob": "aGVsbG8="},
                 "[a binary resource repo://acme/logo.png (image/png), 8 characters of "
                 "base64, not shown]"),
                ("neither", {"uri": "repo://acme/x"},
                 "[a resource repo://acme/x with neither text nor a blob]"),
                ("not an object", "odd", "[a resource block with no resource in it]"),
                ("text and blob", {**self.FILE, "blob": "eA=="},
                 "[resource repo://acme/widgets/README.md (text/markdown)]\n"
                 "# Widgets\nBuild them."),
                ("an extra key", {**self.FILE, "_meta": {}},
                 "[resource repo://acme/widgets/README.md (text/markdown)]\n"
                 "# Widgets\nBuild them.")):
            with self.subTest(name):
                self.assertEqual(self.execute._view(
                    {"content": [{"type": "resource", "resource": resource}]}),
                    (shown, True))
        # The block's own annotations are released and not shown.
        self.assertTrue(self.execute._view({"content": [
            {"type": "resource", "resource": self.FILE, "annotations": {}}]})[1])

    def test_the_cut_counts_separators_and_looks_past_an_exact_fit(self):
        cap = self.execute.HELD_VIEW_MAX
        first = {"type": "text", "text": "x" * (cap - 2)}
        one, none = {"type": "text", "text": "y"}, {"type": "text", "text": ""}
        whole = "x" * (cap - 2) + "\ny"
        for name, blocks, shown in (
                ("an exact fit", [first, one], (whole, False)),
                ("an empty block after it", [first, one, none], (whole, True)),
                ("an exact fit whose last block is unshown in part",
                 [first, {**one, "annotations": {}}], (whole, True)),
                ("separators alone", [none] * (cap + 1), ("\n" * cap, False)),
                ("one separator more", [none] * (cap + 2), ("\n" * cap, True))):
            with self.subTest(name):
                self.assertEqual(self.execute._view({"content": blocks}), shown)

    def test_no_block_past_the_cut_is_visited(self):
        seen = []

        class Blocks(list):
            def __iter__(self):
                for block in super().__iter__():
                    seen.append(block)
                    yield block

        cap = self.execute.HELD_VIEW_MAX
        for block in ({}, {"type": "text", "text": ""}, {"type": "resource"}):
            with self.subTest(block):
                seen.clear()
                self.assertTrue(self.execute._view({"content": Blocks([block] * 20_000)})[1])
                self.assertLessEqual(len(seen), cap + 2)

    def test_a_long_text_is_cut_and_says_so(self):
        cap = self.execute.HELD_VIEW_MAX
        self.assertEqual(self.execute._view({"content": [{"type": "text",
                                                          "text": "x" * cap}]}),
                         ("x" * cap, False))
        self.assertEqual(self.execute._view({"content": [{"type": "text",
                                                          "text": "x" * (cap + 1)}]}),
                         ("x" * cap, True))


class HeldMapTests(unittest.TestCase):
    """``held``: bounded in entries and in bytes, and each entry taken once."""

    def setUp(self):
        self.held = load_execute().held
        self.held.clear()
        self.addCleanup(self.held.clear)

    def entry(self, size=10, drop_at=100.0):
        return self.held.Held(b"x" * size, "s", "ok", None, "srv", "tool", None, drop_at)

    def test_entries_are_bounded(self):
        with mock.patch.object(self.held, "MAX_ENTRIES", 2):
            self.assertTrue(self.held.put("a", self.entry()))
            self.assertTrue(self.held.put("b", self.entry()))
            self.assertFalse(self.held.put("c", self.entry()))
        self.assertFalse(self.held.holds("c", None))

    def test_bytes_are_bounded(self):
        with mock.patch.object(self.held, "MAX_BYTES", 25):
            self.assertTrue(self.held.put("a", self.entry(10)))
            self.assertTrue(self.held.put("b", self.entry(15)))
            self.assertFalse(self.held.put("c", self.entry(1)))
        with mock.patch.object(self.held, "MAX_BYTES", 9):
            self.held.clear()
            self.assertFalse(self.held.put("a", self.entry(10)))

    def test_a_token_holds_one_result(self):
        self.assertTrue(self.held.put("a", self.entry()))
        self.assertFalse(self.held.put("a", self.entry(1)))
        self.assertEqual(len(self.held.take("a", None).wire), 10)
        self.assertIsNone(self.held.take("a", None))

    def test_due_takes_only_what_has_passed(self):
        self.held.put("early", self.entry(drop_at=10.0))
        self.held.put("late", self.entry(drop_at=20.0))
        self.assertEqual([token for token, _ in self.held.due(10.0)], ["early"])
        self.assertEqual(self.held.due(10.0), [])
        self.assertTrue(self.held.holds("late", None))


class ResumeWaitTests(ExecutionTestCase):
    """`resume_tool_call` may wait for the human, and waiting changes nothing else.

    The wait is a tool call that takes a while, which is the only mechanism every MCP
    client already has — no backgrounding, no server-initiated request, nothing to
    negotiate. So the same code path answers a client that can wait and one that
    cannot, and WHICH happens is the agent's choice: only the agent knows whether it
    has other work while a human decides.

    Governance is untouched by all of it. Every assertion below is about latency and
    about the number of times a free question gets asked."""

    ID = "a" * 32

    def setUp(self):
        super().setUp()
        # Real sleeps, shrunk: the loop's arithmetic is what is under test, and a
        # faked clock would test the fake. Rebound on the module that READS them.
        self.execute.RESUME_POLL_INTERVAL = 0.01
        self.execute.MAX_RESUME_WAIT = 0.2

    def _answers(self, *sequence):
        """Claim answers in order, the last one repeating."""
        self.seen = []
        remaining = list(sequence)

        def ask_control(path, payload):
            self.seen.append(path)
            return remaining.pop(0) if len(remaining) > 1 else remaining[0]

        self.execute._ask_control = ask_control

    def test_no_wait_asks_once_and_returns_what_it_found(self):
        self._answers({"ok": False, "status": "pending"})
        result = self.execute.resume({"resume_token": self.ID}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertIn("Still waiting on a human", self.text(result))

    def test_a_wait_stops_the_moment_the_human_answers(self):
        self._answers({"ok": False, "status": "pending"},
                      {"ok": False, "status": "pending"},
                      {"ok": True, "server": "mcp-github", "tool": "get_issue",
                       "args_json": '{"owner":"o"}'})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        # Ran, rather than reported — and it did not sit out the rest of the wait.
        self.assertEqual(len(self.called), 1)
        self.assertNotIn("Still waiting", self.text(result))
        self.assertEqual(len(self.seen), 3)

    def test_a_terminal_answer_ends_the_wait_immediately(self):
        # A denial does not become an approval by being asked again, so waiting on
        # one would be the loop spending a human's decision time on nothing.
        self._answers({"ok": False, "terminal": True, "status": "denied"})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertIn("A human refused this request", self.text(result))

    def test_a_policy_refusal_ends_the_wait_while_the_ask_is_still_pending(self):
        # A terminal answer ends the wait whatever status it names, `pending` included.
        self._answers({"ok": False, "terminal": True, "status": "pending",
                       "detail": "not releasable (server disabled)"})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertIn("final", self.text(result))

    def test_an_answer_with_no_verdict_ends_the_wait_immediately(self):
        self._answers({"detail": "Internal Server Error"})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertNotIn("Still waiting", self.text(result))

    def test_an_unanswered_wait_ends_in_exactly_the_no_wait_answer(self):
        self._answers({"ok": False, "status": "pending"})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 0.05}, "172.30.0.2")
        self.assertGreater(len(self.seen), 1)
        self.assertIn("Still waiting on a human", self.text(result))
        self.assertIn("Waited 0.05s", self.text(result))
        self.assertFalse(result["isError"])

    def test_the_wait_is_clamped_to_the_servers_ceiling(self):
        # The agent does not have to know the cap, so asking past it is not an error.
        self.assertEqual(self.execute._resume_wait({"wait_seconds": 9999}), 0.2)
        self.assertEqual(self.execute._resume_wait({"wait_seconds": -5}), 0.0)

    def test_an_unreadable_wait_means_do_not_wait(self):
        # The behaviour of every caller that never heard of the parameter. It buys
        # latency and decides nothing, so refusing a resumption over it would cost a
        # round trip to say something the agent can do nothing with.
        for value in ("45", None, True, [45], {}):
            with self.subTest(value=value):
                self.assertEqual(self.execute._resume_wait({"wait_seconds": value}), 0.0)
        self.assertEqual(self.execute._resume_wait({}), 0.0)
        self.assertEqual(self.execute._resume_wait("not a dict"), 0.0)

    def _stop_after_first_claim(self) -> threading.Thread:
        asked = threading.Event()
        self.seen = []

        def ask_control(path, payload):
            self.seen.append(path)
            asked.set()
            return {"ok": False, "status": "pending"}

        self.execute._ask_control = ask_control

        def setter():
            if asked.wait(2.0):
                time.sleep(0.02)
                self.execute.stopping.set()

        thread = threading.Thread(target=setter, daemon=True)
        thread.start()
        return thread

    def test_stopping_mid_wait_ends_early_with_stopping_text(self):
        self.addCleanup(self.execute.stopping.clear)
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        thread = self._stop_after_first_claim()
        started = time.monotonic()
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2")
        elapsed = time.monotonic() - started
        thread.join(timeout=2.0)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(self.seen), 1)
        self.assertFalse(result["isError"])
        self.assertEqual(
            self.text(result),
            f"Still waiting on a human for {self.ID}. Nothing has run. "
            f"The gateway is stopping, so the wait ended early; nothing about "
            f"the token changed. Come back with the same token once the "
            f"gateway is back — do not call the tool again, which cannot finish "
            f"this one and, with any change in the arguments, raises a second "
            f"question for the same person. Pass wait_seconds to have this call "
            f"block until the answer arrives, up to 10s, if you have nothing else "
            f"to do meanwhile. If you no longer want the call, withdraw_tool_call "
            f"takes the question back.")

    def test_stopping_mid_wait_notes_held_result_does_not_survive_restart(self):
        self.addCleanup(self.execute.stopping.clear)
        self.addCleanup(self.execute.held.take, self.ID, "172.30.0.2")
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        self.execute.held.put(
            self.ID,
            self.execute.held.Held(
                b'{"content":[]}', "s", "ok", None,
                "mcp-github", "create_pr", "172.30.0.2", time.time() + 60))
        thread = self._stop_after_first_claim()
        started = time.monotonic()
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2")
        elapsed = time.monotonic() - started
        thread.join(timeout=2.0)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(self.seen), 1)
        self.assertFalse(result["isError"])
        self.assertEqual(
            self.text(result),
            f"Still waiting on a human for {self.ID}. The call was made when it "
            f"was raised, and its result is held; none of it has reached you. "
            f"The gateway is stopping, so the wait ended early; nothing about "
            f"the token changed. That held result is in memory only and will not "
            f"survive the restart. Come back with the same token once the "
            f"gateway is back — do not call the tool again, which cannot finish "
            f"this one and, with any change in the arguments, raises a second "
            f"question for the same person. Pass wait_seconds to have this call "
            f"block until the answer arrives, up to 10s, if you have nothing else "
            f"to do meanwhile. If you no longer want the call, withdraw_tool_call "
            f"takes the question back.")

    def test_stopping_mid_wait_run_first_without_held_omits_restart_warning(self):
        self.addCleanup(self.execute.stopping.clear)
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        self.execute.stopping.set()
        self._answers({"ok": False, "status": "pending", "run_first": True})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertFalse(result["isError"])
        self.assertEqual(
            self.text(result),
            f"Still waiting on a human for {self.ID}. "
            f"{self.execute.MADE_OR_REFUSED}; none of it has reached you. "
            f"The gateway is stopping, so the wait ended early; nothing about "
            f"the token changed. Come back with the same token once the "
            f"gateway is back — do not call the tool again, which cannot finish "
            f"this one and, with any change in the arguments, raises a second "
            f"question for the same person. Pass wait_seconds to have this call "
            f"block until the answer arrives, up to 10s, if you have nothing else "
            f"to do meanwhile. If you no longer want the call, withdraw_tool_call "
            f"takes the question back.")

    def test_stopping_already_set_asks_once_and_returns_stopping_text(self):
        self.addCleanup(self.execute.stopping.clear)
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        self.execute.stopping.set()
        self._answers({"ok": False, "status": "pending"})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertFalse(result["isError"])
        self.assertEqual(
            self.text(result),
            f"Still waiting on a human for {self.ID}. Nothing has run. "
            f"The gateway is stopping, so the wait ended early; nothing about "
            f"the token changed. Come back with the same token once the "
            f"gateway is back — do not call the tool again, which cannot finish "
            f"this one and, with any change in the arguments, raises a second "
            f"question for the same person. Pass wait_seconds to have this call "
            f"block until the answer arrives, up to 10s, if you have nothing else "
            f"to do meanwhile. If you no longer want the call, withdraw_tool_call "
            f"takes the question back.")

        self._answers({"ok": False, "status": "pending"})
        zero = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 0}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertFalse(zero["isError"])
        self.assertEqual(
            self.text(zero),
            f"Still waiting on a human for {self.ID}. Nothing has run. "
            f"Come back with the same token later — do not call the tool again, "
            f"which cannot finish this one and, with any change in the arguments, "
            f"raises a second question for the same person. Pass wait_seconds to "
            f"have this call block until the answer arrives, up to 10s, if you "
            f"have nothing else to do meanwhile. If you no longer want the call, "
            f"withdraw_tool_call takes the question back.")

    def test_invalid_poll_interval_raises_value_error(self):
        for bad in (float("nan"), -0.1, float("-inf")):
            with self.subTest(bad=bad):
                self.execute.RESUME_POLL_INTERVAL = bad
                self._answers({"ok": False, "status": "pending"})
                with self.assertRaises(ValueError):
                    self.execute.resume(
                        {"resume_token": self.ID, "wait_seconds": 0.1}, "172.30.0.2")
                self.assertEqual(len(self.seen), 1)

    def test_stopping_during_in_flight_claim_still_runs_approved_call(self):
        self.addCleanup(self.execute.stopping.clear)
        self.seen = []

        def ask_control(path, payload):
            self.seen.append(path)
            self.execute.stopping.set()
            return {"ok": True, "server": "mcp-github", "tool": "get_issue",
                    "args_json": '{"owner":"o"}'}

        self.execute._ask_control = ask_control
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2")
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(len(self.called), 1)
        self.assertEqual(self.text(result), "the issue")

    def _disconnected_text(self) -> str:
        return (f"The client disconnected, so this resume claimed nothing and "
                f"nothing about {self.ID} changed.")

    def _pause_sets(self, on_pause):
        class FakeStopping:
            def wait(self, _timeout):
                on_pause()
                return False

        return mock.patch.object(self.execute, "stopping", FakeStopping())

    def test_client_disconnect_after_pending_claim_stops_before_next_claim(self):
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        self._answers({"ok": False, "status": "pending"},
                      {"ok": True, "server": "mcp-github", "tool": "get_issue",
                       "args_json": '{"owner":"o"}'})
        state = {"gone": False}
        recorded = []
        with self._pause_sets(lambda: state.__setitem__("gone", True)), \
                mock.patch.object(self.execute.outcomes, "record",
                                  lambda *a, **k: recorded.append((a, k))):
            result = self.execute.resume(
                {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2",
                disconnected=lambda: state["gone"])
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.called, [])
        self.assertEqual(recorded, [])
        self.assertFalse(result["isError"])
        self.assertEqual(self.text(result), self._disconnected_text())

    def test_client_gone_before_first_claim_makes_no_claim(self):
        self._answers({"ok": True, "server": "mcp-github", "tool": "get_issue",
                       "args_json": '{"owner":"o"}'})
        for wait_seconds in (5, 0, None):
            with self.subTest(wait_seconds=wait_seconds):
                args = {"resume_token": self.ID}
                if wait_seconds is not None:
                    args["wait_seconds"] = wait_seconds
                recorded = []
                with mock.patch.object(self.execute.outcomes, "record",
                                       lambda *a, **k: recorded.append((a, k))):
                    result = self.execute.resume(
                        args, "172.30.0.2", disconnected=lambda: True)
                self.assertEqual(self.seen, [])
                self.assertEqual(self.called, [])
                self.assertEqual(recorded, [])
                self.assertFalse(result["isError"])
                self.assertEqual(self.text(result), self._disconnected_text())

    def test_client_disconnect_during_approved_claim_runs_and_records(self):
        self.seen = []
        state = {"gone": False}
        recorded = []

        def ask_control(path, _payload):
            self.seen.append(path)
            state["gone"] = True
            return {"ok": True, "server": "mcp-github", "tool": "get_issue",
                    "args_json": '{"owner":"o"}'}

        self.execute._ask_control = ask_control
        with mock.patch.object(self.execute.outcomes, "record",
                               lambda *a, **k: recorded.append((a, k))):
            result = self.execute.resume(
                {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2",
                disconnected=lambda: state["gone"])
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(len(self.called), 1)
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0][0][0], "ok")
        self.assertEqual(self.text(result), "the issue")

    def test_run_first_client_disconnect_keeps_held_result_for_later_resume(self):
        self.addCleanup(self.execute.held.take, self.ID, "172.30.0.2")
        self.execute.MAX_RESUME_WAIT = 10.0
        self.execute.RESUME_POLL_INTERVAL = 5.0
        wire = b'{"content":[{"type":"text","text":"held body"}],"isError":false}'
        digest = hashlib.sha256(wire).hexdigest()
        self.execute.held.put(
            self.ID,
            self.execute.held.Held(
                wire, digest, "ok", None,
                "mcp-github", "get_issue", "172.30.0.2", time.time() + 60))
        approved = {"ok": True, "server": "mcp-github", "tool": "get_issue",
                    "run_first": True, "result_sha256": digest}
        self._answers({"ok": False, "status": "pending", "run_first": True}, approved)
        state = {"gone": False}
        recorded = []
        with self._pause_sets(lambda: state.__setitem__("gone", True)), \
                mock.patch.object(self.execute.outcomes, "record",
                                  lambda *a, **k: recorded.append((a, k))):
            first = self.execute.resume(
                {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2",
                disconnected=lambda: state["gone"])
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.called, [])
        self.assertEqual(recorded, [])
        self.assertFalse(first["isError"])
        self.assertEqual(self.text(first), self._disconnected_text())
        self.assertTrue(self.execute.held.holds(self.ID, "172.30.0.2"))

        self._answers(approved)
        with mock.patch.object(self.execute.outcomes, "record",
                               lambda *a, **k: recorded.append((a, k))):
            second = self.execute.resume(
                {"resume_token": self.ID, "wait_seconds": 10}, "172.30.0.2",
                disconnected=lambda: False)
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.called, [])
        self.assertEqual(self.text(second), "held body")
        self.assertFalse(self.execute.held.holds(self.ID, "172.30.0.2"))
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0][1].get("disposition"), "released")

    def test_connected_client_wait_claims_and_answers_as_today(self):
        self._answers({"ok": False, "status": "pending"},
                      {"ok": False, "status": "pending"},
                      {"ok": True, "server": "mcp-github", "tool": "get_issue",
                       "args_json": '{"owner":"o"}'})
        result = self.execute.resume(
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2",
            disconnected=lambda: False)
        self.assertEqual(len(self.seen), 3)
        self.assertEqual(len(self.called), 1)
        self.assertNotIn("Still waiting", self.text(result))
        self.assertEqual(self.text(result), "the issue")

    def test_call_passes_disconnected_to_resume_only(self):
        self._answers({"ok": True, "server": "mcp-github", "tool": "get_issue",
                       "args_json": '{"owner":"o"}'})
        probes = []

        def probe():
            probes.append(1)
            return True

        result = self.execute.call(
            self.execute.surface.RESUME_TOOL,
            {"resume_token": self.ID, "wait_seconds": 5}, "172.30.0.2",
            disconnected=probe)
        self.assertEqual(probes, [1])
        self.assertEqual(self.seen, [])
        self.assertFalse(result["isError"])
        self.assertEqual(self.text(result), self._disconnected_text())

        def must_not_call():
            raise AssertionError("disconnected must only be called by resume")

        self._answers({"ok": True})
        self.execute.call(
            self.execute.surface.WITHDRAW_TOOL, {"resume_token": self.ID},
            "172.30.0.2", disconnected=must_not_call)
        self.assertEqual(self.seen, [f"/tool/asks/{self.ID}/withdraw"])

        self._answers({"decision": "allow", "reason": "ok"})
        self.execute.call(
            "mcp-github__get_issue", {}, "172.30.0.2", disconnected=must_not_call)
        self.assertEqual(self.seen, ["/tool/authorize"])


class NonCanonicalNameTests(unittest.TestCase):
    """A name the control plane would normalise never reaches it."""

    def test_a_padded_name_is_refused_before_governance_is_asked(self):
        execute = load_execute()
        execute._ask_control = mock.Mock(side_effect=AssertionError("must not ask"))
        for name in ("mcp-github__get_issue ", "MCP-GITHUB__get_issue",
                     # `$` matches before a final newline, so these got through.
                     "mcp-github__get_issue\n", "mcp-github\n__get_issue"):
            with self.subTest(name=name):
                result = execute.call(name, {"owner": "o"}, "172.30.0.2")
                self.assertTrue(result["isError"])
                self.assertIn("not a tool on this gateway", result["content"][0]["text"])


class ControlAnswerTests(unittest.TestCase):
    """Where "never delivered" ends and "delivered, no usable answer" begins.

    Against the real urllib over loopback, because the line is urllib's — it wraps a
    failure to connect or send in ``URLError`` and nothing after — and a stub would
    only restate this file's belief about that. Each server records the request it
    received, so "delivered" is asserted rather than assumed."""

    def setUp(self):
        self.execute = load_execute({"GATEWAY_DECIDE_TIMEOUT": "0.5"})
        self.received: list[dict] = []

    def _serve(self, respond):
        """One connection on loopback: read the whole request, record its body, then
        ``respond(conn)``."""
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def run():
            conn, _ = listener.accept()
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(65536)
                head, _, body = data.partition(b"\r\n\r\n")
                length = int(re.search(rb"(?i)content-length: *(\d+)", head).group(1))
                while len(body) < length:
                    body += conn.recv(65536)
                self.received.append(json.loads(body))
                respond(conn)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.execute.CONTROL_URL = f"http://127.0.0.1:{listener.getsockname()[1]}"

    def ask(self):
        return self.execute._ask_control("/tool/asks/x/claim", {"client": "c"})

    def test_a_refused_connection_is_not_delivered(self):
        # A port nothing listens on: the one failure after which the approval is
        # certainly untouched.
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        # Not every stack refuses it: under WSL2's mirrored networking the connect
        # succeeds and the request is then reset (NOTES.md), which `Unanswered` rightly
        # reads as maybe-delivered. There the precondition cannot be produced at all.
        with socket.socket() as raw:
            raw.settimeout(2)
            if raw.connect_ex(("127.0.0.1", port)) == 0:
                self.skipTest("this machine accepts a connection to a closed loopback "
                              "port (WSL2 mirrored networking, see NOTES.md), so a "
                              "refused connection cannot be produced here")
        self.execute.CONTROL_URL = f"http://127.0.0.1:{port}"
        with self.assertRaises(self.execute.discovery.DiscoveryError) as caught:
            self.ask()
        self.assertNotIsInstance(caught.exception, self.execute.Unanswered)

    def test_a_connection_dropped_after_the_request_is_unanswered(self):
        self._serve(lambda conn: None)
        with self.assertRaises(self.execute.Unanswered):
            self.ask()
        self.assertEqual(self.received, [{"client": "c"}])

    def test_a_timeout_after_the_request_is_unanswered(self):
        # The S22 shape: the control plane has the claim and is slow to answer it.
        # The message tells the timeout from the close that follows it, which is
        # `Unanswered` too.
        self._serve(lambda conn: time.sleep(1))
        with self.assertRaisesRegex(self.execute.Unanswered, "^TimeoutError: timed out$"):
            self.ask()
        self.assertEqual(self.received, [{"client": "c"}])

    def test_an_error_page_that_is_not_json_is_unanswered(self):
        # Starlette's own 500 is plain text, and it can follow a claim already written.
        body = b"Internal Server Error"
        self._serve(lambda conn: conn.sendall(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)))
        with self.assertRaises(self.execute.Unanswered):
            self.ask()

    def test_json_that_is_not_an_object_is_unanswered(self):
        # Every caller reads the answer with `.get`; a list would have been a crash
        # inside the gateway rather than an answer it could act on.
        body = b"[]"
        self._serve(lambda conn: conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)))
        with self.assertRaises(self.execute.Unanswered):
            self.ask()

    def test_a_refusal_with_a_json_body_is_an_answer(self):
        body = json.dumps({"ok": False, "status": "pending", "terminal": False}).encode()
        self._serve(lambda conn: conn.sendall(
            b"HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)))
        self.assertEqual(self.ask()["status"], "pending")

    def _reply(self, status: bytes, body: bytes):
        self._serve(lambda conn: conn.sendall(
            b"HTTP/1.1 %s\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
            % (status, len(body), body)))

    @contextlib.contextmanager
    def _refusals(self):
        """The HTTPErrors the dials inside raise, held so that garbage collection cannot
        be what closed one."""
        dial = self.execute.discovery.CONTROL_OPENER.open
        raised = []

        def opened(*args, **kwargs):
            try:
                return dial(*args, **kwargs)
            except urllib.error.HTTPError as exc:
                self.addCleanup(exc.close)
                raised.append(exc)
                raise
        with mock.patch.object(self.execute.discovery.CONTROL_OPENER, "open", opened):
            yield raised

    def test_a_refusal_is_closed(self):
        for body, readable in ((b'{"ok": false}', True), (b"not json", False)):
            with self.subTest(body), self._refusals() as raised:
                self._reply(b"409 Conflict", body)
                if readable:
                    self.assertEqual(self.ask(), {"ok": False})
                else:
                    with self.assertRaises(self.execute.Unanswered):
                        self.ask()
                self.assertTrue(raised.pop().closed)

    def test_a_refusal_whose_body_stalls_is_unanswered_and_closed(self):
        def stall(conn):
            conn.sendall(b"HTTP/1.1 409 Conflict\r\nContent-Length: 20\r\n"
                         b"Connection: close\r\n\r\n{")
            time.sleep(1)
        self._serve(stall)
        with self._refusals() as raised, \
                self.assertRaises(self.execute.Unanswered) as caught:
            self.ask()
        self.assertEqual(str(caught.exception), "HTTP 409 with no readable body")
        # The timeout, not the close that follows it.
        self.assertIsInstance(caught.exception.__cause__, TimeoutError)
        self.assertTrue(raised.pop().closed)

    def test_an_answer_is_read_to_the_cap_and_no_further(self):
        # Valid JSON at both sizes, so only its size can refuse it.
        cap, body = 64, b'{"ok": true}'
        for status, failure in (
                (b"200 OK", "ValueError: the reply passed 64 bytes and was not read further"),
                (b"409 Conflict", "HTTP 409 with no readable body")):
            with self.subTest(status), \
                    mock.patch.object(self.execute.discovery, "CONTROL_REPLY_MAX", cap):
                self._reply(status, body.ljust(cap))
                self.assertEqual(self.ask(), {"ok": True})
                self._reply(status, body.ljust(cap + 1))
                with self.assertRaises(self.execute.Unanswered) as caught:
                    self.ask()
                self.assertEqual(str(caught.exception), failure)

    def test_an_empty_answer_is_an_empty_object(self):
        for status in (b"200 OK", b"409 Conflict"):
            with self.subTest(status):
                self._reply(status, b"")
                self.assertEqual(self.ask(), {})

    def test_an_answer_cut_short_is_unanswered(self):
        # Cut before its first byte it is not `{}`, and cut past its middle what did
        # arrive is no answer, though it parses: http.client counts `length` down as it
        # reads, so the length left is then the smaller number.
        for status in (b"200 OK", b"409 Conflict"):
            for sent in (b"", b'{"ok": true}'):
                with self.subTest(status=status, sent=sent):
                    self._serve(lambda conn, status=status, sent=sent: conn.sendall(
                        b"HTTP/1.1 %s\r\nContent-Length: 15\r\n"
                        b"Connection: close\r\n\r\n%s" % (status, sent)))
                    with self.assertRaises(self.execute.Unanswered):
                        self.ask()

    def test_an_answer_too_deep_to_parse_is_unanswered(self):
        # RecursionError is a RuntimeError, not a ValueError; escaped, it was a 500,
        # and in `resume` a claim that may have spent the grant left no outcome row.
        body = b'"too-deep"'
        for status in (b"200 OK", b"500 Internal Server Error"):
            with self.subTest(status=status):
                self._serve(lambda conn, status=status: conn.sendall(
                    b"HTTP/1.1 %s\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\nConnection: close\r\n\r\n%s"
                    % (status, len(body), body)))
                with mock.patch.object(self.execute.json, "loads",
                                       _recursing_on(body, json.loads)), \
                        self.assertRaises(self.execute.Unanswered):
                    self.ask()


class ControlPlaneProxyTests(unittest.TestCase):
    def test_ask_control_ignores_proxy_environment(self):
        reply = b'{"decision": "allow"}'
        proxy_port, proxy_seen = answering_on_loopback(self, reply)
        control_port, control_seen = answering_on_loopback(self, reply)
        with inherited_proxy(proxy_port):
            # `execute` imports `discovery` by name, and one an earlier test left cached
            # built its opener before the variables were set.
            sys.modules.pop("discovery", None)
            answer = load_execute(
                {"GATEWAY_CONTROL_URL": f"http://127.0.0.1:{control_port}"}
            )._ask_control("/tool/authorize", {"client": "c"})
        self.assertEqual(proxy_seen, [])
        self.assertEqual(control_seen, ["POST /tool/authorize HTTP/1.1"])
        self.assertEqual(answer, {"decision": "allow"})


class UnencodableRequestTests(unittest.TestCase):
    """A request too deep to encode was never sent, so it is not ``Unanswered``.

    Apart from ControlAnswerTests because the line is drawn before urllib: the encode
    runs on a worker thread whose depth limit need not be the event loop's, which
    parsed the arguments it carries."""

    def test_a_payload_too_deep_to_encode_is_not_delivered(self):
        execute = load_execute()
        marker = {"client": "too-deep"}
        with mock.patch.object(execute.json, "dumps",
                               _recursing_on(marker, json.dumps)), \
                mock.patch.object(execute.discovery.CONTROL_OPENER, "open",
                                  side_effect=AssertionError("the request was sent")), \
                self.assertRaises(execute.discovery.DiscoveryError) as caught:
            execute._ask_control("/tool/authorize", marker)
        self.assertNotIsInstance(caught.exception, execute.Unanswered)
        self.assertIn("will fail the same way", str(caught.exception))


class CredentialExpiryExecutionTests(ExecutionTestCase):
    """Per-path behaviour when a server's recorded credential expiry has passed."""

    EXPIRED = (1700000000.0, False)   # 2023-11-14 22:13 UTC
    EXPIRED_TEXT = "2023-11-14 22:13 UTC"
    FUTURE = (4070908800.0, False)    # 2099-01-01 00:00 UTC
    NONE = (None, False)
    UNUSABLE = (None, True)

    def _with_expiry(self, value):
        return mock.patch.object(self.execute.discovery, "credential_expiry",
                                 return_value=value)

    def test_allow_and_pin_expired_ask_governance_dial_nothing_and_record(self):
        for label, answer, want_token in (
            ("allow", {"decision": "allow", "reason": "rule allow"}, None),
            ("pin", {"decision": "allow", "reason": "pin", "call_token": CALL_TOKEN},
             CALL_TOKEN),
        ):
            with self.subTest(label):
                self.asked.clear()
                self.called.clear()
                self.answer = answer
                with self._with_expiry(self.EXPIRED), \
                        mock.patch.object(self.execute.outcomes, "record") as rec:
                    res = self.execute.call("mcp-github__get_issue", {"id": 1},
                                            "172.30.0.5")
                self.assertEqual([p for p, _ in self.asked], ["/tool/authorize"])
                self.assertEqual(self.called, [])
                body = self.unwrap(res)
                self.assertIs(body["isError"], False)
                self.assertEqual(
                    self.text(res),
                    f"Credential needed for mcp-github: the credential for mcp-github "
                    f"expired at {self.EXPIRED_TEXT} (recorded on the host), so "
                    f"get_issue was not called and nothing ran. This is not a refusal "
                    f"and there is nothing to resume — tell the operator to renew the "
                    f"credential for mcp-github (and update its recorded expiry), then "
                    f"call get_issue again once it is renewed.")
                rec.assert_called_once()
                self.assertEqual(rec.call_args.args[:3],
                                 ("credential-needed", "mcp-github", "get_issue"))
                self.assertEqual(rec.call_args.kwargs["call_token"], want_token)
                self.assertEqual(rec.call_args.kwargs["wire"], res.wire)

    def test_deny_still_wins_when_credential_expired(self):
        self.answer = {"decision": "deny", "reason": "blocked by policy"}
        with self._with_expiry(self.EXPIRED), \
                mock.patch.object(self.execute.outcomes, "record") as rec:
            res = self.execute.call("mcp-github__delete_repo", {}, "172.30.0.5")
        self.assertEqual(self.called, [])
        self.assertIs(self.unwrap(res)["isError"], True)
        self.assertIn("Denied:", self.text(res))
        rec.assert_not_called()

    def test_future_none_and_unusable_records_dial_normally(self):
        self.answer = {"decision": "allow", "reason": "rule allow"}
        for label, value in (("future", self.FUTURE), ("none", self.NONE),
                             ("unusable", self.UNUSABLE),
                             ("unusable-with-past-epoch", (1700000000.0, True))):
            with self.subTest(label):
                self.called.clear()
                with self._with_expiry(value):
                    res = self.execute.call("mcp-github__get_issue", {"id": 1},
                                            "172.30.0.5")
                self.assertEqual(len(self.called), 1)
                self.assertEqual(self.text(res), "the issue")

    def test_expiry_at_exact_now_is_expired(self):
        self.answer = {"decision": "allow", "reason": "rule allow"}
        with self._with_expiry(self.EXPIRED), \
                mock.patch.object(self.execute.time, "time",
                                  return_value=self.EXPIRED[0]), \
                mock.patch.object(self.execute.outcomes, "record") as rec:
            res = self.execute.call("mcp-github__get_issue", {"id": 1}, "172.30.0.5")
        self.assertEqual(self.called, [])
        self.assertIs(self.unwrap(res)["isError"], False)
        self.assertIn("Credential needed for mcp-github:", self.text(res))
        rec.assert_called_once()

    def test_run_first_expired_dials_nothing_discards_and_retires_ask(self):
        self.answer = {"decision": "run_first", "resume_token": TOKEN,
                       "deadline": time.time() + 60, "grant_window": 300}
        with self._with_expiry(self.EXPIRED), \
                mock.patch.object(self.execute.held, "room",
                                  side_effect=AssertionError("checked held.room")), \
                mock.patch.object(self.execute.outcomes, "record") as rec:
            res = self.execute.call("mcp-github__get_issue", {"id": 1}, "172.30.0.5")
        self.assertEqual(self.called, [])
        self.assertIs(self.unwrap(res)["isError"], False)
        self.assertIn("Credential needed for mcp-github:", self.text(res))
        self.assertEqual(self.asked[-1][0], f"/tool/asks/{TOKEN}/result")
        self.assertIs(self.asked[-1][1]["held"], False)
        self.assertEqual(self.asked[-1][1]["client"], "172.30.0.5")
        rec.assert_called_once()
        self.assertEqual(rec.call_args.args[0], "credential-needed")
        self.assertEqual(rec.call_args.kwargs["disposition"], "discarded")
        self.assertEqual(rec.call_args.kwargs["resume_token"], TOKEN)

    def test_ask_expired_notes_credential_unless_joined_run_first(self):
        self.answer = {"decision": "ask", "resume_token": TOKEN,
                       "deadline": time.time() + 60, "grant_window": 300}
        with self._with_expiry(self.EXPIRED):
            plain_ask = self.execute.call("mcp-github__create_pr", {}, "172.30.0.5")
        self.assertIs(self.unwrap(plain_ask)["isError"], False)
        self.assertIn(self.EXPIRED_TEXT, self.text(plain_ask))
        self.assertIn("renewed before this call can run", self.text(plain_ask))
        # Joined ask that already ran first releases a held result, so no note.
        self.answer = {"decision": "ask", "resume_token": TOKEN, "run_first": True,
                       "deadline": time.time() + 60, "grant_window": 300}
        with self._with_expiry(self.EXPIRED):
            joined_rf = self.execute.call("mcp-github__create_pr", {}, "172.30.0.5")
        self.assertNotIn("expired at", self.text(joined_rf))
        self.assertNotIn("renewed before this call can run", self.text(joined_rf))

    def test_resume_dials_as_today_even_when_expired(self):
        self.answer = {"ok": True, "server": "mcp-github", "tool": "create_pr",
                       "args_json": "{}"}
        with self._with_expiry(self.EXPIRED):
            res = self.execute.resume({"resume_token": TOKEN}, "172.30.0.5")
        self.assertEqual(len(self.called), 1)
        self.assertEqual(self.text(res), "the issue")


if __name__ == "__main__":
    unittest.main()
