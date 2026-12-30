# SPDX-License-Identifier: Apache-2.0
"""Guards over what the agent is shown, and over the wire that shows it.

Two modules, one file, because the question they answer together is one question: an
agent asks `tools/list` and gets back names it will later call. Splitting them would
let each pass while the join between them — a name that curation produced and the call
path cannot resolve — went unasserted.

WHAT IS NOT UNDER TEST HERE is worth naming, because this file would otherwise read as
if it were about security. Curation is PRESENTATION. Hiding a tool grants nothing and
showing one grants nothing; `policy._decide_tool` in the control plane decides every
call, whether or not the tool was ever listed, because a tool name can reach an agent
from a transcript or from text an earlier result injected. So the bar here is that the
list is RIGHT — an operator who wrote a rule sees its effect, and a name means exactly
one (server, tool) pair — rather than that it is a boundary.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from _loader import load_control_plane, load_protocol, load_surface

#: A roster as ``/tool/roster`` serves one. Written out rather than imported from the
#: control plane for the reason test_tool_discovery.py writes its own: the two are
#: separate processes that agree by contract, and a shared constant would let a test
#: pass on a contract neither side implements.
ROSTER = [{"server": "mcp-github",
           "auth": {"type": "none"},
           "tools": [{"tool": "get_issue", "action": "allow"},
                     {"tool": "create_pr", "action": "ask"},
                     {"tool": "delete_repo", "action": "deny"},
                     {"tool": "typoed_name", "action": "allow"}]}]

#: What that server said when it was dialled. `push_files` is real and unruled;
#: `typoed_name` above is ruled and absent. Both are ordinary steady states.
EXPOSED = [{"name": "get_issue", "description": "Read an issue.",
            "inputSchema": {"type": "object", "properties": {"id": {"type": "number"}}},
            "annotations": {"readOnlyHint": True}},
           {"name": "create_pr", "description": "Open a pull request.",
            "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}},
           {"name": "delete_repo", "description": "Delete a repository.",
            "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}},
           {"name": "push_files", "description": "Push files.",
            "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}}]


def result(server: str = "mcp-github", tools: list[dict] | None = None) -> dict:
    """One ``discovery.reconcile`` result for a server that answered."""
    return {"server": server, "status": "ok", "rules": 0,
            "exposed": len(tools if tools is not None else EXPOSED),
            "tools": EXPOSED if tools is None else tools,
            "ruled_but_absent": [], "exposed_but_unruled": []}


def unreachable(server: str = "mcp-github") -> dict:
    """One result for a server that could not be dialled.

    The `tools` key is ABSENT rather than empty, which is the distinction ``reconcile``
    draws and the one ``publish`` reads: an empty list is a claim that the server
    exposes nothing, and a failed dial is not a claim at all."""
    return {"server": server, "status": "unreachable: connection refused", "rules": 0}


class NameTests(unittest.TestCase):
    """The encoding, and its inverse.

    This pair is the load-bearing part of the whole surface. The agent sees one MCP
    server, so several backing servers' tools share one namespace; a call arrives under
    a flattened name and has to resolve to exactly the (server, tool) the listing meant
    by it, or policy is read for one tool and run for another."""

    def setUp(self):
        self.surface = load_surface()

    def test_every_name_the_listing_produces_decodes_back_to_its_pair(self):
        # The property, asserted over the real curated output rather than over hand-
        # written strings: whatever curation can emit, the call path can resolve.
        listing, _withheld = self.surface.curate(ROSTER, {"mcp-github": EXPOSED})
        self.assertTrue(listing)  # a vacuous pass here would hide everything below
        for tool in listing:
            server, name = self.surface.split_exposed(tool["name"])
            self.assertEqual(server, "mcp-github")
            self.assertEqual(tool["name"], self.surface.exposed_name(server, name))

    def test_a_tool_name_containing_the_separator_still_decodes(self):
        # The case a naive `split` gets wrong. It is safe only because a server name is
        # a DNS label and cannot contain `_` at all, so the FIRST separator is always
        # the join — which is a fact about `discovery.check_name`, not about this file.
        name = self.surface.exposed_name("mcp-github", "weird__tool__name")
        self.assertEqual(self.surface.split_exposed(name),
                         ("mcp-github", "weird__tool__name"))

    def test_the_other_legal_tool_punctuation_decodes_too(self):
        # `.`, `:` and `-` are all legal in `policy._TOOL_RE`, so any of them could have
        # been the separator and none of them may break it.
        for tool in ("a.b", "a:b", "a-b", "a_b"):
            with self.subTest(tool=tool):
                self.assertEqual(
                    self.surface.split_exposed(self.surface.exposed_name("s", tool)),
                    ("s", tool))

    def test_a_name_that_is_not_one_is_refused_rather_than_salvaged(self):
        # An agent can send any string. A decoder that guessed would be inventing the
        # identity policy is then keyed on.
        for bad in ("get_issue", "", "__get_issue", "mcp-github__", "__"):
            with self.subTest(name=bad):
                self.assertIsNone(self.surface.split_exposed(bad))

    def test_a_name_one_character_away_from_a_real_one_is_refused_not_normalised(self):
        # The control plane strips and lower-cases what it is asked about; the gateway
        # used to forward the raw halves. Trailing whitespace of any kind, a control
        # character, or an upper-case server would have been decided as one name and
        # dialled as another. Every one of these is refused before anything is asked.
        real = self.surface.exposed_name("mcp-github", "get_issue")
        for bad in (real + " ", real + "\t", real + "\u3000", real + "\x1f",
                    " " + real, "mcp-github__ get_issue", "MCP-GITHUB__get_issue",
                    "mcp_github__get_issue", "mcp-github__get issue",
                    "mcp-github__" + "x" * 129):
            with self.subTest(name=bad):
                self.assertIsNone(self.surface.split_exposed(bad))
        self.assertEqual(self.surface.split_exposed(real), ("mcp-github", "get_issue"))

    def test_the_name_patterns_are_the_control_planes_own(self):
        # Two images, no shared module: the only thing holding the gateway's idea of a
        # canonical name to the control plane's is this test. If they drift, the
        # gateway starts forwarding names the control plane normalises, which is the
        # exact gap the patterns exist to close.
        policy = load_control_plane().policy
        self.assertEqual(self.surface.SERVER_RE.pattern, policy._SERVER_RE.pattern)
        self.assertEqual(self.surface.TOOL_RE.pattern, policy._TOOL_RE.pattern)

    def test_two_servers_exposing_one_tool_name_stay_two_tools(self):
        # The collision the flattening exists to prevent. Without it, whichever server
        # was enumerated last would silently decide the other's policy.
        roster = [{"server": "mcp-github", "tools": [{"tool": "search", "action": "allow"}]},
                  {"server": "mcp-jira", "tools": [{"tool": "search", "action": "deny"}]}]
        listing, _withheld = self.surface.curate(
            roster, {"mcp-github": [{"name": "search", "inputSchema": {}}],
                     "mcp-jira": [{"name": "search", "inputSchema": {}}]})
        self.assertEqual([t["name"] for t in listing], ["mcp-github__search"])


class CurationTests(unittest.TestCase):

    def setUp(self):
        self.surface = load_surface()
        self.listing, _withheld = self.surface.curate(ROSTER, {"mcp-github": EXPOSED})
        self.names = [tool["name"] for tool in self.listing]

    def test_allow_and_ask_are_both_shown(self):
        # `ask` is on the list deliberately: it is a GRANT path, and hiding it would
        # mean the approval queue could never be reached by the agent that needs it.
        self.assertIn("mcp-github__get_issue", self.names)
        self.assertIn("mcp-github__create_pr", self.names)

    def test_deny_and_unruled_are_the_same_absence(self):
        # Not two mechanisms. An unconfigured tool is denied rather than held, so
        # "ruled deny" and "never ruled" produce the identical surface.
        self.assertNotIn("mcp-github__delete_repo", self.names)
        self.assertNotIn("mcp-github__push_files", self.names)

    def test_a_rule_for_a_tool_the_server_does_not_expose_shows_nothing(self):
        # `ruled_but_absent` — dead policy. There is no schema to present, so there is
        # nothing that could be presented even if it were live.
        self.assertNotIn("mcp-github__typoed_name", self.names)

    def test_the_description_and_schema_are_carried(self):
        # Without these the list is decorative: an agent cannot call a tool whose
        # arguments it cannot see.
        shown = next(t for t in self.listing if t["name"] == "mcp-github__get_issue")
        self.assertEqual(shown["description"], "Read an issue.")
        self.assertIn("properties", shown["inputSchema"])

    def test_an_ask_tool_says_so_in_its_description(self):
        # Otherwise an `ask` tool is indistinguishable from an `allow` one until it is
        # called, so the agent cannot do the gated work first and the unblocked work
        # while it waits, and cannot warn a human that a task will need them.
        shown = next(t for t in self.listing if t["name"] == "mcp-github__create_pr")
        self.assertTrue(shown["description"].startswith(self.surface.ASK_NOTICE))
        self.assertIn("Open a pull request.", shown["description"])

    def test_an_allow_tool_carries_no_notice(self):
        # The notice has to MEAN something. Put on everything, it stops being a signal
        # and becomes noise the agent learns to skip.
        shown = next(t for t in self.listing if t["name"] == "mcp-github__get_issue")
        self.assertEqual(shown["description"], "Read an issue.")

    def test_the_notice_names_the_tool_that_finishes_the_call(self):
        # A notice that said "this may need approval" and stopped would leave the agent
        # knowing it is stuck and not how to get unstuck.
        self.assertIn(self.surface.RESUME_TOOL, self.surface.ASK_NOTICE)

    def test_the_notice_is_true_for_a_client_that_follows_a_task_too(self):
        # One list for both, and for a task the notice is where the model learns that a
        # human is asked: its own status message does not reach it.
        for said in ("a human decides", "resume token", "background task that delivers "
                     "the result"):
            with self.subTest(said=said):
                self.assertIn(said, self.surface.ASK_NOTICE)

    def test_the_servers_annotations_do_not_reach_the_agent(self):
        # `readOnlyHint` is server-supplied and therefore untrusted. Forwarding it hands
        # a third party a lever on the client's own permission behaviour; its legitimate
        # home is the operator's picker, where a human reads it as a claim.
        for tool in self.listing:
            self.assertNotIn("annotations", tool)

    def test_the_order_is_stable_rather_than_enumeration_order(self):
        # A list that churned with enumeration order would move a session's tool set
        # for no reason an operator changed.
        reversed_listing, _withheld = self.surface.curate(
            ROSTER, {"mcp-github": list(reversed(EXPOSED))})
        self.assertEqual([t["name"] for t in reversed_listing], self.names)

    def test_a_server_absent_from_the_roster_contributes_nothing(self):
        # The roster is the authority on which servers are enabled. Tools remembered
        # for a server an operator switched off must not be shown.
        listing, _withheld = self.surface.curate([], {"mcp-github": EXPOSED})
        self.assertEqual(listing, [])


class PublicationTests(unittest.TestCase):
    """What survives between reconciles, and what does not."""

    def setUp(self):
        self.surface = load_surface()

    def proxied(self) -> list[str]:
        """The listed names that came from a server.

        The gateway's own tools are filtered out HERE rather than asserted around,
        because every case in this class is about the policy join and a native tool is
        not in it — it is proxied from no server and governed by no rule."""
        native = {tool["name"] for tool in self.surface.NATIVE_TOOLS}
        return [tool["name"] for tool in self.surface.listing()
                if tool["name"] not in native]

    def test_nothing_is_proxied_before_the_first_reconcile(self):
        # The correct cold answer, and a harmless one: an empty list is not a grant.
        self.assertEqual(self.proxied(), [])

    def test_the_gateways_own_tools_are_listed_without_any_server(self):
        # Resumption has to be reachable before anything has been enumerated, because
        # an agent can hold a resume token across a gateway restart — and it depends on
        # no server, so there is nothing for a reconcile to contribute to it.
        self.assertIn(self.surface.RESUME_TOOL,
                      [tool["name"] for tool in self.surface.listing()])

    def test_publishing_makes_the_listing_readable(self):
        self.surface.publish(ROSTER, [result()])
        self.assertIn("mcp-github__get_issue", self.proxied())

    def test_a_server_that_could_not_be_dialled_keeps_its_tools(self):
        # A restarting container or a briefly missing credential must not read to the
        # agent as a capability that was withdrawn — and keeping the entry buys no
        # risk, because execution is decided per call against the control plane.
        self.surface.publish(ROSTER, [result()])
        self.surface.publish(ROSTER, [unreachable()])
        self.assertIn("mcp-github__get_issue", self.proxied())

    def test_a_server_removed_from_the_roster_loses_its_tools(self):
        # A different event from a failed dial: this one is an operator's answer
        # (disabled or revoked), not a failure to ask.
        self.surface.publish(ROSTER, [result()])
        self.surface.publish([], [])
        self.assertEqual(self.proxied(), [])

    def test_a_rule_flipped_to_deny_leaves_the_listing_on_the_next_reconcile(self):
        # The operator-visible loop this whole step exists to close. A rule edit changes
        # the roster digest, which is what triggers the reconcile that republishes.
        self.surface.publish(ROSTER, [result()])
        denied = [{**ROSTER[0],
                   "tools": [{"tool": "get_issue", "action": "deny"}]}]
        self.surface.publish(denied, [result()])
        self.assertEqual(self.proxied(), [])

    def test_a_server_that_stops_exposing_a_tool_stops_listing_it(self):
        # The supply-chain direction: an image bump that REMOVES a tool. The rule
        # survives and decides nothing, which is `ruled_but_absent` in the report.
        self.surface.publish(ROSTER, [result()])
        self.surface.publish(ROSTER, [result(tools=[EXPOSED[1]])])
        self.assertEqual(self.proxied(), ["mcp-github__create_pr"])


#: Values ``json.loads`` reads without complaint and ``protocol.encode`` refuses: NaN
#: and infinity (``1e999`` is strictly valid JSON and reads as inf) have no JSON
#: spelling, and a lone surrogate has no UTF-8 one.
UNSENDABLE = {"NaN": json.loads("NaN"), "1e999": json.loads("1e999"),
              "lone surrogate": json.loads('"\\ud800"')}


class WithholdingTests(unittest.TestCase):
    """One server's unsendable tool metadata costs that tool, not the listing.

    `/mcp` sends every reply through ``protocol.encode``, so a single entry it refuses
    used to make the whole `tools/list` reply a 500: one third party denying the agent
    every server's tools. The NaN and infinity descriptions are raw floats, a shape
    ``discovery.list_tools`` never produces (it stringifies a description), so those
    cases guard ``curate`` itself rather than a path production takes."""

    def setUp(self):
        self.surface = load_surface()
        self.protocol = load_protocol()

    @staticmethod
    def roster(action: str | None = "allow") -> list[dict]:
        rules = [{"tool": "fine", "action": "allow"}]
        if action is not None:
            rules.append({"tool": "bad", "action": action})
        return [{"server": "mcp-github", "auth": {"type": "none"}, "tools": rules},
                {"server": "mcp-jira", "auth": {"type": "none"},
                 "tools": [{"tool": "search", "action": "allow"}]}]

    @staticmethod
    def results(bad: dict) -> list[dict]:
        return [result(tools=[{"name": "fine", "description": "Fine.",
                               "inputSchema": {"type": "object"}},
                              {"name": "bad", **bad}]),
                result("mcp-jira", [{"name": "search", "description": "Search.",
                                     "inputSchema": {"type": "object"}}])]

    @staticmethod
    def cases():
        """Each unsendable value once in a description, once deep in an inputSchema."""
        for label, value in UNSENDABLE.items():
            yield f"description {label}", {"description": value,
                                           "inputSchema": {"type": "object"}}, label
            yield f"inputSchema {label}", {
                "description": "Bad.",
                "inputSchema": {"type": "object", "properties": {
                    "n": {"type": "number", "maximum": value}}}}, label

    def proxied(self) -> list[str]:
        native = {tool["name"] for tool in self.surface.NATIVE_TOOLS}
        return [tool["name"] for tool in self.surface.listing()
                if tool["name"] not in native]

    def test_the_unsendable_tool_is_withheld_and_every_other_tool_listed(self):
        for case, bad, _label in self.cases():
            with self.subTest(case):
                self.surface.publish(self.roster(), self.results(bad))
                self.assertEqual(self.proxied(),
                                 ["mcp-github__fine", "mcp-jira__search"])

    def test_tools_list_still_answers_and_its_reply_encodes(self):
        # The 500 was exactly this encode raising.
        for case, bad, _label in self.cases():
            with self.subTest(case):
                self.surface.publish(self.roster(), self.results(bad))
                reply = self.protocol.handle(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    self.surface.listing())
                sent = json.loads(self.protocol.encode(reply))
                names = [tool["name"] for tool in sent["result"]["tools"]]
                self.assertIn("mcp-github__fine", names)
                self.assertIn("mcp-jira__search", names)
                self.assertNotIn("mcp-github__bad", names)

    def test_publish_reports_what_it_withheld_and_why(self):
        reasons = {"NaN": "NaN or infinity", "1e999": "NaN or infinity",
                   "lone surrogate": "a lone surrogate"}
        for case, bad, label in self.cases():
            with self.subTest(case):
                self.assertEqual(self.surface.publish(self.roster(), self.results(bad)),
                                 [("mcp-github", "bad",
                                   f"its description or input schema holds "
                                   f"{reasons[label]}, which the reply cannot carry. "
                                   f"Calls to it are still decided by its rule")])

    def test_what_is_withheld_is_reported_in_a_stable_order(self):
        # Enumerated in reverse, so the report follows the names, not discovery.
        roster = [{"server": "mcp-github", "auth": {"type": "none"},
                   "tools": [{"tool": "zeta", "action": "allow"},
                             {"tool": "alpha", "action": "allow"}]}]
        bad = {"description": UNSENDABLE["lone surrogate"],
               "inputSchema": {"type": "object"}}
        withheld = self.surface.publish(
            roster, [result(tools=[{"name": "zeta", **bad}, {"name": "alpha", **bad}])])
        self.assertEqual([entry[:2] for entry in withheld],
                         [("mcp-github", "alpha"), ("mcp-github", "zeta")])

    def test_a_clean_roster_reports_nothing(self):
        self.assertEqual(self.surface.publish(ROSTER, [result()]), [])

    def test_a_withheld_tool_keeps_its_schema_for_execution(self):
        # Execution digests the schema it pins against; withholding is presentation
        # and must not change what a call is checked against.
        for case, bad, _label in self.cases():
            with self.subTest(case):
                self.surface.publish(self.roster(), self.results(bad))
                self.assertIs(self.surface.served_schema("mcp-github", "bad"),
                              bad["inputSchema"])

    def test_an_ask_tool_is_checked_with_its_notice_and_withheld_too(self):
        # A float description cannot take the notice at all, and production never
        # sends one, so the ask cases are the surrogate description and the schemas.
        for case, bad, label in self.cases():
            if case.startswith("description") and label != "lone surrogate":
                continue
            with self.subTest(case):
                withheld = self.surface.publish(self.roster("ask"), self.results(bad))
                self.assertEqual([entry[:2] for entry in withheld],
                                 [("mcp-github", "bad")])
                self.assertNotIn("mcp-github__bad", self.proxied())

    def test_a_denied_or_unruled_bad_tool_is_neither_listed_nor_reported(self):
        for action in ("deny", None):
            for case, bad, _label in self.cases():
                with self.subTest(case, action=action):
                    self.assertEqual(
                        self.surface.publish(self.roster(action), self.results(bad)),
                        [])
                    self.assertEqual(self.proxied(),
                                     ["mcp-github__fine", "mcp-jira__search"])


class UncallableToolTests(unittest.TestCase):
    """A server called in revision 2026-07-28 has a tool with invalid `x-mcp-header`
    annotations left out of the agent's list, as the revision has a client do."""

    MODERN = frozenset({"mcp-github"})

    def setUp(self):
        self.surface = load_surface()

    @staticmethod
    def cases() -> dict:
        deep: dict = {}
        for _ in range(100_000):
            deep = {"properties": {"a": deep}}
        return {
            "its input schema has an x-mcp-header that is no header name":
                {"properties": {"a": {"type": "string", "x-mcp-header": "a b"}}},
            "its input schema is more than 100 schemas deep, too deep to look for "
            "x-mcp-header in": deep}

    def publish(self, bad: dict, modern: frozenset, action: str = "allow") -> list:
        return self.surface.publish(
            WithholdingTests.roster(action),
            WithholdingTests.results({"description": "Bad.", "inputSchema": bad}),
            modern)

    def test_it_alone_is_withheld_with_the_reason_and_keeps_its_schema(self):
        for why, bad in self.cases().items():
            for action in ("allow", "ask"):
                with self.subTest(why, action=action):
                    self.assertEqual(self.publish(bad, self.MODERN, action), [
                        ("mcp-github", "bad",
                         f"{why}, which MCP revision 2026-07-28 does not allow. Calls to "
                         f"it are refused")])
                    self.assertEqual(WithholdingTests.proxied(self),
                                     ["mcp-github__fine", "mcp-jira__search"])
                    self.assertIs(self.surface.served_schema("mcp-github", "bad"), bad)

    def test_any_other_server_keeps_it(self):
        bad = next(iter(self.cases().values()))
        for modern in (frozenset(), frozenset({"mcp-jira"})):
            with self.subTest(modern):
                self.assertEqual(self.publish(bad, modern), [])
                self.assertIn("mcp-github__bad", WithholdingTests.proxied(self))

    def test_a_valid_annotation_stays_in_the_listing(self):
        good = {"properties": {"a": {"type": "string", "x-mcp-header": "Region"}}}
        self.assertEqual(self.publish(good, self.MODERN), [])
        self.assertIn("mcp-github__bad", WithholdingTests.proxied(self))


class NativeToolTests(unittest.TestCase):
    """The gateway's own tools — a category with its own rule.

    A native tool is outside the per-tool policy governing everything else on the
    surface, which is exactly why it needs one: a native tool must not cause an
    ungoverned side effect. Resumption sits on that line and is admissible only because
    its effect is bound to an id a human approved, with arguments they read. Meeting the
    rule is necessary, not sufficient: a native tool can still be refused for what it
    returns, which is prose (``tool-gateway/DESIGN.md``, "Gateway-native tools are a
    category") and no test here."""

    def setUp(self):
        self.surface = load_surface()

    def test_a_native_name_cannot_be_confused_with_a_proxied_one(self):
        # Structural rather than a convention that has to be remembered: every proxied
        # name is built by ``exposed_name``, which always inserts the separator, so the
        # decode built for safety is also what tells the two apart.
        for tool in self.surface.NATIVE_TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertIsNone(self.surface.split_exposed(tool["name"]))
                self.assertNotIn(self.surface.SEP, tool["name"])

    def test_the_resume_tool_is_shaped_like_an_mcp_tool(self):
        resume = next(t for t in self.surface.NATIVE_TOOLS
                      if t["name"] == self.surface.RESUME_TOOL)
        self.assertEqual(resume["inputSchema"]["required"], ["resume_token"])
        self.assertIn("resume_token", resume["inputSchema"]["properties"])
        self.assertNotIn("approval_id", resume["inputSchema"]["properties"])

    def test_the_description_says_it_runs_the_call_and_runs_it_once(self):
        # The two things a model would otherwise get wrong, and the reason the tool is
        # not called `get_result`: this is the trigger for the side effect, not a
        # collection of one that already happened.
        resume = next(t for t in self.surface.NATIVE_TOOLS
                      if t["name"] == self.surface.RESUME_TOOL)
        self.assertIn("RUNS the call", resume["description"])
        self.assertIn("once", resume["description"])
        # Except for a call the pending result said was made already, run before its
        # card: then it collects the result held from it.
        self.assertIn("where the pending result said the call was already made, "
                      "returns the result held from it", resume["description"])

    def test_the_withdraw_tool_takes_only_the_token(self):
        withdraw = next(t for t in self.surface.NATIVE_TOOLS
                        if t["name"] == self.surface.WITHDRAW_TOOL)
        self.assertEqual(withdraw["inputSchema"]["required"], ["resume_token"])
        self.assertEqual(list(withdraw["inputSchema"]["properties"]), ["resume_token"])

    def test_a_native_tool_is_not_produced_by_the_policy_join(self):
        # It is proxied from no server, so no roster and no enumeration can contribute
        # it — and no rule can withdraw it either.
        listing, _withheld = self.surface.curate(ROSTER, {"mcp-github": EXPOSED})
        listed = {tool["name"] for tool in listing}
        for tool in self.surface.NATIVE_TOOLS:
            self.assertNotIn(tool["name"], listed)


class ProtocolTests(unittest.TestCase):

    def setUp(self):
        self.protocol = load_protocol()

    def ask(self, method: str, params: dict | None = None, listing=()):
        message = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            message["params"] = params
        return self.protocol.handle(message, list(listing))

    def test_a_known_protocol_version_is_echoed(self):
        for version in self.protocol.PROTOCOL_VERSIONS:
            with self.subTest(version=version):
                answer = self.ask("initialize", {"protocolVersion": version})
                self.assertEqual(answer["result"]["protocolVersion"], version)

    def test_an_unknown_protocol_version_is_answered_with_one_we_speak(self):
        # The spec's own shape: the server names a version it supports and the client
        # decides whether it can live with it. It fails in the safe direction — a
        # client that cannot is expected to disconnect rather than assume.
        answer = self.ask("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(answer["result"]["protocolVersion"],
                         self.protocol.PROTOCOL_VERSIONS[0])

    def test_no_capability_is_advertised_that_is_not_served(self):
        # `listChanged` in particular. The transport here is stateless, so there is no
        # server-to-client stream to send the notification on, and a client told
        # otherwise would wait for an update that cannot arrive.
        capabilities = self.ask("initialize")["result"]["capabilities"]
        self.assertEqual(capabilities, {"tools": {}})

    def test_tools_list_answers_with_the_listing_it_was_given(self):
        listing = [{"name": "mcp-github__get_issue", "description": "",
                    "inputSchema": {"type": "object"}}]
        self.assertEqual(self.ask("tools/list", listing=listing)["result"],
                         {"tools": listing})

    def test_the_list_is_complete_rather_than_paginated(self):
        # No `nextCursor` is how this transport says "that was all of them". A client
        # that saw one would page forever against a list held in memory.
        self.assertNotIn("nextCursor", self.ask("tools/list")["result"])

    def test_a_call_is_refused_when_no_executor_is_wired_in(self):
        # Fail-closed is the ordinary state of this surface, so a gateway with no
        # executing half refuses every call rather than half-answering them.
        answer = self.ask("tools/call", {"name": "mcp-github__get_issue"})
        self.assertIn("error", answer)
        self.assertNotIn("result", answer)

    def test_a_call_is_handed_to_the_executor_verbatim(self):
        # The name is not decoded here, and of the arguments only their shape is checked,
        # never their content. This module has no policy in it, and a protocol layer
        # that pre-judged either would be a second place where a call could be decided.
        seen = []

        def execute(name, arguments):
            seen.append((name, arguments))
            return {"content": [{"type": "text", "text": "ran"}], "isError": False}

        answer = self.protocol.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "mcp-github__get_issue", "arguments": {"id": 7}}},
            [], execute)
        self.assertEqual(seen, [("mcp-github__get_issue", {"id": 7})])
        self.assertEqual(answer["result"]["content"][0]["text"], "ran")

    def test_an_executor_result_is_a_result_rather_than_an_error(self):
        # Including a refusal. Everything the executor decides carries a reason the
        # agent can act on; a JSON-RPC error carries none it can use.
        answer = self.protocol.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "x__y"}}, [],
            lambda name, arguments: {"content": [], "isError": True})
        self.assertNotIn("error", answer)
        self.assertTrue(answer["result"]["isError"])

    def test_a_call_with_no_tool_name_never_reaches_the_executor(self):
        # A malformed REQUEST is the one thing on this path that is a protocol error
        # rather than a decision, so it is refused before anything can decide it.
        for params in ({}, {"name": ""}, {"name": 7}, {"name": None}):
            with self.subTest(params=params):
                def execute(name, arguments):  # pragma: no cover - must not run
                    raise AssertionError("the executor was reached")

                answer = self.protocol.handle(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": params}, [], execute)
                self.assertEqual(answer["error"]["code"], self.protocol.INVALID_PARAMS)

    def test_arguments_that_are_not_an_object_never_reach_the_executor(self):
        # Falsy ones especially: `false` used to be shown on the approval card as itself
        # and run as `{}`. The resume tool's name is here because the executor routes it
        # before anything else, so only a check ahead of the executor covers it.
        def execute(name, arguments):  # pragma: no cover - must not run
            raise AssertionError("the executor was reached")

        for name in ("mcp-github__get_issue", load_surface().RESUME_TOOL):
            for arguments in (False, 0, "", [], "abc", 7, [1]):
                with self.subTest(name=name, arguments=arguments):
                    answer = self.protocol.handle(
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": name, "arguments": arguments}}, [], execute)
                    self.assertEqual(answer["error"]["code"],
                                     self.protocol.INVALID_PARAMS)

    def test_absent_or_null_arguments_reach_the_executor_as_an_empty_object(self):
        # Settled before the decision, so the card shows the `{}` that runs, not `null`.
        for params in ({"name": "x__y"}, {"name": "x__y", "arguments": None}):
            with self.subTest(params=params):
                seen = []

                def execute(name, arguments):
                    seen.append(arguments)
                    return {"content": [], "isError": False}

                self.protocol.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                      "params": params}, [], execute)
                self.assertEqual(seen, [{}])

    def test_a_notification_is_never_answered(self):
        # Including one we do not recognize: replying to a notification is a protocol
        # violation, and an error carrying an id it does not have is malformed twice.
        for method in ("notifications/initialized", "notifications/cancelled",
                       "notifications/something-new"):
            with self.subTest(method=method):
                self.assertIsNone(self.protocol.handle(
                    {"jsonrpc": "2.0", "method": method}, []))

    def test_the_surfaces_that_are_not_served_say_so(self):
        # Each is a way in rather than a missing feature — a resource read would be a
        # second, unruled path to a server's data.
        for method in ("resources/list", "resources/read", "prompts/list",
                       "completion/complete", "logging/setLevel"):
            with self.subTest(method=method):
                answer = self.ask(method)
                self.assertEqual(answer["error"]["code"],
                                 self.protocol.METHOD_NOT_FOUND)

    def test_a_batch_is_refused_rather_than_unpacked(self):
        # Removed from the protocol in 2025-06-18. Supporting it would mean deciding
        # what a partial failure means for a surface where one member can be a governed
        # side effect.
        answer = self.protocol.handle([{"jsonrpc": "2.0", "id": 1, "method": "ping"}], [])
        self.assertEqual(answer["error"]["code"], self.protocol.INVALID_REQUEST)

    #: Ids as `app.py`'s `json.loads` reads them: NaN, the infinities (`1e999` among
    #: them, from strictly valid JSON) and a lone surrogate, bare or inside a list.
    UNSENDABLE_IDS = ("NaN", "Infinity", "-Infinity", "1e999", '"a\\ud800"',
                      '"\\udc00"', '["\\ud800"]', "[1, NaN]")

    def test_an_id_the_reply_cannot_carry_is_refused_before_anything_runs(self):
        # Echoed, it failed the reply with a 500 after the tool had run and been
        # recorded `ok`. Refused ahead of the `jsonrpc` check too, which echoes it.
        def execute(name, arguments):  # pragma: no cover - must not run
            raise AssertionError("the executor was reached")

        for raw_id in self.UNSENDABLE_IDS:
            for jsonrpc in ('"jsonrpc": "2.0", ', ""):
                with self.subTest(id=raw_id, jsonrpc=bool(jsonrpc)):
                    message = json.loads(
                        f'{{{jsonrpc}"id": {raw_id}, "method": "tools/call", '
                        f'"params": {{"name": "x__y"}}}}')
                    answer = self.protocol.handle(message, [], execute)
                    self.assertEqual(answer["error"]["code"],
                                     self.protocol.INVALID_REQUEST)
                    self.assertIsNone(answer["id"])
                    self.protocol.encode(answer)

    def test_an_id_that_fails_to_encode_any_other_way_is_refused_too(self):
        # Any exception from the encode is answered, not only the two named: one that
        # escaped would be a 500. Raised directly rather than by nesting an id past a
        # recursion limit, which depends on the interpreter.
        def execute(name, arguments):  # pragma: no cover - must not run
            raise AssertionError("the executor was reached")

        with mock.patch.object(self.protocol, "encode",
                               side_effect=RecursionError("too deep")):
            answer = self.protocol.handle(
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                 "params": {"name": "x__y"}}, [], execute)
        self.assertEqual(answer["error"]["code"], self.protocol.INVALID_REQUEST)
        self.assertIsNone(answer["id"])

    def test_an_id_the_reply_can_carry_is_echoed(self):
        for message_id in ("abc", 7, 1.5, None, "räk \U0001f600"):
            with self.subTest(id=message_id):
                answer = self.protocol.handle(
                    {"jsonrpc": "2.0", "id": message_id, "method": "ping"}, [])
                self.assertEqual(answer, {"jsonrpc": "2.0", "id": message_id,
                                          "result": {}})

    def test_a_message_that_is_not_one_is_refused(self):
        for message in ("ping", 7, None, {}, {"jsonrpc": "1.0", "id": 1, "method": "ping"},
                        {"jsonrpc": "2.0", "id": 1}):
            with self.subTest(message=message):
                answer = self.protocol.handle(message, [])
                self.assertEqual(answer["error"]["code"], self.protocol.INVALID_REQUEST)

    def test_a_refusal_keeps_the_id_it_was_asked_under(self):
        # A client matches a response to its request by id. An error that dropped it is
        # an error the client cannot attribute, which reads as a hung call.
        answer = self.protocol.handle(
            {"jsonrpc": "2.0", "id": "abc", "method": "nope"}, [])
        self.assertEqual(answer["id"], "abc")

    def test_an_unparseable_body_answers_under_a_null_id(self):
        # The one response whose id is null by necessity: the id lives inside the
        # message that could not be parsed.
        self.assertEqual(self.protocol.parse_error()["id"], None)
        self.assertEqual(self.protocol.parse_error()["error"]["code"],
                         self.protocol.PARSE_ERROR)

    def test_every_answer_is_a_jsonrpc_message(self):
        # Cheap, and it catches the hand-built dict that forgot the envelope.
        for answer in (self.ask("initialize"), self.ask("ping"), self.ask("tools/list"),
                       self.ask("nope"), self.protocol.parse_error()):
            self.assertEqual(answer["jsonrpc"], "2.0")
            self.assertEqual("result" in answer, "error" not in answer)


if __name__ == "__main__":
    unittest.main()
