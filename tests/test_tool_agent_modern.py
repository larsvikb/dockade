# SPDX-License-Identifier: Apache-2.0
"""Guards over MCP revision 2026-07-28 as the gateway serves it to the agent.

On the module alone: which requests speak the revision, what each refusal is, and what a
served result carries. That the same call reaches ``execute.call`` in either revision is
tests/test_tool_gateway.py's, through ``/mcp``.
"""
from __future__ import annotations

import base64
import copy
import json
import unittest

from _loader import load_agent_modern

VERSION = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientCapabilities": {}}
SUPPORTED = [VERSION, "2025-06-18", "2025-03-26", "2024-11-05"]
SERVER = {"io.modelcontextprotocol/serverInfo": {"name": "gateway", "version": "0.1.0"}}


#: The same with the tasks extension declared.
TASKS_META = {**META, "io.modelcontextprotocol/clientCapabilities": {
    "extensions": {"io.modelcontextprotocol/tasks": {}}}}
TASK_ID = "a" * 32
#: ``ModernTestCase.task`` on the wire, but for its `resultType`.
ON_THE_WIRE = {"taskId": TASK_ID, "status": "working", "statusMessage": "Held.",
               "createdAt": "1970-01-01T00:00:00Z",
               "lastUpdatedAt": "1970-01-02T00:00:00Z", "ttlMs": None,
               "pollIntervalMs": 2000}


def encoded(text: str) -> str:
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


class ModernTestCase(unittest.TestCase):

    def setUp(self):
        self.modern = load_agent_modern()
        self.ran: list = []
        self.task = self.modern.protocol.Task(TASK_ID, "working", 0.0, 86400.5, "Held.")
        self.tasks = self.modern.Tasks(lambda task_id: self.answer_for("get", task_id),
                                       lambda task_id: self.answer_for("cancel", task_id))

    def execute(self, name, arguments):
        self.ran.append((name, arguments))
        return {"content": [], "isError": False}

    def answer_for(self, *asked):
        self.ran.append(asked)
        if isinstance(self.task, Exception):
            raise self.task
        return self.task

    def request(self, method="tools/call", meta=META, headers=None, **params):
        """A conforming request, but for what the arguments change. A header given as
        None is left out."""
        if method == "tools/call":
            params = {"name": "acme__get", "arguments": {}, **params}
        message = {"jsonrpc": "2.0", "id": 7, "method": method,
                   "params": {**params, "_meta": meta}}
        sent = {"mcp-protocol-version": VERSION, "mcp-method": method}
        name = params.get("taskId" if method.startswith("tasks/") else "name")
        if isinstance(name, str):
            sent["mcp-name"] = name
        sent.update(headers or {})
        return {k: v for k, v in sent.items() if v is not None}, message

    def ask(self, *args, listing=(), **kwargs):
        headers, message = self.request(*args, **kwargs)
        return self.modern.handle(headers, message, list(listing), self.execute,
                                  self.tasks)

    def assert_refused(self, answered, status, code):
        """Refused so, under the request's id, sendable, and with nothing run."""
        got, answer = answered
        self.assertEqual((got, answer["error"]["code"]), (status, code), answer)
        self.assertEqual(answer["id"], 7)
        self.assertNotIn("result", answer)
        self.modern.protocol.encode(answer)
        self.assertEqual(self.ran, [])
        return answer["error"]


class SelectionTests(ModernTestCase):

    def selected(self, headers, message):
        return self.modern.selected(headers, message)

    def test_any_one_sign_selects_the_revision(self):
        for key in META:
            with self.subTest(key=key):
                self.assertTrue(self.selected({}, {
                    "method": "tools/list", "params": {"_meta": {key: None}}}))
        self.assertTrue(self.selected({"mcp-protocol-version": VERSION},
                                      {"method": "tools/list"}))

    def test_initialize_is_always_the_handshake(self):
        headers, message = self.request("initialize")
        self.assertFalse(self.selected(headers, message))

    def test_no_sign_or_another_version_is_the_handshake(self):
        for headers in ({}, {"mcp-protocol-version": "2025-06-18"},
                        {"mcp-protocol-version": "2099-01-01"}):
            for params in (None, [], {}, {"_meta": None}, {"_meta": []},
                           {"_meta": list(META)}, {"_meta": {"progressToken": 1}}):
                with self.subTest(headers=headers, params=params):
                    self.assertFalse(self.selected(
                        headers, {"method": "tools/list", "params": params}))

    def test_a_message_that_is_not_an_object_does_not_raise(self):
        for message in ([], "x", 7, None):
            with self.subTest(message=message):
                self.assertFalse(self.selected({}, message))
                self.assertTrue(self.selected({"mcp-protocol-version": VERSION}, message))


class RefusalTests(ModernTestCase):

    def test_a_conforming_call_runs(self):
        # The control for every refusal below, which change one thing from it.
        status, answer = self.ask()
        self.assertEqual(status, 200)
        self.assertIn("result", answer)
        self.assertEqual(self.ran, [("acme__get", {})])

    def test_a_missing_or_mistyped_meta_key_is_a_400(self):
        version, capabilities = META
        for label, meta in (
                ("no _meta", None), ("a list", []),
                ("a list of the keys", list(META)), ("empty", {}),
                ("no version", {capabilities: {}}),
                ("no capabilities", {version: VERSION}),
                ("version a number", {**META, version: 20260728}),
                ("version null", {**META, version: None}),
                ("capabilities a list", {**META, capabilities: []}),
                ("capabilities null", {**META, capabilities: None})):
            with self.subTest(label):
                self.assert_refused(self.ask(meta=meta), 400, -32602)

    def test_params_that_are_not_an_object_are_a_400(self):
        headers, message = self.request("tools/list")
        for params in (None, [], "x"):
            with self.subTest(params=params):
                self.assert_refused(self.modern.handle(
                    headers, {**message, "params": params}, [], self.execute, self.tasks),
                    400, -32602)

    def test_each_header_missing_or_wrong_is_a_mismatch(self):
        for name in ("mcp-protocol-version", "mcp-method", "mcp-name"):
            for value, why in ((None, "missing"), ("", "match"), ("other", "match")):
                with self.subTest(header=name, value=value):
                    error = self.assert_refused(self.ask(headers={name: value}),
                                                400, -32020)
                    self.assertIn(f"the {name} header", error["message"])
                    self.assertIn(why, error["message"])

    def test_a_header_value_is_compared_with_its_case(self):
        for name, value in (("mcp-method", "Tools/Call"), ("mcp-name", "Acme__get")):
            with self.subTest(header=name):
                self.assert_refused(self.ask(headers={name: value}), 400, -32020)

    def test_only_a_call_owes_a_name_header(self):
        for method in ("tools/list", "server/discover"):
            with self.subTest(method=method):
                self.assertEqual(self.ask(method)[0], 200)

    def test_an_unserved_version_lists_the_ones_served(self):
        # A handshake revision among them: it is served by `initialize`, not here.
        for version in ("2099-01-01", "2025-06-18"):
            with self.subTest(version=version):
                meta = {**META, "io.modelcontextprotocol/protocolVersion": version}
                # Nothing else is checked: another version may define it otherwise.
                error = self.assert_refused(
                    self.ask(meta=meta, headers={"mcp-protocol-version": version,
                                                 "mcp-method": None, "mcp-name": None}),
                    400, -32022)
                self.assertEqual(error["data"],
                                 {"supported": SUPPORTED, "requested": version})

    def test_a_header_that_disagrees_on_the_version_is_told_before_the_version(self):
        meta = {**META, "io.modelcontextprotocol/protocolVersion": "2099-01-01"}
        self.assert_refused(self.ask(meta=meta), 400, -32020)

    def test_a_lone_surrogate_is_refused_and_not_echoed(self):
        # `assert_refused` encodes the answer, which is what would have been the 500.
        meta = {**META, "io.modelcontextprotocol/protocolVersion": "\ud800"}
        self.assert_refused(self.ask(meta=meta), 400, -32020)
        self.assert_refused(self.ask(name="\ud800", headers={"mcp-name": "x"}),
                            400, -32020)
        self.assert_refused(self.ask("\ud800", headers={"mcp-method": "x"}), 400, -32020)

    def test_a_name_header_is_decoded_before_it_is_compared(self):
        for name in ("acme__get", "Grüße \U0001f600", " padded ", "a\nb",
                     "=?base64?literal?="):
            with self.subTest(name=name):
                self.ran.clear()
                status, _ = self.ask(name=name, headers={"mcp-name": encoded(name)})
                self.assertEqual(status, 200)
                self.assertEqual(self.ran, [(name, {})])

    def test_a_plain_name_header_may_hold_any_visible_ascii_space_or_tab(self):
        name = "!a b\tc~"
        self.assertEqual(self.ask(name=name)[0], 200)

    def test_a_malformed_name_header_is_a_mismatch(self):
        # The raw non-ASCII one equals the body and is refused all the same: the revision
        # has it encoded. So is a body that looks encoded, sent as it is.
        for name, value in (("é", "é"), ("a\x7f", "a\x7f"),
                            ("x", "=?base64?!!!!?="), ("x", "=?base64?e!A==?="),
                            ("x", "=?base64?eA?="),
                            ("x", "=?base64?/w==?="),
                            ("=?base64?eA==?=", "=?base64?eA==?="),
                            ("x", "=?BASE64?eA==?=")):
            with self.subTest(value=value):
                self.assert_refused(self.ask(name=name, headers={"mcp-name": value}),
                                    400, -32020)

    def test_a_call_naming_no_tool_does_not_run(self):
        for name in (None, 7, {"a": 1}):
            with self.subTest(name=name):
                self.assert_refused(self.ask(name=name), 400, -32020)
                self.assert_refused(self.ask(name=name, headers={"mcp-name": "7"}),
                                    400, -32020)
        # Repeated faithfully, an empty one is `protocol.handle`'s to refuse.
        self.assert_refused(self.ask(name=""), 200, -32602)

    def test_a_method_that_is_not_served_is_a_404(self):
        for method in ("ping", "subscriptions/listen", "resources/list", "tasks/update",
                       "tasks/list"):
            with self.subTest(method=method):
                self.assert_refused(self.ask(method), 404, -32601)

    def test_arguments_that_are_not_an_object_stay_inside_a_200(self):
        for arguments in (False, 0, "", [], "abc"):
            with self.subTest(arguments=arguments):
                self.assert_refused(self.ask(arguments=arguments), 200, -32602)

    def test_a_malformed_message_is_answered_as_the_handshake_answers_it(self):
        headers, message = self.request()
        for bad in ([message], "x", None, {**message, "id": float("nan")},
                    {**message, "jsonrpc": "1.0"}, {**message, "method": 7}):
            with self.subTest(message=bad):
                status, answer = self.modern.handle(headers, bad, [], self.execute,
                                                    self.tasks)
                self.assertEqual(status, 200)
                self.assertEqual(answer["error"]["code"], -32600)
                self.assertEqual(answer, self.modern.protocol.handle(bad, []))
        self.assertEqual(self.ran, [])

    def test_a_notification_is_accepted_and_says_nothing(self):
        # Headers unchecked: the revision leaves them undefined for a notification.
        message = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                   "params": {"_meta": META}}
        self.assertEqual(self.modern.handle({}, message, [], self.execute, self.tasks),
                         (202, None))


class ResultTests(ModernTestCase):

    def test_discover_says_what_is_served(self):
        status, answer = self.ask("server/discover")
        self.assertEqual(status, 200)
        self.assertEqual(answer, {"jsonrpc": "2.0", "id": 7, "result": {
            "resultType": "complete", "supportedVersions": SUPPORTED,
            "capabilities": {"tools": {}, "extensions": {
                "io.modelcontextprotocol/tasks": {}}},
            "ttlMs": 0, "cacheScope": "private", "_meta": SERVER}})

    def test_the_list_carries_its_fields(self):
        tool = {"name": "acme__get", "description": "Get.",
                "inputSchema": {"type": "object"}}
        status, answer = self.ask("tools/list", listing=[tool])
        self.assertEqual(status, 200)
        self.assertEqual(answer, {"jsonrpc": "2.0", "id": 7, "result": {
            "resultType": "complete", "tools": [tool], "ttlMs": 0,
            "cacheScope": "private", "_meta": SERVER}})

    def test_the_list_is_served_without_the_header_annotation(self):
        listing = [{"name": "acme__get", "description": "", "inputSchema": {
            "type": "object", "properties": {
                "owner": {"type": "string", "x-mcp-header": "owner"}}}}]
        before = copy.deepcopy(listing)
        _, answer = self.ask("tools/list", listing=listing)
        self.assertEqual(answer["result"]["tools"][0]["inputSchema"], {
            "type": "object", "properties": {"owner": {"type": "string"}}})
        self.assertEqual(listing, before)

    def test_the_gateways_own_result_is_complete_and_says_no_more(self):
        _, answer = self.ask()
        self.assertEqual(answer["result"], {"resultType": "complete", "content": [],
                                            "isError": False})

    def test_a_recorded_result_goes_out_after_the_marker(self):
        encode = self.modern.protocol.encode
        for wire, sent in (
                (b'{"b": 2, "a": 1}', b'{"resultType":"complete","b": 2, "a": 1}'),
                (b"{}", b'{"resultType":"complete"}')):
            for result in (json.loads(wire), None):
                with self.subTest(wire=wire, result=result):
                    self.execute = lambda _n, _a, r=result, w=wire: (
                        self.modern.protocol.EncodedResult(r, w))
                    _, answer = self.ask()
                    self.assertEqual(
                        encode(answer), b'{"jsonrpc":"2.0","id":7,"result":' + sent + b"}")
                    self.assertIs(answer["result"].wire, wire)
                    self.assertIs(answer["result"].result, result)


class TaskTests(ModernTestCase):
    """The tasks extension's envelope: who is offered a task, and what its two methods
    require and answer. What a poll does is tests/test_tool_execution.py's."""

    #: Capabilities that do not declare the extension.
    UNDECLARED = ({}, {"extensions": {}}, {"extensions": None}, {"extensions": []},
                  {"extensions": ["io.modelcontextprotocol/tasks"]},
                  {"extensions": {"io.modelcontextprotocol/tasks": None}},
                  {"extensions": {"io.modelcontextprotocol/other": {}}},
                  {"io.modelcontextprotocol/tasks": {}})

    def execute(self, name, arguments, **said):
        self.ran.append((name, arguments, said))
        return self.task if said.get("task") else {"content": [], "isError": False}

    def undeclared(self):
        for capabilities in self.UNDECLARED:
            with self.subTest(capabilities=capabilities):
                self.ran.clear()
                yield {**META, "io.modelcontextprotocol/clientCapabilities": capabilities}

    def poll(self, method="tasks/get", **params):
        return self.ask(method, **{"meta": TASKS_META, "taskId": TASK_ID, **params})

    def test_a_call_that_declares_it_can_be_answered_with_a_task(self):
        self.assertEqual(self.ask(meta=TASKS_META), (200, {
            "jsonrpc": "2.0", "id": 7, "result": {"resultType": "task", **ON_THE_WIRE}}))
        self.assertEqual(self.ran, [("acme__get", {}, {"task": True})])

    def test_a_call_that_does_not_is_run_as_ever(self):
        for meta in self.undeclared():
            _, answer = self.ask(meta=meta)
            self.assertEqual(answer["result"]["resultType"], "complete")
            self.assertEqual(self.ran, [("acme__get", {}, {})])

    def test_with_no_executor_a_declared_call_is_refused_as_ever(self):
        self.execute = None
        self.assertEqual(self.ask(meta=TASKS_META), self.ask())

    def test_a_declared_call_that_is_not_held_is_complete(self):
        self.execute = lambda _name, _arguments, task: {"content": []}
        self.assertEqual(self.ask(meta=TASKS_META)[1]["result"],
                         {"resultType": "complete", "content": []})

    def test_a_poll_answers_where_the_task_stands(self):
        for status in ("working", "cancelled"):
            with self.subTest(status=status):
                self.task = self.task._replace(status=status)
                self.assertEqual(self.poll(), (200, {
                    "jsonrpc": "2.0", "id": 7,
                    "result": {"resultType": "complete", **ON_THE_WIRE,
                               "status": status}}))
                self.assertEqual(self.ran.pop(), ("get", TASK_ID))

    def test_a_finished_task_carries_the_recorded_bytes_verbatim(self):
        wire = b'{"b": 2, "a": 1}'
        for result, sent in ((self.modern.protocol.EncodedResult(None, wire), wire),
                             ({"b": 2}, b'{"b":2}')):
            with self.subTest(sent=sent):
                self.task = self.task._replace(status="completed", result=result)
                _, answer = self.poll()
                body = self.modern.protocol.encode(answer)
                self.assertTrue(body.endswith(b',"result":' + sent + b"}}"), body)
                got = json.loads(body)["result"]
                self.assertEqual(got.pop("result"), json.loads(sent))
                self.assertEqual(got, {"resultType": "complete", **ON_THE_WIRE,
                                       "status": "completed"})

    def test_a_cancel_is_acknowledged_with_nothing(self):
        self.assertEqual(self.poll("tasks/cancel"), (200, {
            "jsonrpc": "2.0", "id": 7, "result": {"resultType": "complete"}}))
        self.assertEqual(self.ran, [("cancel", TASK_ID)])

    def test_a_refusal_is_an_error_with_its_code(self):
        self.task = self.modern.protocol.Refusal(-32602, "no such task")
        for method in ("tasks/get", "tasks/cancel"):
            with self.subTest(method=method):
                self.assertEqual(self.poll(method), (200, {
                    "jsonrpc": "2.0", "id": 7,
                    "error": {"code": -32602, "message": "no such task"}}))

    def test_a_task_method_without_the_declaration_is_refused_naming_it(self):
        for method in ("tasks/get", "tasks/cancel"):
            for meta in self.undeclared():
                error = self.assert_refused(self.poll(method, meta=meta), 400, -32021)
                self.assertEqual(error["data"], {"requiredCapabilities": {
                    "extensions": {"io.modelcontextprotocol/tasks": {}}}})

    def test_the_name_header_repeats_the_task_id(self):
        for method in ("tasks/get", "tasks/cancel"):
            for sent in (None, "b" * 32):
                with self.subTest(method=method, sent=sent):
                    self.assert_refused(self.poll(method, headers={"mcp-name": sent}),
                                        400, -32020)
            with self.subTest(method=method, task_id=7):
                self.assert_refused(self.poll(method, taskId=7,
                                              headers={"mcp-name": "7"}), 400, -32020)


class AnnotationTests(ModernTestCase):

    def strip(self, schema):
        before = copy.deepcopy(schema)
        stripped = self.modern.unannotated(schema)
        self.assertEqual(schema, before)
        return stripped

    def test_it_is_gone_at_any_depth_of_properties(self):
        def schema(**mark):
            leaf = {"type": "string", "description": "d", **mark}
            return {"type": "object", "required": ["a"], "properties": {
                "a": leaf, "b": {"type": "object", **mark, "properties": {
                    "c": leaf, "d": {"properties": {"e": leaf}}}}}}
        self.assertEqual(self.strip(schema(**{"x-mcp-header": "H"})), schema())

    def test_a_property_of_that_name_stays(self):
        schema = {"properties": {"x-mcp-header": {"type": "string"}}}
        self.assertEqual(self.strip(schema), schema)

    def test_one_anywhere_else_stays(self):
        # The revision calls such a tool invalid and has the client drop it: not hidden.
        marked = {"type": "string", "x-mcp-header": "H"}
        schema = {"x-mcp-header": "root", "properties": {
            "list": {"type": "array", "items": marked},
            "either": {"anyOf": [marked]}}}
        self.assertEqual(self.strip(schema), schema)

    def test_a_schema_of_an_odd_shape_is_left_as_it_is(self):
        for schema in ({}, [], True, {"properties": []}, {"properties": None},
                       {"properties": {"a": True, "b": None, "c": []}}):
            with self.subTest(schema=schema):
                self.assertEqual(self.strip(schema), schema)

    def test_a_very_deep_chain_does_not_raise(self):
        depth = 50_000
        schema = {"x-mcp-header": "root"}
        for _ in range(depth):
            schema = {"x-mcp-header": "H", "properties": {"a": schema}}
        node = self.modern.unannotated(schema)
        for _ in range(depth):
            node = node["properties"]["a"]
            self.assertNotIn("x-mcp-header", node)


if __name__ == "__main__":
    unittest.main()
