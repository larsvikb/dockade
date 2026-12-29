# SPDX-License-Identifier: Apache-2.0
"""A request in MCP revision 2026-07-28, as the gateway sends it to a tool server
(tool-gateway/modern.py).

On the module alone: the envelope, the headers that repeat it, and what is refused rather
than sent. The headers are made of text the agent and a server chose, so most of these
assert the whole set of headers: one more, or one altered, is the failure. That they reach
a server so is tests/test_tool_sessions.py's and tests/test_tool_execution.py's.
"""
from __future__ import annotations

import http.client
import json
import unittest

from _loader import load_agent_modern

CLIENT = {"name": "acme-client", "version": "1"}
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": CLIENT,
        "io.modelcontextprotocol/clientCapabilities": {}}

#: The examples in the revision's transport page, "Value Encoding".
SPEC_EXAMPLES = {
    "us-west1": "us-west1",
    "Hello, 世界": "=?base64?SGVsbG8sIOS4lueVjA==?=",
    " padded ": "=?base64?IHBhZGRlZCA=?=",
    "line1\nline2": "=?base64?bGluZTEKbGluZTI=?=",
    "=?base64?literal?=": "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
}


def annotated(kind: object = "string", name: object = "Region") -> dict:
    return {"type": kind, "x-mcp-header": name}


def schema(**properties) -> dict:
    return {"type": "object", "properties": properties}


def nested(levels: int, inner: dict) -> dict:
    for _ in range(levels):
        inner = schema(a=inner)
    return inner


class ModernTestCase(unittest.TestCase):

    def setUp(self):
        self.modern = load_agent_modern().modern

    def call(self, arguments: object, tool_schema: object = None,
             name: str = "get_widget") -> tuple[dict, dict]:
        return self.modern.enveloped(
            {"jsonrpc": "2.0", "method": "tools/call",
             "params": {"name": name, "arguments": arguments}},
            CLIENT, schema() if tool_schema is None else tool_schema)

    def params(self, arguments: object, tool_schema: dict) -> dict:
        """The `Mcp-Param-*` headers, once the other three are seen to be as ever."""
        _message, headers = self.call(arguments, tool_schema)
        self.assertEqual(
            [headers.pop(name) for name in
             ("mcp-protocol-version", "mcp-method", "mcp-name")],
            ["2026-07-28", "tools/call", "get_widget"])
        return headers


class EnvelopeTests(ModernTestCase):

    def test_a_list_carries_its_version_and_method_and_nothing_else(self):
        message = {"jsonrpc": "2.0", "method": "tools/list", "params": {}}
        self.assertEqual(self.modern.enveloped(message, CLIENT), (
            {"jsonrpc": "2.0", "method": "tools/list", "params": {"_meta": META}},
            {"mcp-protocol-version": "2026-07-28", "mcp-method": "tools/list"}))
        # A copy: the same message is also what goes under a session.
        self.assertEqual(message["params"], {})

    def test_a_call_carries_its_tool_and_its_arguments_unchanged(self):
        arguments = {"region": "us-west1", "_meta": "the tool's own", "n": 42.0}
        message, headers = self.call(arguments, schema(region=annotated()))
        self.assertEqual(message, {
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "get_widget", "arguments": arguments, "_meta": META}})
        self.assertIs(message["params"]["arguments"], arguments)
        self.assertEqual(headers, {
            "mcp-protocol-version": "2026-07-28", "mcp-method": "tools/call",
            "mcp-name": "get_widget", "mcp-param-Region": "us-west1"})

    def test_a_name_no_header_can_carry_is_encoded(self):
        _message, headers = self.call({}, name="größe\r\nX-Evil: 1")
        self.assertEqual(self.modern.decode_value(headers["mcp-name"]),
                         "größe\r\nX-Evil: 1")
        self.assertTrue(headers["mcp-name"].isascii())


class ValueTests(ModernTestCase):

    def test_the_specs_examples(self):
        for text, value in SPEC_EXAMPLES.items():
            with self.subTest(text):
                self.assertEqual(self.modern.encode_value(text), value)

    def test_every_value_is_one_line_a_header_hands_back(self):
        texts = ["", "a b", "a\tb", "\ta", "a\t", " a", "a ", "\r", "a\r\n b", "\x00",
                 "\x7f", "\x80", "\xa0a", "=?base64?", "=?base64?=", "=?base64?a",
                 "a?=", "=?BASE64?a?=", "=?base64?!?=", "\U0001f600",
                 *map(chr, range(256))]
        for text in texts:
            with self.subTest(repr(text)):
                value = self.modern.encode_value(text)
                self.assertRegex(value, r"\A(?:[!-~](?:[ -~\t]*[!-~])?)?\Z")
                self.assertEqual(self.modern.decode_value(value), text)

    def test_what_needs_no_encoding_goes_as_it_is(self):
        for text in ("a b", "a\tb", "=?base64?a", "a?=", "=?BASE64?a?="):
            with self.subTest(text):
                self.assertEqual(self.modern.encode_value(text), text)

    def test_the_overlapping_markers_are_encoded(self):
        # It starts and ends with them, in ten characters where the two take eleven.
        self.assertEqual(self.modern.encode_value("=?base64?="),
                         "=?base64?PT9iYXNlNjQ/PQ==?=")


class ParamTests(ModernTestCase):

    def test_each_kind_of_value_as_its_text(self):
        safe = 2 ** 53 - 1
        for value, text in (("a", "a"), ("", ""), (True, "true"), (False, "false"),
                            (0, "0"), (-7, "-7"), (42, "42"), (42.0, "42"),
                            (-0.0, "0"), (1e3, "1000"), (safe, str(safe)),
                            (-safe, str(-safe)), (float(safe), str(safe))):
            for kind in ("string", "integer", "boolean"):
                with self.subTest(value=value, kind=kind):
                    self.assertEqual(
                        self.params({"region": value}, schema(region=annotated(kind))),
                        {"mcp-param-Region": text})

    def test_an_argument_absent_or_null_has_no_header(self):
        tool = schema(region=annotated(), at=schema(zone=annotated(name="Zone")))
        for arguments in ({}, {"region": None}, {"other": "a"}, {"at": None},
                          {"at": {}}, {"at": "x"}, {"at": ["zone"]},
                          {"at": {"zone": None}}, None, [], "region"):
            with self.subTest(arguments):
                self.assertEqual(self.params(arguments, tool), {})

    def test_a_nested_argument_is_read_at_its_own_path(self):
        tool = schema(zone=schema(), at=schema(zone=annotated(name="Zone")))
        self.assertEqual(self.params({"zone": "no", "at": {"zone": "yes"}}, tool),
                         {"mcp-param-Zone": "yes"})

    def test_text_cannot_add_or_alter_a_header(self):
        value = "a\r\nAuthorization: Bearer stolen\r\nMcp-Name: other"
        _message, headers = self.call({"region": value}, schema(region=annotated()))
        self.assertEqual(set(headers), {"mcp-protocol-version", "mcp-method",
                                        "mcp-name", "mcp-param-Region"})
        self.assertEqual(self.modern.decode_value(headers["mcp-param-Region"]), value)
        connection = http.client.HTTPConnection("mcp-acme")
        connection.putrequest("POST", "/mcp")
        for name, text in headers.items():
            connection.putheader(name, text)  # refuses a line break in either
        self.assertNotIn(b"stolen", b"".join(connection._buffer))

    def test_an_argument_no_header_can_carry_refuses_the_call(self):
        beyond = 2 ** 53
        for number, value in enumerate((
                beyond, -beyond, float(beyond), 1e300, 1.5, float("inf"),
                float("nan"), 10 ** 5000, {}, {"a": 1}, [], ["a"],
                json.loads('"\\ud800"'))):
            with self.subTest(number):
                with self.assertRaises(self.modern.Unmirrorable) as caught:
                    self.call({"region": value}, schema(region=annotated()))
                self.assertEqual(
                    str(caught.exception),
                    "the argument its server wants repeated in the header "
                    "Mcp-Param-Region is not text UTF-8 can carry, a boolean, or an "
                    "integer between -(2^53-1) and 2^53-1")

    def test_a_refusal_quotes_an_annotation_cut_short(self):
        with self.assertRaises(self.modern.Unmirrorable) as caught:
            self.call({"region": []}, schema(region=annotated(name="x" * 5000)))
        self.assertIn(f"Mcp-Param-{'x' * 60} is not", str(caught.exception))


class AnnotationTests(ModernTestCase):

    def refused(self, tool: object) -> str:
        with self.assertRaises(self.modern.Unmirrorable) as caught:
            self.modern.annotations(tool)
        return str(caught.exception)

    def test_where_annotations_are_read_from(self):
        tool = schema(region=annotated(), plain={"type": "string"},
                      at=schema(zone=annotated("boolean", "z!#$%&'*+-.^_`|~9")))
        self.assertEqual(self.modern.annotations(tool), {
            ("region",): "Region", ("at", "zone"): "z!#$%&'*+-.^_`|~9"})
        for tool in ({}, {"properties": []}, {"properties": {"a": True}}, True, None):
            with self.subTest(tool):
                self.assertEqual(self.modern.annotations(tool), {})

    def test_a_value_that_is_no_header_name(self):
        for name in ("", "a b", "a:b", "a\r\nX-Evil: 1", "a\n", "größe", "a\x00", 5, None,
                     True, ["Region"], {}):
            with self.subTest(repr(name)):
                self.assertEqual(self.refused(schema(region=annotated(name=name))),
                                 "its input schema has an x-mcp-header that is no "
                                 "header name")

    def test_a_property_of_another_type(self):
        for kind in ("number", "object", "array", "null", None, ["string"],
                     ["string", "null"], {}):
            with self.subTest(kind):
                self.assertEqual(self.refused(schema(region=annotated(kind))),
                                 "its input schema has x-mcp-header on a property that "
                                 "is no string, integer or boolean")
        self.assertIn("no string", self.refused(schema(region={"x-mcp-header": "R"})))

    def test_two_that_differ_only_in_case(self):
        for other in ("Region", "rEGION"):
            for where in (schema(region=annotated(), b=annotated(name=other)),
                          schema(region=annotated(), b=schema(c=annotated(name=other)))):
                with self.subTest(other):
                    self.assertEqual(self.refused(where),
                                     "its input schema has the same x-mcp-header on two "
                                     "properties")

    def test_one_that_properties_alone_do_not_reach(self):
        single = ("items", "additionalItems", "contains", "additionalProperties",
                  "unevaluatedProperties", "unevaluatedItems", "propertyNames", "not",
                  "if", "then", "else", "contentSchema")
        several = ("prefixItems", "items", "anyOf", "allOf", "oneOf")
        maps = ("patternProperties", "$defs", "definitions", "dependentSchemas",
                "dependencies")
        for where in ({**annotated(), "type": "string"},
                      *({word: annotated()} for word in single),
                      *({word: [{}, annotated()]} for word in several),
                      *({word: {"a": annotated()}} for word in maps),
                      # Through `properties` again, and still out of reach.
                      {"items": schema(a=annotated())},
                      schema(a={"patternProperties": {"b": annotated()}}),
                      schema(a={"type": "array", "items": annotated()})):
            with self.subTest(where):
                self.assertEqual(self.refused(where),
                                 "its input schema has x-mcp-header somewhere other than "
                                 "on a plain property")

    def test_the_word_in_data_or_as_an_arguments_name_is_no_annotation(self):
        data = {"x-mcp-header": "a b"}
        for tool in ({"default": data, "const": data, "enum": [data],
                      "examples": [data], "x-other": data},
                     schema(**{"x-mcp-header": {"type": "string"}}),
                     {"$defs": {"x-mcp-header": {"type": "string"}}}):
            with self.subTest(tool):
                self.assertEqual(self.modern.annotations(tool), {})

    def test_a_schema_too_deep_to_look_through(self):
        # The property's own schema is the hundredth, then the hundred-and-first.
        found = self.modern.annotations(nested(99, schema(b=annotated())))
        self.assertEqual(list(found.values()), ["Region"])
        for tool in (nested(101, {}), nested(100, schema(b=annotated())),
                     nested(50_000, {}), {"items": nested(100, {})}):
            self.assertEqual(self.refused(tool),
                             "its input schema is more than 100 schemas deep, too deep to "
                             "look for x-mcp-header in")


if __name__ == "__main__":
    unittest.main()
