#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MCP revision 2026-07-28: its names, how a header carries a value, and a request in it.

No I/O, and it imports neither side of the gateway. The agent's side, `agent_modern.py`,
reads the names and calls ``decode_value``; the upstream side sends a server that speaks
the revision what ``enveloped`` builds (`sessions.py` for its tool list, `execute.py` for
a call). The revision has no handshake: each request carries its version and the client's
capabilities in ``params._meta``, and repeats some of its body in HTTP headers for
whatever routes between client and server.

THE HEADERS ARE BUILT FROM UNTRUSTED TEXT: a tool's name and arguments are the agent's,
and which arguments are repeated, under which names, is the server's. So a name is held
to HTTP's token characters behind a fixed prefix, a value to visible ASCII, space and
tab or their Base64 (``encode_value``), and what fits neither raises ``Unmirrorable``
and is never sent.
"""
from __future__ import annotations

import base64
import re

VERSION = "2026-07-28"

# Keys of a request's `_meta`, and of a result's.
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT = "io.modelcontextprotocol/clientInfo"
META_SERVER = "io.modelcontextprotocol/serverInfo"

# Lower case, as Starlette stores them; a header's name ignores case.
HEADER_VERSION = "mcp-protocol-version"
HEADER_METHOD = "mcp-method"
HEADER_NAME = "mcp-name"
#: What a server's `x-mcp-header` is joined to: it can name no header outside this.
HEADER_PARAM = "mcp-param-"

#: The key of a property's schema that asks the client to repeat the argument in an
#: `Mcp-Param-<value>` header.
PARAM_ANNOTATION = "x-mcp-header"

# A result's `resultType`: the result is final, or the server wants input first and the
# request is to be sent again with it. An absent one is the first.
COMPLETE = "complete"
INPUT_REQUIRED = "input_required"

#: The tasks extension, as both sides name it among their capabilities' `extensions`, and
#: the `resultType` of a call answered with a task.
TASKS = "io.modelcontextprotocol/tasks"
TASK = "task"

# The revision's own error codes; the others are JSON-RPC's (`protocol.py`).
HEADER_MISMATCH = -32020
MISSING_CAPABILITY = -32021
UNSUPPORTED_VERSION = -32022
#: A server that answers with one of these speaks the revision, whatever it refused.
ERRORS = frozenset({HEADER_MISMATCH, MISSING_CAPABILITY, UNSUPPORTED_VERSION})

#: What a header value may hold unencoded: visible ASCII, space and tab.
_PLAIN = re.compile(r"[\t\x20-\x7e]*")
#: The form anything else travels in: Base64 of its UTF-8. The markers are
#: case-sensitive.
_ENCODED = re.compile(r"=\?base64\?(.*)\?=")


def decode_value(value: str) -> str | None:
    """The text a header value stands for, or None if it is not one the revision
    allows: a character that had to be encoded, or an encoding that does not decode."""
    if not _PLAIN.fullmatch(value):
        return None
    encoded = _ENCODED.fullmatch(value)
    if encoded is None:
        return value
    try:
        return base64.b64decode(encoded.group(1), validate=True).decode("utf-8")
    except ValueError:  # `binascii.Error` and `UnicodeDecodeError` are both one
        return None


def encode_value(text: str) -> str:
    """``text`` as a header value: itself where the header hands it back unchanged, else
    Base64 of its UTF-8 between the markers. Encoded are any character `_PLAIN` lacks, a
    space or tab at either end, which a reader strips, and text that itself starts and
    ends with the markers. Raises ``UnicodeEncodeError`` on a lone surrogate."""
    if (_PLAIN.fullmatch(text) and text == text.strip(" \t")
            and not (text.startswith("=?base64?") and text.endswith("?="))):
        return text
    return f"=?base64?{base64.b64encode(text.encode('utf-8')).decode('ascii')}?="


class Unmirrorable(ValueError):
    """A call the revision's headers cannot carry, or a tool whose annotations it does
    not allow. The message quotes no argument, and of a server's text only an annotation
    already known to be a header token, cut short."""


#: What an annotation may be: an HTTP field-name token.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")

#: How much of an annotation a refusal quotes.
_TOKEN_SHOWN = 60

#: The `type` an annotated property may have. `number` is not one, nor is a list.
_MIRRORED_TYPES = ("string", "integer", "boolean")

#: The integers a double holds exactly, the only ones a header may repeat.
_SAFE_INTEGER = 2 ** 53 - 1

#: How many schemas deep annotations are looked for. A bound of its own rather than the
#: interpreter's, so a tool is withheld and its call refused at the same depth.
_SCHEMA_DEPTH = 100

#: Keywords whose value is a schema or a list of them, and those whose value maps names
#: to schemas. An annotation inside either is out of place; `properties` alone keeps one
#: in reach. Keywords holding data (`default`, `const`, `enum`, `examples`) are not here:
#: an annotation's name inside data is not an annotation.
_SUBSCHEMAS = frozenset({"items", "prefixItems", "additionalItems", "contains",
                         "additionalProperties", "unevaluatedProperties",
                         "unevaluatedItems", "propertyNames", "not", "if", "then",
                         "else", "anyOf", "allOf", "oneOf", "contentSchema"})
_NAME_MAPS = frozenset({"patternProperties", "$defs", "definitions",
                        "dependentSchemas", "dependencies"})


def annotations(schema: object) -> dict[tuple[str, ...], str]:
    """The arguments ``schema`` asks to have repeated: the path of each annotated
    property, as names within nested `properties`, and its annotation.

    Raises ``Unmirrorable`` if any annotation breaks the revision's rules, which makes
    the whole tool one a client must leave out: not a token, on a property that is no
    string, integer or boolean, one of two that differ at most in case, or anywhere but
    on a property reached through `properties` alone. So does a schema nested too deep to
    look through. Iterative, since a server's schema may nest deeper than the interpreter
    recurses."""
    found: dict[tuple[str, ...], str] = {}
    names: set[str] = set()
    # Each with its path, or None once a keyword other than `properties` led to it.
    pending: list[tuple[object, tuple[str, ...] | None, int]] = [(schema, (), 0)]
    while pending:
        node, path, depth = pending.pop()
        if not isinstance(node, dict):
            continue
        if depth > _SCHEMA_DEPTH:
            raise Unmirrorable(f"its input schema is more than {_SCHEMA_DEPTH} schemas "
                               f"deep, too deep to look for {PARAM_ANNOTATION} in")
        if PARAM_ANNOTATION in node:
            name = node[PARAM_ANNOTATION]
            if not path:
                raise Unmirrorable(f"its input schema has {PARAM_ANNOTATION} somewhere "
                                   f"other than on a plain property")
            if not isinstance(name, str) or not _TOKEN.fullmatch(name):
                raise Unmirrorable(f"its input schema has an {PARAM_ANNOTATION} that is "
                                   f"no header name")
            if node.get("type") not in _MIRRORED_TYPES:
                raise Unmirrorable(f"its input schema has {PARAM_ANNOTATION} on a "
                                   f"property that is no string, integer or boolean")
            if name.lower() in names:
                raise Unmirrorable(f"its input schema has the same {PARAM_ANNOTATION} "
                                   f"on two properties")
            names.add(name.lower())
            found[path] = name
        for keyword, value in node.items():
            if keyword == "properties" and isinstance(value, dict):
                pending += [(item, None if path is None else (*path, name), depth + 1)
                            for name, item in value.items()]
            elif keyword in _NAME_MAPS and isinstance(value, dict):
                pending += [(item, None, depth + 1) for item in value.values()]
            elif keyword in _SUBSCHEMAS:
                pending += [(item, None, depth + 1)
                            for item in (value if isinstance(value, list) else [value])]
    return found


def _mirrored(value: object) -> str | None:
    """An argument as the text its header carries, or None if it has none. A float that
    is a whole number is that integer: JSON does not tell 42.0 from 42."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, int) and abs(value) <= _SAFE_INTEGER:
        return str(value)
    return None


def _param_headers(schema: object, arguments: object) -> dict[str, str]:
    """The header for each annotated argument that is there and not null. Raises
    ``Unmirrorable`` for one no header can carry, and for ``annotations``' reasons."""
    headers = {}
    for path, name in annotations(schema).items():
        value = arguments
        for step in path:
            value = value.get(step) if isinstance(value, dict) else None
        if value is None:
            continue
        text = _mirrored(value)
        try:
            if text is None:
                raise ValueError
            headers[HEADER_PARAM + name] = encode_value(text)
        except ValueError:  # `UnicodeEncodeError` is one
            raise Unmirrorable(
                f"the argument its server wants repeated in the header "
                f"Mcp-Param-{name[:_TOKEN_SHOWN]} is not text UTF-8 can carry, a "
                f"boolean, or an integer between -(2^53-1) and 2^53-1") from None
    return headers


def enveloped(message: dict, client: dict,
              schema: object = None) -> tuple[dict, dict[str, str]]:
    """``message``, a request, as this revision sends it, from ``client`` (its name and
    version): a copy with the envelope in ``params._meta``, and the headers that repeat
    it. Built together, from the one message, so they cannot disagree.

    No client capability is declared. A `tools/call` also gets its tool's name and the
    arguments ``schema``, the tool's ``inputSchema``, annotates. Raises
    ``Unmirrorable``."""
    params = message["params"]
    headers = {HEADER_VERSION: VERSION, HEADER_METHOD: message["method"]}
    if message["method"] == "tools/call":
        headers[HEADER_NAME] = encode_value(params["name"])
        headers.update(_param_headers(schema, params["arguments"]))
    meta = {META_VERSION: VERSION, META_CLIENT: dict(client), META_CAPABILITIES: {}}
    return {**message, "params": {**params, "_meta": meta}}, headers
