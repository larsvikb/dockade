#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""MCP revision 2026-07-28: its names, and how a header carries a value.

Shared vocabulary and nothing else, so it imports neither side of the gateway: the
agent's side reads it in `agent_modern.py`. The revision has no handshake: each request
carries its version and the client's capabilities in ``params._meta``, and repeats some
of its body in HTTP headers for whatever routes between client and server.
"""
from __future__ import annotations

import base64
import re

VERSION = "2026-07-28"

# Keys of a request's `_meta`, and of a result's.
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER = "io.modelcontextprotocol/serverInfo"

# Lower case, as Starlette stores them; a header's name ignores case.
HEADER_VERSION = "mcp-protocol-version"
HEADER_METHOD = "mcp-method"
HEADER_NAME = "mcp-name"

#: The key of a property's schema that asks the client to repeat the argument in an
#: `Mcp-Param-<value>` header.
PARAM_ANNOTATION = "x-mcp-header"

# The revision's own error codes; the others are JSON-RPC's (`protocol.py`).
HEADER_MISMATCH = -32020
UNSUPPORTED_VERSION = -32022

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
