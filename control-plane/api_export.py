# SPDX-License-Identifier: Apache-2.0
"""Whole-policy JSON export across every governed surface: MCP servers, tool rules,
permanent tool pins, standing egress rules, and standing repo rules. On the management
listener only, like everything that reads standing policy.

Moved out of ``api_mcp`` once the file spanned egress and repo policy too; reads tables
by SQL inside one snapshot transaction and imports no ``api_*`` module.
"""
from __future__ import annotations

import json
import re

import inventory
import policy
import store
from fastapi import APIRouter
from fastapi.responses import Response

router = APIRouter()

# ── Policy export ────────────────────────────────────────────────────────────
# The server registrations, tool rules, permanent pins, and standing egress and repo
# rules as one file (control-plane/DESIGN.md, "The policy export"). Each pattern below
# is the shape a stored value must have whole to be exported; the reasons for
# withholding at all (and why egress and repo patterns are exported as stored) are
# there.

_EXPORT_FORMAT = "dockade-policy"
# 2: each tool rule carries `run_first`.
# 3: `tool_pins`, the permanent pinned allows.
# 4: `egress_rules` and `repo_rules`, the standing egress and repo policy.
_EXPORT_VERSION = 4

# A word of a header name or a path: ASCII letters only, at most 16. Long enough for
# `Authorization` (13) and `Subscription` (12); a run of 17 letters, or any digit, is
# a key rather than a word.
_EXPORT_WORD = "[A-Za-z]{1,16}"
# `{secret}`, or one scheme word, one space, `{secret}`. The scheme word is letters and
# '-', up to 23, so `SharedAccessSignature` (21), `Zoho-oauthtoken` and
# `Klaviyo-API-Key` are kept; 24 is `policy._TOKEN_RUN_MIN`'s pasted token. Nothing
# may follow `{secret}`, which is where a pasted token sits beside the reference.
_EXPORT_TEMPLATE_RE = re.compile(r"(?:[A-Za-z-]{1,23} )?\{secret\}")
# Words joined by single '-'. Narrower than the write-time format
# (`policy._HEADER_CHARS`, up to `policy._HEADER_MAX_LEN`), which admits a hex key, a
# UUID or any alphanumeric token as a header name.
_EXPORT_HEADER_RE = re.compile(rf"{_EXPORT_WORD}(?:-{_EXPORT_WORD})*")
# '/'-separated segments, each words joined by single '-', '_' or '.', or a version
# (`v` and 1 to 3 digits); a trailing '/' allowed. A hosted server's key can sit in a
# path segment, and `policy._PATH_RE` admits it. Every split here is fixed by a
# separator, so a failed match stays linear in the path's length.
_EXPORT_SEGMENT = rf"(?:v[0-9]{{1,3}}|{_EXPORT_WORD}(?:[-_.]{_EXPORT_WORD})*)"
_EXPORT_PATH_RE = re.compile(rf"/(?:{_EXPORT_SEGMENT}(?:/{_EXPORT_SEGMENT})*/?)?")
# A piece of a pinned string value: 1-23 ASCII letters, 1-23 digits, or a version
# (`v` and 1-3 digits, as in `_EXPORT_SEGMENT`). 24 is `policy._TOKEN_RUN_MIN`'s
# pasted token; any other mixed letter-and-digit piece (hex, base64, alphanumeric
# keys, UUIDs) is withheld.
_EXPORT_PIN_PIECE = r"(?:v[0-9]{1,3}|[A-Za-z]{1,23}|[0-9]{1,23})"
# Empty string, `/` alone, or pieces joined by single separators from `-_./:@#`, led
# by at most one of `/`, `#`, `@`, `.`, `./`, `../`, `~/` or a 1-23 letter scheme and
# `://`, with an optional trailing `/`. Every split is fixed by a separator, so a
# failed match stays linear in the value's length.
_EXPORT_PIN_VALUE_RE = re.compile(
    rf"|/|(?:[A-Za-z]{{1,23}}://|\.\./|\./|~/|[/.#@])?{_EXPORT_PIN_PIECE}"
    rf"(?:[-_./:@#]{_EXPORT_PIN_PIECE})*/?"
)


def _withheld(value, pattern) -> tuple:
    """``value`` and False if it is null or a string ``pattern`` matches whole; else
    None and True. SQLite will hold a BLOB in a TEXT column, and the export withholds
    it rather than failing on it."""
    if value is None:
        return None, False
    if isinstance(value, str) and pattern.fullmatch(value):
        return value, False
    return None, True


def _export_server(row) -> dict:
    """``_server_view``'s fields, every one a registration is recreated from, with a
    flag beside each field withheld by shape."""
    header, header_withheld = _withheld(row["auth_header"], _EXPORT_HEADER_RE)
    template, template_withheld = _withheld(row["auth_template"], _EXPORT_TEMPLATE_RE)
    path, path_withheld = _withheld(row["path"], _EXPORT_PATH_RE)
    return {"server": row["server"], "enabled": bool(row["enabled"]),
            "auth": {"type": row["auth_type"],
                     "header": header, "header_withheld": header_withheld,
                     "template": template, "template_withheld": template_withheld},
            "endpoint": {"port": row["port"], "path": path,
                         "path_withheld": path_withheld},
            "created_at": row["created_at"]}


def _export_pin_value(value: object) -> tuple:
    """``value`` and False if it is a bool, an integer of at most 23 digits, or a
    string matching ``_EXPORT_PIN_VALUE_RE``; else None and True."""
    # `bool` subclasses `int` in Python, so check it before `int`.
    if isinstance(value, bool):
        return value, False
    if isinstance(value, int):
        return (value, False) if abs(value) < 10**23 else (None, True)
    if isinstance(value, str) and _EXPORT_PIN_VALUE_RE.fullmatch(value):
        return value, False
    return None, True


def _export_pin(row) -> dict:
    """One permanent pin row, with ``schema_digest`` and each pinned value checked
    by shape and flagged when withheld."""
    digest, digest_withheld = _withheld(row["schema_digest"], inventory._DIGEST_RE)
    # Read as policy reads it (a BLOB of valid JSON included). A token-shaped field
    # name withholds the whole `pins` list rather than dropping one entry, which
    # would widen the pin.
    parsed = policy._parse_pins(row["pins_json"])
    if parsed is None or any(
        policy._token_run(field, policy._HEADER_TOKEN_CHARS) is not None
        for field in parsed
    ):
        pins, pins_withheld = None, True
    else:
        pins_withheld = False
        pins = []
        for field in sorted(parsed):
            val, withheld = _export_pin_value(parsed[field])
            pins.append({"field": field, "value": val, "withheld": withheld})
    return {"server": row["server"], "tool": row["tool"],
            "pins": pins, "pins_withheld": pins_withheld,
            "schema_digest": digest, "schema_digest_withheld": digest_withheld,
            "created_at": row["created_at"]}


def _export_class_rule(row) -> dict:
    """One class-scoped standing rule (``rules`` or ``repo_rules``) without its
    local id or derived scope."""
    return {"pattern": row["pattern"], "client_class": row["client_class"],
            "action": row["action"], "source": row["source"],
            "created_at": row["created_at"]}


def _policy_export(conn) -> dict:
    """The export document, read from ``conn``, which must have no transaction open.

    All reads in one deferred transaction, so a rule or pin written between them
    cannot land in a file whose servers were read before its server was registered.
    Here rather than in the route, so every caller gets the one snapshot. No row
    carries an `id`: ids are local to a store, and each section is keyed and ordered
    by its natural key (`server`, `(server, tool)`, `(server, tool, pins_json)`, or
    `(client_class, pattern)`)."""
    conn.execute("BEGIN")
    try:
        servers = conn.execute(
            "SELECT server, enabled, auth_type, auth_header, auth_template, "
            "created_at, port, path FROM mcp_servers ORDER BY server").fetchall()
        rules = conn.execute(
            "SELECT server, tool, action, source, created_at, run_first "
            "FROM tool_rules ORDER BY server, tool").fetchall()
        pins = conn.execute(
            "SELECT server, tool, pins_json, schema_digest, created_at "
            "FROM tool_pins WHERE expires_at IS NULL AND sandbox = '' "
            "ORDER BY server, tool, pins_json").fetchall()
        egress = conn.execute(
            "SELECT pattern, client_class, action, source, created_at "
            "FROM rules ORDER BY client_class, pattern").fetchall()
        repos = conn.execute(
            "SELECT pattern, client_class, action, source, created_at "
            "FROM repo_rules ORDER BY client_class, pattern").fetchall()
    finally:
        conn.rollback()
    return {"format": _EXPORT_FORMAT, "format_version": _EXPORT_VERSION,
            "mcp_servers": [_export_server(r) for r in servers],
            "tool_rules": [{"server": r["server"], "tool": r["tool"],
                            "action": r["action"], "run_first": r["run_first"] == 1,
                            "source": r["source"],
                            "created_at": r["created_at"]} for r in rules],
            "tool_pins": [_export_pin(r) for r in pins],
            "egress_rules": [_export_class_rule(r) for r in egress],
            "repo_rules": [_export_class_rule(r) for r in repos]}


def _export_bytes(doc: dict) -> bytes:
    """The file: keys in the order built, a two-space indent, ASCII only, a final
    newline. One store gives the same bytes every time."""
    return (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")


@router.get("/api/policy/export")
def api_policy_export() -> Response:
    """Every server registration, tool rule, permanent pin, and standing egress and
    repo rule, as the file the page downloads.

    Served as bytes rather than a dict, so the file is exactly what ``_export_bytes``
    wrote and the page saves it unchanged."""
    with store._connect() as conn:
        doc = _policy_export(conn)
    return Response(_export_bytes(doc), media_type="application/json")
