# SPDX-License-Identifier: Apache-2.0
"""Whole-policy JSON export across every governed surface: MCP servers, tool rules,
permanent tool pins, standing egress rules, standing repo rules, and push rules. On the
management listener only, like the store's other views: no enforcer bridge serves it, and the agent
gets no read on it (`DESIGN.md` → "The agent gets no read on the policy export").

Moved out of ``api_mcp`` once the file spanned egress and repo policy too; reads tables
by SQL inside one snapshot transaction and imports no ``api_*`` module.
"""
from __future__ import annotations

import json
import math
import re

import inventory
import policy
import store
from fastapi import APIRouter
from fastapi.responses import Response

router = APIRouter()

# ── Policy export ────────────────────────────────────────────────────────────
# The server registrations, tool rules, permanent pins, standing egress and repo rules,
# and push rules as one file (control-plane/DESIGN.md, "The policy export"). Each
# pattern below is the shape a stored value must have whole to be exported; the reasons
# for withholding at all (and why egress and repo patterns are exported as stored) are
# there.

_EXPORT_FORMAT = "dockade-policy"
# 2: each tool rule carries `run_first`.
# 3: `tool_pins`, the permanent pinned allows.
# 4: `egress_rules` and `repo_rules`, the standing egress and repo policy.
# 5: each row carries `fields_withheld`; non-JSON stored values export as null.
# 6: `push_rules`, the push policy.
_EXPORT_VERSION = 6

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


def _decode_text(raw: bytes) -> str | bytes:
    """``text_factory`` for ``_policy_export``: UTF-8 text as ``str``, else the raw
    ``bytes`` so every check withholds it."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw


def _withheld(value, pattern) -> tuple:
    """``value`` and False if it is null or a string ``pattern`` matches whole; else
    None and True. SQLite will hold a BLOB or undecodable TEXT in a TEXT column, and
    the export withholds it rather than failing on it."""
    if value is None:
        return None, False
    if isinstance(value, str) and pattern.fullmatch(value):
        return value, False
    return None, True


def _as_stored(value) -> tuple:
    """``value`` and False if JSON can carry it as stored (null, str, int, or finite
    float); else None and True. Covers BLOBs, undecodable TEXT (returned as ``bytes``
    by ``_decode_text``), and non-finite floats."""
    if value is None or isinstance(value, (str, int)):
        return value, False
    if isinstance(value, float) and math.isfinite(value):
        return value, False
    return None, True


def _take_stored(value, field: str, withheld: list[str]):
    """Run ``_as_stored`` on one copied field, recording ``field`` when withheld."""
    out, flag = _as_stored(value)
    if flag:
        withheld.append(field)
    return out


def _export_server(row) -> dict:
    """``_server_view``'s fields, every one a registration is recreated from, with a
    flag beside each field withheld by shape and ``fields_withheld`` naming any
    copied field JSON cannot carry."""
    withheld: list[str] = []
    server = _take_stored(row["server"], "server", withheld)
    auth_type = _take_stored(row["auth_type"], "auth.type", withheld)
    header, header_withheld = _withheld(row["auth_header"], _EXPORT_HEADER_RE)
    template, template_withheld = _withheld(row["auth_template"], _EXPORT_TEMPLATE_RE)
    port = _take_stored(row["port"], "endpoint.port", withheld)
    path, path_withheld = _withheld(row["path"], _EXPORT_PATH_RE)
    created_at = _take_stored(row["created_at"], "created_at", withheld)
    return {"server": server, "enabled": bool(row["enabled"]),
            "auth": {"type": auth_type,
                     "header": header, "header_withheld": header_withheld,
                     "template": template, "template_withheld": template_withheld},
            "endpoint": {"port": port, "path": path,
                         "path_withheld": path_withheld},
            "created_at": created_at,
            "fields_withheld": sorted(withheld)}


def _export_tool_rule(row) -> dict:
    """One tool rule without its local id, with ``fields_withheld`` naming any copied
    field JSON cannot carry."""
    withheld: list[str] = []
    server = _take_stored(row["server"], "server", withheld)
    tool = _take_stored(row["tool"], "tool", withheld)
    action = _take_stored(row["action"], "action", withheld)
    source = _take_stored(row["source"], "source", withheld)
    created_at = _take_stored(row["created_at"], "created_at", withheld)
    return {"server": server, "tool": tool,
            "action": action, "run_first": row["run_first"] == 1,
            "source": source,
            "created_at": created_at,
            "fields_withheld": sorted(withheld)}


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
    by shape and flagged when withheld, and ``fields_withheld`` naming any copied
    field JSON cannot carry."""
    withheld: list[str] = []
    server = _take_stored(row["server"], "server", withheld)
    tool = _take_stored(row["tool"], "tool", withheld)
    digest, digest_withheld = _withheld(row["schema_digest"], inventory._DIGEST_RE)
    # Read as policy reads it: `policy._parse_pins` rejects any non-str, so a BLOB or
    # undecodable TEXT (returned as `bytes` by `_decode_text`) is withheld. A
    # token-shaped field name withholds the whole `pins` list rather than dropping one
    # entry, which would widen the pin.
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
            val, entry_withheld = _export_pin_value(parsed[field])
            pins.append({"field": field, "value": val, "withheld": entry_withheld})
    created_at = _take_stored(row["created_at"], "created_at", withheld)
    return {"server": server, "tool": tool,
            "pins": pins, "pins_withheld": pins_withheld,
            "schema_digest": digest, "schema_digest_withheld": digest_withheld,
            "created_at": created_at,
            "fields_withheld": sorted(withheld)}


def _export_class_rule(row) -> dict:
    """One class-scoped standing rule (``rules`` or ``repo_rules``) without its
    local id or derived scope, with ``fields_withheld`` naming any copied field JSON
    cannot carry."""
    withheld: list[str] = []
    pattern = _take_stored(row["pattern"], "pattern", withheld)
    client_class = _take_stored(row["client_class"], "client_class", withheld)
    action = _take_stored(row["action"], "action", withheld)
    source = _take_stored(row["source"], "source", withheld)
    created_at = _take_stored(row["created_at"], "created_at", withheld)
    return {"pattern": pattern, "client_class": client_class,
            "action": action, "source": source,
            "created_at": created_at,
            "fields_withheld": sorted(withheld)}


def _export_push_rule(row) -> dict:
    """One push rule without its local id, with ``fields_withheld`` naming any copied
    field JSON cannot carry."""
    withheld: list[str] = []
    return {**{field: _take_stored(row[field], field, withheld)
               for field in ("repo", "client_class", "created_at")},
            "fields_withheld": sorted(withheld)}


def _policy_export(conn) -> dict:
    """The export document, read from ``conn``, which must have no transaction open.

    All reads in one deferred transaction, so a rule or pin written between them
    cannot land in a file whose servers were read before its server was registered.
    Here rather than in the route, so every caller gets the one snapshot. No row
    carries an `id`: ids are local to a store, and each section is keyed and ordered
    by its natural key (`server`, `(server, tool)`, `(server, tool, pins_json)`,
    `(client_class, pattern)`, or `(client_class, repo)`)."""
    conn.execute("BEGIN")
    saved_factory = conn.text_factory
    try:
        conn.text_factory = _decode_text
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
        pushes = conn.execute(
            "SELECT repo, client_class, created_at FROM push_rules "
            "ORDER BY client_class, repo").fetchall()
    finally:
        conn.text_factory = saved_factory
        conn.rollback()
    return {"format": _EXPORT_FORMAT, "format_version": _EXPORT_VERSION,
            "mcp_servers": [_export_server(r) for r in servers],
            "tool_rules": [_export_tool_rule(r) for r in rules],
            "tool_pins": [_export_pin(r) for r in pins],
            "egress_rules": [_export_class_rule(r) for r in egress],
            "repo_rules": [_export_class_rule(r) for r in repos],
            "push_rules": [_export_push_rule(r) for r in pushes]}


def _export_bytes(doc: dict) -> bytes:
    """The file: keys in the order built, a two-space indent, ASCII only, a final
    newline. One store gives the same bytes every time."""
    return (json.dumps(doc, indent=2, ensure_ascii=True, allow_nan=False)
            + "\n").encode("ascii")


@router.get("/api/policy/export")
def api_policy_export() -> Response:
    """Every server registration, tool rule, permanent pin, standing egress and repo
    rule, and push rule, as the file the page downloads.

    Served as bytes rather than a dict, so the file is exactly what ``_export_bytes``
    wrote and the page saves it unchanged."""
    with store._connect() as conn:
        doc = _policy_export(conn)
    return Response(_export_bytes(doc), media_type="application/json")
