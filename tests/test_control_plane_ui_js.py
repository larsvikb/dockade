# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the control-plane-ui page modules (``control-plane-ui/*.js``).

The frontend had no tests at all while it grew the two behaviours that most decide
whether governance actually reaches a human: which lamp the traffic light shows, and
how the pending-approval list is rebuilt when the feed pushes. Both live in pure
functions at the top of their modules (``stream.js`` and ``holds.js``) — for exactly
this reason — and this module asserts them, mirroring the split the Python side already
uses (assert the decision functions; leave the I/O to the integration checks).

Two groups:

**Pure helpers, under node.** ``node`` imports the modules and dumps the results of a
fixed set of calls as JSON; the assertions stay here, in Python, so they read like the
rest of ``tests/``. Skipped when node is absent, the same way ``make lint`` skips a
linter that is not installed — the intrinsic guards below still run. This also asserts
the property that makes the files testable at all: importing them under node must have
NO side effects, because everything touching the DOM runs from ``start()``, which only
a browser calls. If DOM work ever migrates to import time, the ``import`` throws and
these tests fail loudly rather than the file quietly becoming untestable again.

The page is ES modules, one per surface, and ``UI_MODULES`` in ``app.py`` is the list
of what the script route serves. Three files agree on that list with no compiler
between them — the directories, the Dockerfile and the modules' own imports — so each
pair is asserted below. The directories are two: this one and ``ui-common/``, whose
modules the image copies in beside these, so node imports them all from one directory
built the same way (``_served_dir``).

**CSP/markup agreement, no node needed.** ``script-src 'self'`` is only worth sending
while the page has no inline script. That is an invariant spanning two files, so it is
checked rather than trusted: re-inlining the script would not break the page, it would
silently reduce the Content-Security-Policy to decoration.
"""
from __future__ import annotations

import ast
import atexit
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import urllib.parse
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "control-plane-ui"
COMMON_DIR = ROOT / "ui-common"
APP_JS = UI_DIR / "app.js"
MCP_JS = UI_DIR / "mcp.js"
AUDIT_JS = UI_DIR / "audit.js"
LEASES_JS = UI_DIR / "leases.js"
GIT_JS = UI_DIR / "git.js"
GRANTS_JS = UI_DIR / "grants.js"
EGRESS_RULES_JS = UI_DIR / "egress-rules.js"
HOLDS_JS = UI_DIR / "holds.js"
SATURATION_JS = UI_DIR / "saturation.js"
STREAM_JS = UI_DIR / "stream.js"
PAYLOAD_JS = UI_DIR / "payload.js"
INDEX_HTML = UI_DIR / "index.html"

#: What the page says of changing a seed rule, wherever it does: the words of the
#: backend's refusals (``SEED_RULE_CHANGE`` in tests/test_control_plane_api.py).
SEED_RULE_CHANGE = (
    "Editing policies/egress-allowlist.txt and rebuilding changes only a fresh store; "
    "changing or retiring a seed rule on an existing store takes a migration shipped "
    "with the code.")


def _page_modules(ui_dir: Path) -> dict[str, Path]:
    """Every module a page is made of, by the name it is served under: its folder's,
    and the ``ui-common/`` modules they import, directly or through one another, which
    its image copies in beside them."""
    modules = {p.name: p for p in sorted(ui_dir.glob("*.js"))}
    todo = list(modules.values())
    while todo:
        for name in _imports(todo.pop().read_text()):
            shared = COMMON_DIR / name
            if name not in modules and shared.is_file():
                modules[name] = shared
                todo.append(shared)
    return modules


def _module_paths(ui_dir: Path = UI_DIR) -> dict[str, Path]:
    return dict(sorted(_page_modules(ui_dir).items()))


def _module_texts(ui_dir: Path = UI_DIR) -> dict[str, str]:
    """Every module a page is made of, by file name — for the guards that read
    source, so a helper moving to another module does not move out of their sight."""
    return {name: p.read_text() for name, p in _module_paths(ui_dir).items()}


@functools.cache
def _served_dir(ui_dir: Path = UI_DIR) -> Path:
    """A page's modules in one directory, as its image serves them. A module imports
    `./time.js` whichever folder its source sits in, and node, like the browser,
    resolves that beside the importer."""
    out = Path(tempfile.mkdtemp(prefix="dockade-ui-modules-"))
    atexit.register(shutil.rmtree, out, ignore_errors=True)
    for name, path in _module_paths(ui_dir).items():
        shutil.copyfile(path, out / name)
    return out


def _imports(js: str) -> list[str]:
    """The module names `js` imports — relative, same directory, as the page's are."""
    return re.findall(r'''from\s+["']\./([^"']+)["']''', js)


def _exports(js: str) -> set[str]:
    """The names `js` exports: inline `export function`/`export const`, and an
    `export { … }` block."""
    names = set(re.findall(r"^export (?:async )?(?:function|const|let) (\w+)", js, re.M))
    for block in re.findall(r"^export \{(.*?)\};", js, re.S | re.M):
        names.update(n.strip() for n in block.split(",") if n.strip())
    return names


def _named_imports(js: str) -> dict[str, set[str]]:
    """Module name → the names `js` imports from it."""
    out: dict[str, set[str]] = {}
    for names, module in re.findall(r'import \{(.*?)\}\s*from\s+"\./([^"]+)"', js, re.S):
        out.setdefault(module, set()).update(n.strip() for n in names.split(",")
                                             if n.strip())
    return out


_IMPORT_RE = re.compile(r'import \{.*?\}\s*from\s+"[^"]+";', re.S)


def _code(js: str) -> str:
    """`js` with its comments and import statements gone — what a reference in it is."""
    code = re.sub(r"^\s*//.*$", "", js, flags=re.M)
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    return _IMPORT_RE.sub("", code)


#: Every way a page can have the browser parse a string as markup: the element
#: properties and methods, `insertHTML` through `execCommand`, the document's writer,
#: the parsers, an iframe's `srcdoc`, and the sanitizer API's setter and parser with
#: their `…Unsafe` forms.
_MARKUP_SINKS = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|insertHTML|document\.write|DOMParser|"
    r"createContextualFragment|srcdoc|setHTML|parseHTML")

#: What may come before a `/` that opens a regex literal rather than divides.
_REGEX_AFTER = frozenset("(,=:[!&|?{};+-*%<>~^")


def _skip_string(js: str, i: int) -> int:
    start = i
    quote = js[i]
    i += 1
    while i < len(js) and js[i] != quote:
        i += 2 if js[i] == "\\" else 1
    if i >= len(js):
        raise AssertionError(
            f"unclosed string literal at {start}: the JS scan lost its place")
    return i + 1


def _skip_regex(js: str, i: int) -> int:
    start = i
    i += 1
    in_class = False
    while i < len(js) and (in_class or js[i] != "/"):
        if js[i] == "\\":
            i += 1
        elif js[i] == "[":
            in_class = True
        elif js[i] == "]":
            in_class = False
        elif js[i] == "\n":
            raise AssertionError(
                f"a regex literal at {i} runs off its line: the JS scan lost its place")
        i += 1
    if i >= len(js):
        raise AssertionError(
            f"unclosed regex literal at {start}: the JS scan lost its place")
    return i + 1


def _scan_code(js: str, i: int, out: list[tuple[str, str]], nested: bool,
               code: list[str] | None = None) -> int:
    depth, last = 0, ""
    while i < len(js):
        c = js[i]
        if js.startswith("//", i):
            end = js.find("\n", i)
            i = len(js) if end < 0 else end
            if code is not None:
                code.append(" ")
            continue
        if js.startswith("/*", i):
            end = js.find("*/", i + 2)
            if end < 0:
                raise AssertionError(
                    f"unclosed block comment at {i}: the JS scan lost its place")
            i = end + 2
            if code is not None:
                code.append(" ")
            continue
        if c in "\"'":
            i, last = _skip_string(js, i), c
            if code is not None:
                code.append(" ")
            continue
        if c == "/" and (last == "" or last in _REGEX_AFTER):
            i, last = _skip_regex(js, i), "/"
            if code is not None:
                code.append(" ")
            continue
        if c == "`":
            tag = re.search(r"[\w$.]*$", js[:i]).group(0)
            if code is not None:
                code.append(" ")
            i, last = _scan_template(js, i + 1, out, tag, code), "`"
            if code is not None:
                code.append(" ")
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            if nested and depth == 0:
                if code is not None:
                    code.append(" ")
                return i + 1
            depth -= 1
        if code is not None:
            code.append(c)
        if not c.isspace():
            last = c
        i += 1
    if nested or depth:
        raise AssertionError("unbalanced braces: the JS scan lost its place")
    return i


def _scan_template(js: str, i: int, out: list[tuple[str, str]], tag: str,
                   code: list[str] | None = None) -> int:
    start = i - 1
    text = []
    while i < len(js) and js[i] != "`":
        if js[i] == "\\":
            text.append(js[i:i + 2])
            i += 2
        elif js.startswith("${", i):
            i = _scan_code(js, i + 2, out, True, code)
            text.append("${}")
        else:
            text.append(js[i])
            i += 1
    if i >= len(js):
        raise AssertionError(
            f"unclosed template literal at {start}: the JS scan lost its place")
    out.append((tag, "".join(text)))
    return i + 1


def _templates(js: str) -> list[tuple[str, str]]:
    """Each template literal in `js`, nested ones too, as the name it is tagged with
    ("" for none) and its literal text, each `${…}` reduced to `${}`. Strings, comments
    and regex literals are stepped over, a regex told from a division by the character
    before it; an unclosed construct or a regex running off its line fails, though a
    division misread as a regex can swallow up to the next `/` on its line."""
    out: list[tuple[str, str]] = []
    _scan_code(js, 0, out, False)
    return out


def _code_outside_literals(js: str) -> str:
    """`js` with its imports, comments, and literal contents gone (quoted strings,
    regexes, and template-literal text reduced to spaces; `${…}` substitutions kept
    as code)."""
    out: list[tuple[str, str]] = []
    code: list[str] = []
    _scan_code(_IMPORT_RE.sub("", js), 0, out, False, code)
    return "".join(code)


def _argument(js: str, i: int) -> str:
    """The call argument that starts at `i`, up to the `,` or `)` that ends it: its
    comments gone, its strings kept, each run of whitespace one space. It does not know
    a regex or template literal: one holding a bracket or a quote needs it extended."""
    out: list[str] = []
    depth = 0
    while i < len(js):
        c = js[i]
        if js.startswith("//", i):
            end = js.find("\n", i)
            i = len(js) if end < 0 else end
            continue
        if c in "\"'":
            end = _skip_string(js, i)
            out.append(js[i:end])
            i = end
            continue
        if depth == 0 and c in ",)":
            return re.sub(r"\s+", " ", "".join(out)).strip()
        depth += (c in "([{") - (c in ")]}")
        out.append(c)
        i += 1
    raise AssertionError("unclosed call: the JS scan lost its place")

# `make test` runs discovery with `-t tests`, so sibling modules import by bare name;
# this keeps the file runnable on its own too. Imported for the CSP and `_directives`:
# the policy and its parser live with the guards, so this module does not restate them.
sys.path.insert(0, str(Path(__file__).resolve().parent))
# ``cp`` is the loaded control plane, for the two places this page duplicates a backend
# rule and has to be held equal to it, `normalizePattern` and the wildcard floor, and
# for a push card as the queue serves it (`PushCardTests`). Borrowed from the sibling
# test module rather than loaded a second time. The store is that module's too, so the
# one test here that writes a row uses a store of its own.
from test_control_plane_api import cp  # noqa: E402 (path set above)
from test_control_plane_ui import ui  # noqa: E402 (path set above)
from test_ui_guards import _directives  # noqa: E402 (path set above)

_NODE = shutil.which("node")
# Missing node SKIPS on a dev machine — running the checks you can run beats running
# none — but FAILS under DOCKADE_REQUIRE_TOOLS, which CI sets. A silently skipped
# test that still reports success is how coverage shrinks without anyone noticing;
# these tests are the only coverage the page's pure helpers get. Mirrors the Makefile's
# strict mode.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))

# Import the modules and report a fixed set of calls. Deliberately data-only: no
# assertions live here, so a failure is reported by Python with a normal diff.
# The directory arrives by environment rather than argv: `node -e` shifts the
# argument vector (there is no script filename), so an index would be quietly wrong.
#
# `.js` files with `import`/`export` in them are read as ES modules from their syntax
# (node 22.7 and 20.19 on; no package.json is needed or wanted, there is no npm here).
_PROBE = r"""
import { pathToFileURL } from "node:url";
const dir = process.env.DOCKADE_UI_DIR;
const load = name => import(pathToFileURL(`${dir}/${name}`).href);
// Which module owns each helper: a helper that moves shows up here, as a rename would.
const owner = {
  "stream.js": ["lampState", "backoffDelay", "shouldRetire", "streamDownNoticeDue",
                "faviconURI"],
  "saturation.js": ["capScope", "saturationState", "ackCount"],
  "audit.js": ["auditRow", "repeatCount", "timeWindow", "filterActive", "auditQuery",
               "eventRow", "resultFacts", "historyPager"],
  "egress-rules.js": ["revokePreview", "normalizePattern", "createPreview",
                      "editPreview", "markPolicyUnseen"],
  "git.js": ["repoRevokePreview", "repoRulePreview", "repoAddedNotice",
             "pushRulePreview", "pushRuleConfirm", "pushRevokePreview"],
  "mcp.js": ["serverDescriptor", "serverEndpoint", "serverPreset", "serverPreview",
             "serverEditPreview", "serverEditBody", "serverSaveBody",
             "serverExpected",
             "toolChoices", "toolRulePreview", "toolEditPreview", "toolRevokePreview",
             "pinText", "pinState", "pinReach", "pinExpiry", "pinLapsesDue",
             "toolArgsChanged", "toolExposed", "toolPick", "toolPreviewShown", "toolRulesShown",
             "runFirstState", "runFirstPreview"],
  "policy-export.js": ["exportFileName"],
  "leases.js": ["leaseLabel", "leaseRemaining", "leaseCountdown", "leaseDomain",
                "groupLeases"],
  "grants.js": ["liveGrants", "grantStateText", "grantsNote"],
  "status.js": ["auditStatus", "rulesStatus", "toolRulesStatus", "toolPinsStatus",
                "leasesStatus", "repoRulesStatus", "pushRulesStatus",
                "repoLeasesStatus"],
  "list-status.js": ["pollStatus", "renderListStatus", "answerOrder"],
  "escape.js": ["escapeNonAscii", "isHidden"],
  "holds.js": ["renderableHolds", "diffPending", "shouldSweep", "grantedStep",
               "toolRemaining", "toolOutcomeMessage", "pinPreview",
               "holdRemaining", "countdownState", "departure",
               "conflictDeparture", "persistPreview",
               "requestsLabel", "cardSubject", "pendingAnnouncement",
               "approvalNotices", "shouldNotify", "notifyButton"],
  "payload.js": ["nestingDepth", "payloadDisclosure", "payloadTokens",
                 "indentPayload", "resultLayout", "payloadHazards",
                 "renderPayload", "resultDisclosure", "urlDisclosure"],
  "provenance.js": ["shortActor"],
  "time.js": ["fmtTime", "fmtStamp", "fmtInstant", "durationWords"],
};
const modules = Object.fromEntries(await Promise.all(
  Object.keys(owner).map(async name => [name, await load(name)])));
const missing = Object.entries(owner).flatMap(([name, names]) =>
  names.filter(n => typeof modules[name][n] !== "function").map(n => `${name}:${n}`));
// One namespace for the calls below. Two modules exporting one name would hide one
// of them here, so that is reported too.
const exported = Object.values(modules).flatMap(ns => Object.keys(ns));
const duplicated = exported.filter((n, i) => exported.indexOf(n) !== i);
const m = Object.assign({}, ...Object.values(modules));
const _row = {server: "mcp-github", enabled: false,
              auth: {type: "header", header: "Authorization",
                     template: "Bearer {secret}"},
              endpoint: {port: 3000, path: "/v1/mcp"}};
const _at = m.serverEndpoint("8082", "/mcp");
// Variation selectors, one per byte: the published way to smuggle data in a payload.
// Mixed BMP and astral, U+FE0F among them but not first, more kinds than the tally
// names, and an astral one frequent enough to be named.
const _selectors =
  "\uFE00\uFE01\uFE0F\uFE05\u{E0100}\u{E01EF}\u{E0100}\uFE0F";
console.log(JSON.stringify({
  missing,
  duplicated,
  server: {
    none: m.serverDescriptor("none"),
    bearer: m.serverDescriptor("header"),
    custom: m.serverDescriptor("custom", "  X-Api-Key  ", "  {secret}  "),
    // The preset must ignore whatever sits in the custom fields, or a half-filled
    // form would smuggle values into a descriptor the operator did not pick.
    bearer_with_stale_custom: m.serverDescriptor("header", "X-Evil", "{secret}-nope"),
    basic: m.serverDescriptor("basic"),
    basic_with_stale_custom: m.serverDescriptor("basic", "X-Evil", "{secret}-nope"),
    preview_basic: m.serverPreview("mcp-jira", m.serverDescriptor("basic"), _at),
    preview_basic_custom: m.serverPreview(
      "mcp-jira", m.serverDescriptor("custom", "Authorization", "basic  {secret}"),
      _at).text,
    preview_none: m.serverPreview("mcp-github", m.serverDescriptor("none"), _at).text,
    preview_bearer: m.serverPreview("mcp-github", m.serverDescriptor("header"), _at).text,
    preview_blank: m.serverPreview("   ", m.serverDescriptor("none"), _at),
    preview_upper: m.serverPreview("Mcp-GitHub", m.serverDescriptor("none"), _at),
    preview_traversal: m.serverPreview("../etc/passwd", m.serverDescriptor("none"), _at),
    preview_single: m.serverPreview("a", m.serverDescriptor("none"), _at).ok,
    preview_half_custom: m.serverPreview("mcp-x", m.serverDescriptor("custom", "H", ""), _at),
    endpoint: m.serverEndpoint(" 3000 ", " /v1/mcp "),
    endpoint_bad_ports: ["", "0", "65536", "80a", "1e3", "-1", " "].map(
      p => m.serverEndpoint(p, "/mcp").port),
    preview_endpoint: m.serverPreview("mcp-x", m.serverDescriptor("none"),
                                      m.serverEndpoint("3000", "/v1/mcp")),
    preview_bad_port: m.serverPreview("mcp-x", m.serverDescriptor("none"),
                                      m.serverEndpoint("http", "/mcp")),
    preview_bad_path: m.serverPreview("mcp-x", m.serverDescriptor("none"),
                                      m.serverEndpoint("8082", "mcp")),
    // The edit form: a stored descriptor opens on its preset, and the preview states
    // what moves.
    presets: ["none", "header", "basic"].map(k => {
      const d = m.serverDescriptor(k);
      return m.serverPreset({type: d.auth_type, header: d.auth_header,
                             template: d.auth_template}).kind;
    }),
    preset_custom: m.serverPreset({type: "header", header: "X-Api-Key",
                                   template: "{secret}"}),
    preset_missing: m.serverPreset(undefined).kind,
    edit_same: m.serverEditPreview(_row, m.serverDescriptor("header"),
                                   m.serverEndpoint("3000", "/v1/mcp")),
    edit_endpoint: m.serverEditPreview(_row, m.serverDescriptor("header"),
                                       m.serverEndpoint("8082", "/mcp")),
    edit_auth: m.serverEditPreview(_row, m.serverDescriptor("basic"),
                                   m.serverEndpoint("3000", "/v1/mcp")),
    edit_path_only: m.serverEditPreview(_row, m.serverDescriptor("header"),
                                        m.serverEndpoint("3000", "/nope")),
    edit_basic_endpoint_only: m.serverEditPreview(
      {..._row, auth: {type: "header", header: "Authorization",
                       template: "Basic {secret}"}},
      m.serverDescriptor("basic"), m.serverEndpoint("8083", "/v1/mcp")),
    edit_to_header: m.serverEditPreview(
      {..._row, auth: {type: "none", header: null, template: null}},
      m.serverDescriptor("header"), m.serverEndpoint("3000", "/v1/mcp")),
    edit_enabled: m.serverEditPreview({..._row, enabled: true},
                                      m.serverDescriptor("none"),
                                      m.serverEndpoint("3000", "/v1/mcp")),
    edit_gone: m.serverEditPreview(undefined, m.serverDescriptor("none"),
                                   m.serverEndpoint("3000", "/v1/mcp")),
    edit_bad_port: m.serverEditPreview(_row, m.serverDescriptor("header"),
                                       m.serverEndpoint("x", "/v1/mcp")),
    edit_half_custom: m.serverEditPreview(_row, m.serverDescriptor("custom", "H", ""),
                                          m.serverEndpoint("3000", "/v1/mcp")),
    save_disabled: m.serverSaveBody(_row, m.serverDescriptor("none"),
                                    m.serverEndpoint("3000", "/v1/mcp")),
    save_enabled: m.serverSaveBody({..._row, enabled: true}, m.serverDescriptor("none"),
                                   m.serverEndpoint("3000", "/v1/mcp")).enabled,
    edit_enable: m.serverEditBody(_row, true),
    edit_disable: m.serverEditBody(_row, false),
    edit_no_auth: m.serverEditBody({server: "s", enabled: true}, false),
    expected: m.serverExpected(_row),
    expected_bare: m.serverExpected({server: "s", enabled: true}),
  },
  // The picker's join, and the previews written from it. Three servers, because the
  // states that render identically as an empty tool list are the ones this has to keep
  // apart: enumerated with tools, enumerated with none, and never enumerated at all.
  toolpolicy: (() => {
    const inventory = {
      "mcp-github": { tools: ["issue_read", "issue_write"], read_only: ["issue_read"],
                      unnameable: 1, enumerated: true, status: "", seen_at: 1 },
      "mcp-cold": { tools: [], read_only: [], unnameable: 0, enumerated: false,
                    status: "secret missing", seen_at: 2 },
      "mcp-quiet": { tools: [], read_only: [], unnameable: 0, enumerated: true,
                     status: "", seen_at: 3 },
      "mcp-many": { tools: [], read_only: [], unnameable: 3, enumerated: true,
                    status: "", seen_at: 4 },
    };
    const rules = [
      { id: 1, server: "mcp-github", tool: "issue_read", action: "allow" },
      // Ruled but not exposed — the gateway's `ruled_but_absent`, from this end.
      { id: 2, server: "mcp-github", tool: "ghost", action: "deny" },
      // A different server's rule, to catch a join that forgets to filter by server.
      { id: 3, server: "mcp-quiet", tool: "issue_read", action: "allow" },
    ];
    const github = m.toolChoices("mcp-github", inventory, rules);
    const cold = m.toolChoices("mcp-cold", inventory, rules);
    return {
      github,
      cold,
      quiet: m.toolChoices("mcp-quiet", inventory, rules),
      many_omitted: m.toolChoices("mcp-many", inventory, rules),
      unreported: m.toolChoices("mcp-new", inventory, rules),
      none_picked: m.toolChoices("", inventory, rules),
      // Rules null: not loaded, which is not the same as none.
      unloaded: m.toolChoices("mcp-github", inventory, null).note,
      no_rules: m.toolChoices("mcp-github", inventory, []).note,
      unloaded_quiet: m.toolChoices("mcp-quiet", inventory, null).note,
      previews: Object.fromEntries(["deny", "ask", "allow"].map(a => [a, {
        unloaded: m.toolRulePreview("mcp-github", "issue_write", a, null),
        no_rules: m.toolRulePreview("mcp-github", "issue_write", a, []) }])),
      // A rule on a server nobody has enumerated must NOT be reported absent: the
      // server has not said it lacks the tool, nobody has been able to ask.
      absent_while_cold: m.toolChoices("mcp-cold", inventory,
        [{ id: 9, server: "mcp-cold", tool: "anything", action: "allow" }]).absent,
      create_allow: m.toolRulePreview("mcp-github", "issue_write", "allow", rules),
      create_ask: m.toolRulePreview("mcp-github", "issue_write", "ask", rules),
      create_deny: m.toolRulePreview("mcp-github", "issue_write", "deny", rules),
      create_conflict: m.toolRulePreview("mcp-github", "issue_read", "deny", rules),
      create_redundant: m.toolRulePreview("mcp-github", "issue_read", "allow", rules),
      create_no_server: m.toolRulePreview("", "issue_write", "allow", rules),
      create_no_tool: m.toolRulePreview("mcp-github", "   ", "allow", rules),
      // An action this page has never heard of must not fall through into a grant.
      create_bogus_action: m.toolRulePreview("mcp-github", "issue_write", "sudo",
                                             rules),
      edit_promote: m.toolEditPreview(rules[1], "allow"),
      edit_deny_to_ask: m.toolEditPreview(rules[1], "ask"),
      edit_demote: m.toolEditPreview(rules[0], "ask"),
      edit_unchanged: m.toolEditPreview(rules[0], "allow"),
      edit_missing: m.toolEditPreview(undefined, "allow"),
      edit_bogus_action: m.toolEditPreview(rules[0], "sudo"),
      revoke_allow: m.toolRevokePreview(rules[0]),
      revoke_deny: m.toolRevokePreview(rules[1]),
      status_empty: m.toolRulesStatus(0, false, true, "", 0),
      status_stale: m.toolRulesStatus(3, true, true, "mcp-github", 3),
      status_cold: m.toolRulesStatus(0, true, false, "", 0),
      status_quiet: m.toolRulesStatus(2, false, true, "mcp-github", 2),
      rank: m.TOOL_ACTION_RANK,
    };
  })(),
  // The tool rules table follows the form's server: two servers' rules in API order
  // (server, then allow/ask/deny, then tool), and the status line under each filter.
  toolrulesshown: (() => {
    const rules = [
      { id: 7, server: "mcp-acme", tool: "get_me", action: "allow" },
      { id: 3, server: "mcp-acme", tool: "push", action: "deny" },
      { id: 5, server: "mcp-widgets", tool: "search", action: "ask" },
    ];
    const ids = s => ({ ids: s.rows.map(r => r.id), total: s.total, label: s.label });
    return {
      acme: ids(m.toolRulesShown(rules, "mcp-acme")),
      widgets: ids(m.toolRulesShown(rules, "mcp-widgets")),
      unknown: ids(m.toolRulesShown(rules, "mcp-gone")),
      no_server: ids(m.toolRulesShown(rules, "")),
      only_server: ids(m.toolRulesShown(rules.slice(0, 2), "mcp-acme")),
      one_only: ids(m.toolRulesShown(rules.slice(2), "mcp-widgets")),
      none_loaded: ids(m.toolRulesShown([], "mcp-acme")),
      not_loaded: ids(m.toolRulesShown(null, "mcp-acme")),
      status_elsewhere: m.toolRulesStatus(0, false, true, "mcp-gone", 3),
      status_nowhere: m.toolRulesStatus(0, false, true, "mcp-acme", 0),
      status_waiting: m.toolRulesStatus(0, false, true, "", 3),
      status_waiting_one: m.toolRulesStatus(0, false, true, "", 1),
      status_stale_hidden: m.toolRulesStatus(0, true, true, "mcp-gone", 3),
      status_cold_hidden: m.toolRulesStatus(0, true, false, "", 3),
      status_unloaded: m.toolRulesStatus(0, false, false, "mcp-acme", 3),
      status_shown: m.toolRulesStatus(1, false, true, "mcp-widgets", 3),
    };
  })(),
  // The tool picker's value folded through renders the way `renderToolPicker` draws
  // them: each event re-renders, the server select keeps its value while it is offered
  // and otherwise falls to the first server, and the rules are null until they load.
  // The harness's mcp-github (get_me allowed, create_pull_request on ask, list_commits
  // and list_issues unruled) plus mcp-other, which has ruled list_commits.
  toolpick: (() => {
    const SERVERS = ["mcp-github", "mcp-other"];
    const INVENTORY = {
      "mcp-github": { enumerated: true, read_only: [],
                      tools: ["get_me", "create_pull_request", "list_commits",
                              "list_issues"] },
      "mcp-other": { enumerated: true, read_only: [],
                     tools: ["list_commits", "get_me", "search"] },
    };
    const RULES = [
      { id: 1, server: "mcp-github", tool: "get_me", action: "allow" },
      { id: 2, server: "mcp-github", tool: "create_pull_request", action: "ask" },
      { id: 3, server: "mcp-other", tool: "list_commits", action: "deny" },
    ];
    const rule = (id, server, tool) => ({ id, server, tool, action: "deny" });
    const fold = events => {
      const s = { servers: [], server: "", inventory: {}, rules: null, rulesKnown: false,
                  tool: "", origin: "provisional" };
      for (const [kind, arg] of events) {
        if (kind === "servers") s.servers = arg;
        if (kind === "inventory") s.inventory = arg;
        if (kind === "rules") { s.rules = arg; s.rulesKnown = true; }
        if (kind === "server") s.server = arg;
        if (kind === "tool") { s.tool = arg; s.origin = "operator"; }
        if (!s.servers.includes(s.server)) s.server = s.servers[0] || "";
        const choices = m.toolChoices(s.server, s.inventory, s.rules);
        Object.assign(s, m.toolPick(choices, s.tool, s.origin, s.rulesKnown));
      }
      return { server: s.server, tool: s.tool, origin: s.origin };
    };
    const reads = [["servers", SERVERS], ["inventory", INVENTORY], ["rules", RULES]];
    const orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    // The cases below start from a load whose rules come before the inventory, the
    // order a keep-whatever-is-offered picker also got right, so each tests only itself.
    const loaded = [reads[0], reads[2], reads[1]];
    const added = tools => ["rules", [...RULES, ...tools.map(
      (t, i) => rule(10 + i, "mcp-github", t))]];
    return {
      orders: Object.fromEntries(orders.map(o => [o.join(""), fold(o.map(i => reads[i]))])),
      operator_kept: fold([...loaded, ["tool", "get_me"], ["rules", RULES],
                           ["inventory", INVENTORY], ["server", "mcp-other"]]),
      operator_not_offered: fold([...loaded, ["tool", "create_pull_request"],
                                  ["server", "mcp-other"]]),
      page_new_tool_first: fold([...loaded, ["inventory", { ...INVENTORY,
        "mcp-github": { ...INVENTORY["mcp-github"],
                        tools: ["new_tool", ...INVENTORY["mcp-github"].tools] } }]]),
      page_revoke: fold([...loaded, ["rules", RULES.filter(r => r.id !== 1)]]),
      page_added: fold([...loaded, added(["list_commits"])]),
      page_added_none_unruled: fold([...loaded, added(["list_commits", "list_issues"])]),
      page_switch_event: fold([...loaded, ["server", "mcp-other"]]),
      page_switch_option_gone: fold([...loaded, ["servers", ["mcp-other"]]]),
      before_rules: fold([reads[0], reads[1]]),
      // A provisional default that is still unruled once the rules arrive is replaced
      // all the same: it was drawn from an inventory order the rules never saw.
      provisional_still_unruled: fold([reads[0],
        ["inventory", { ...INVENTORY, "mcp-github": { ...INVENTORY["mcp-github"],
          tools: ["list_issues", "get_me", "create_pull_request", "list_commits"] } }],
        ["inventory", { ...INVENTORY, "mcp-github": { ...INVENTORY["mcp-github"],
          tools: ["get_me", "create_pull_request", "list_commits", "list_issues"] } }],
        reads[2]]),
      // What the line under the add form shows, with and without a standing notice.
      shown: (() => {
        const added = { bad: false, text: "Added: list_commits on mcp-github now asks." };
        const refused = { bad: true, text: "Not added: unreachable." };
        const allow = m.toolRulePreview("mcp-github", "list_issues", "allow", RULES);
        const deny = m.toolRulePreview("mcp-github", "list_issues", "deny", RULES);
        const none = m.toolRulePreview("mcp-github", "", "deny", RULES);
        return {
          allow_text: allow.text, deny_text: deny.text,
          added_then_allow: m.toolPreviewShown(added, allow),
          refused_then_deny: m.toolPreviewShown(refused, deny),
          no_notice: m.toolPreviewShown(null, deny),
          notice_alone: m.toolPreviewShown(added, none),
        };
      })(),
    };
  })(),
  // A pin as the Tools tab shows it, and which of the decision's conditions it fails.
  pins: (() => {
    const pin = (fields) => ({ server: "mcp-github", tool: "list_commits",
                               pins: { repo: "dockade" }, rule: "ask",
                               decides: false, ...fields });
    return {
      plain: m.pinText('{"owner":"acme","repo":"dockade"}'),
      homoglyph: m.pinText('{"owner":"l\u0430rsvikb"}'),
      bidi: m.pinText('{"repo":"safe\u202eevil"}'),
      // Past 2^53, where a JSON.parse round trip would read 9007199254740992.
      big: m.pinText('{"n":9007199254740993}'),
      missing: m.pinText(undefined),
      live: m.pinState(pin({ decides: true })),
      unreadable: m.pinState(pin({ pins: null })),
      unruled: m.pinState(pin({ rule: null })),
      under_allow: m.pinState(pin({ rule: "allow" })),
      under_deny: m.pinState(pin({ rule: "deny" })),
      disabled: m.pinState(pin({})),
      status_empty: m.toolPinsStatus(0, false, true),
      status_stale: m.toolPinsStatus(2, true, true),
      status_quiet: m.toolPinsStatus(1, false, true),
      // A deadline at t=2000 or t=20000, read from a browser clock at t=1000s. The
      // string is how the tick reads it back, from `data-expires`.
      expiry_permanent: m.pinExpiry(null, 1000 * 1000),
      expiry_minutes: m.pinExpiry(2000, 1000 * 1000),
      expiry_hours: m.pinExpiry(20000, 1000 * 1000),
      expiry_from_the_cell: m.pinExpiry("2000", 1000 * 1000),
      expiry_lapsed: m.pinExpiry(1000, 5000 * 1000),
      // Keys are `pin@deadline`. Pin 1 was asked about at t=10000 ms; `1@9000` is the
      // same id under a new deadline.
      lapses: (() => {
        const asked = new Map([["1@2000", 10000]]);
        const cells = [{ key: "1@2000", lapsed: true }, { key: "2@3000", lapsed: false },
                       { key: "1@9000", lapsed: true }];
        return {
          first: m.pinLapsesDue([{ key: "1@2000", lapsed: true }], new Map(), 10000),
          too_soon: m.pinLapsesDue(cells, asked, 10000 + m.PIN_LAPSE_RETRY_MS - 1),
          again: m.pinLapsesDue(cells, asked, 10000 + m.PIN_LAPSE_RETRY_MS),
          live: m.pinLapsesDue([{ key: "2@3000", lapsed: false }], new Map(), 0),
          retry_ms: m.PIN_LAPSE_RETRY_MS,
        };
      })(),
    };
  })(),
  lamp: {
    down_idle: m.lampState(false, 0),
    down_busy: m.lampState(false, 3),
    up_idle: m.lampState(true, 0),
    up_busy: m.lampState(true, 2),
  },
  favicon: {
    lamp_dim: m.LAMP_DIM,
    lamps: m.LAMPS,
    red: m.faviconURI("red"),
    amber: m.faviconURI("amber"),
    green: m.faviconURI("green"),
  },
  backoff: [0, 1, 2, 3, 4, 5, 6, 20].map(n => m.backoffDelay(n)),
  backoff_negative: m.backoffDelay(-1),
  limits: {
    min: m.RECONNECT_MIN_MS, max: m.RECONNECT_MAX_MS, stale: m.STALE_MAX_MS,
  },
  diff: {
    fresh: m.diffPending([], [{ id: "a" }, { id: "b" }]),
    unchanged: m.diffPending(["a", "b"], [{ id: "a" }, { id: "b" }]),
    gone_from_middle: m.diffPending(["a", "b", "c"], [{ id: "a" }, { id: "c" }]),
    added_and_gone: m.diffPending(["a", "b"], [{ id: "b" }, { id: "c" }]),
    emptied: m.diffPending(["a"], []),
    // A card kept on screen after leaving the queue (resolved/stale) must not be
    // re-added when the next push still omits it.
    lingering: m.diffPending(["a"], []),
  },
  kinds: {
    known: m.RENDERABLE_KINDS,
    // The queue is one list over four builders, so a payload can carry a kind this
    // script has never seen — a backend one step ahead of a tab left open.
    all: m.renderableHolds([{ id: "a", kind: "egress" },
                            { id: "b", kind: "repo" },
                            { id: "c", kind: "tool" },
                            { id: "d", kind: "push" }]).map(a => a.id),
    unknown_dropped: m.renderableHolds([{ id: "a", kind: "egress" },
                                        { id: "b", kind: "seance" }]).map(a => a.id),
    // No kind at all is the shape every payload had before the tool surface existed.
    legacy_kept: m.renderableHolds([{ id: "a" }]).map(a => a.id),
    empty: m.renderableHolds([]),
    absent: m.renderableHolds(undefined),
  },
  tool: {
    // Short payloads are readable without a click; long ones fold so one card cannot
    // push every other pending decision off the screen. Neither truncates.
    hazards_clean: m.payloadHazards('{"owner":"octo","repo":"hello"}'),
    // U+202E RIGHT-TO-LEFT OVERRIDE inside a value: the browser draws the rest of the
    // line backwards while the bytes stay put.
    hazards_bidi: m.payloadHazards('{"repo":"safe\u202eevil"}'),
    // U+0430 CYRILLIC SMALL LETTER A for the Latin one: visible, and identical.
    hazards_homoglyph: m.payloadHazards('{"owner":"\u0430pple"}'),
    // Ordinary prose in an argument \u2014 the case that made every card shout.
    hazards_prose: m.payloadHazards(
      '{"body":"S14 \u2014 the gateway \u2192 the plane \u2014 fixed"}'),
    // Both tiers at once: the override decides the level, the dashes ride along.
    hazards_mixed: m.payloadHazards('{"body":"a \u2014 b\u202ec \u2014 d"}'),
    // More distinct characters than the tally names.
    hazards_many: m.payloadHazards('{"b":"\u00e1\u00e9\u00ed\u00f3\u00fa\u00fc"}'),
    // Astral: JSON writes a surrogate pair, and so must the escaped form.
    hazards_astral: m.payloadHazards('{"title":"\ud83d\ude00"}'),
    selectors: _selectors,
    hazards_smuggled: m.payloadHazards(`{"b":"a${_selectors}"}`),
    // The same run after an astral emoji, opening with the U+FE0F an emoji takes.
    hazards_smuggled_emoji: m.payloadHazards(`{"b":"\u{1F600}\uFE0F${_selectors}"}`),
    hazards_emoji_two_selectors: m.payloadHazards('{"b":"\u2764\uFE0F\uFE0F"}'),
    hazards_emoji_bmp: m.payloadHazards('{"body":"love \u2764\uFE0F it"}'),
    hazards_emoji_astral: m.payloadHazards('{"body":"ok \u{1F44D}\uFE0F"}'),
    hazards_selector_after_letter: m.payloadHazards('{"b":"a\uFE0F"}'),
    // `#` is Emoji (a keycap's base) but not Extended_Pictographic.
    hazards_selector_after_hash: m.payloadHazards('{"b":"#\uFE0F"}'),
    hazards_cgj: m.payloadHazards('{"b":"a\u034Fb"}'),
    hazards_hangul_filler: m.payloadHazards('{"b":"a\u3164b"}'),
    hazards_mongolian_selector: m.payloadHazards('{"b":"a\u180Bb"}'),
    // Only U+FE0F is exempt after an emoji, not whatever hidden character follows one.
    hazards_emoji_then_override: m.payloadHazards('{"b":"\u{1F600}\u202Eevil"}'),
    hazards_emoji_then_fe00: m.payloadHazards('{"b":"\u2764\uFE00"}'),
    hazards_emoji_text_presentation: m.payloadHazards('{"b":"\u2764\uFE0E"}'),
    // INTERLINEAR ANNOTATION TERMINATOR: `Cf`, but not default-ignorable.
    hazards_format_not_ignorable: m.payloadHazards('{"b":"a\uFFFBb"}'),
    hazards_missing: m.payloadHazards(undefined),
    // Spelled the way holds._canonical_args writes a payload: sorted keys, no whitespace.
    indent_flat: m.indentPayload('{"owner":"octo","repo":"hello"}'),
    indent_nested: m.indentPayload('{"a":{"b":[1,2]},"c":[],"d":{}}'),
    // Structural characters and escaped quotes INSIDE a string must not move it.
    indent_tricky: m.indentPayload('{"q":"a, {b}: [c] \\"d\\" \\\\","z":1}'),
    // Past 2^53, and an integer-like key after a word key: the two things a
    // JSON.parse round trip would silently change.
    indent_bignum: m.indentPayload('{"b":1,"2":12345678901234567891}'),
    indent_escaped: m.indentPayload(
      m.payloadHazards('{"repo":"safe\u202eevil"}').escaped),
    indent_top_array: m.indentPayload('[{"a":1},"x"]'),
    indent_scalar: m.indentPayload("null"),
    indent_missing: m.indentPayload(undefined),
    // With breaks, a string's `\n` is drawn as a marked line break. Nothing else is.
    breaks_body: m.indentPayload('{"body":"a\\nb","z":1}', { breaks: true }),
    breaks_nested: m.indentPayload('{"a":["x\\ny"]}', { breaks: true }),
    // An escaped backslash followed by `n` is not a newline.
    breaks_backslash_n: m.indentPayload('{"p":"C:\\\\new"}', { breaks: true }),
    breaks_other_escapes: m.indentPayload('{"s":"t\\tq\\"\\u00e9\\r"}', { breaks: true }),
    // Markdown indents with leading spaces; they are the string's, not ours.
    breaks_leading_spaces: m.indentPayload('{"b":"x\\n  1. y\\n\\nz"}', { breaks: true }),
    breaks_top_string: m.indentPayload('"a\\nb"', { breaks: true }),
    breaks_off: m.indentPayload('{"body":"a\\nb"}'),
    inline_reviewers: m.indentPayload('{"reviewers":["octo","hubot"],"z":true}'),
    inline_tricky: m.indentPayload('[",]","a\\"]",null]'),
    inline_long: m.indentPayload(
      JSON.stringify(["x".repeat(m.INLINE_ARRAY_MAX - 3)])),
    inline_at_max: m.indentPayload(
      JSON.stringify(["x".repeat(m.INLINE_ARRAY_MAX - 4)])),
    inline_break_off: m.indentPayload('{"a":["x\\ny"]}'),
    tokens_sample: m.payloadTokens(
      '{"a":"x\\ny","b":[1,true,null],"c":"\\u202e","d":{}}', { breaks: true }),
    // A colon inside a string does not make it a key; one after it does.
    tokens_colon: m.payloadTokens('{"a":"b:","c":[":"]}'),
    tokens_forged_mark: m.payloadTokens('{"b":"x↵"}', { breaks: true }),
    tokens_escaped_view: m.payloadTokens(
      m.payloadHazards('{"repo":"safe\u202eevil"}').escaped),
    tokens_unterminated: m.payloadTokens('{"a":"b\\'),
    // A literal mark in a string would read as a break; the quiet tier names it.
    breaks_forged_mark: m.payloadHazards('{"b":"x↵"}'),
    result_layout: {
      depth_max: m.RESULT_DEPTH_MAX,
      compact: m.resultLayout('{"a":1,"b":[2,true,false,null]}'),
      spaced: m.resultLayout(' { "a" : 1 , "b" : [ 2 , "x y" ] } '),
      pretty: m.resultLayout('{\n  "a": 1,\n  "b": [\n    2\n  ]\n}'),
      array: m.resultLayout('[{"a":1},"x"]'),
      surrounding_ws: m.resultLayout('  \n\t {"a":1} \r\n '),
      crlf: m.resultLayout('{\r\n  "a": 1,\r\n  "b": 2\r\n}'),
      whole_with_cut: m.resultLayout('{"a":1}', true),
      cut_mid_string: [m.resultLayout('{"a":"hel', true), m.resultLayout('{"a":"hel', false)],
      cut_mid_escape: [m.resultLayout('{"a":"b\\', true), m.resultLayout('{"a":"b\\', false)],
      cut_mid_u_escape: [
        m.resultLayout('{ "a" : "b\\u20', true),
        m.resultLayout('{ "a" : "b\\u20', false),
      ],
      cut_after_colon: [m.resultLayout('{"a": ', true), m.resultLayout('{"a": ', false)],
      cut_after_comma: [m.resultLayout('{"a":1, ', true), m.resultLayout('{"a":1, ', false)],
      cut_mid_number: [
        m.resultLayout('{"a":-1.', true),
        m.resultLayout('{"a":-1.', false),
        m.resultLayout('{"a":1e+', true),
        m.resultLayout('{"a":12', true),
      ],
      cut_mid_literal: [
        m.resultLayout('{"a":tru', true),
        m.resultLayout('{"a":tru', false),
        m.resultLayout('{"a":fa', true),
        m.resultLayout('{"a":nul', true),
      ],
      empty: m.resultLayout("", true),
      blank: m.resultLayout("   \n\t ", true),
      scalar_string: m.resultLayout('"hello"', true),
      scalar_string_nl: m.resultLayout('"a\\nb"', true),
      scalar_number: m.resultLayout("123", true),
      scalar_bool: m.resultLayout("true", true),
      scalar_null: m.resultLayout("null", true),
      lone_cr_between: m.resultLayout('{\r"a":1}', true),
      lone_cr_trailing: m.resultLayout('{"a":1}\r', true),
      raw_lf_in_string: m.resultLayout('{"a":"x\ny"}', true),
      raw_tab_in_string: m.resultLayout('{"a":"x\ty"}', true),
      at_depth_max: m.resultLayout(
        "[".repeat(m.RESULT_DEPTH_MAX) + "]".repeat(m.RESULT_DEPTH_MAX)),
      past_depth_max: m.resultLayout(
        "[".repeat(m.RESULT_DEPTH_MAX + 1) + "]".repeat(m.RESULT_DEPTH_MAX + 1), true),
      at_depth_max_obj: m.resultLayout(
        '{"a":'.repeat(m.RESULT_DEPTH_MAX - 1) + "{}"
        + "}".repeat(m.RESULT_DEPTH_MAX - 1)),
      past_depth_max_obj: m.resultLayout(
        '{"a":'.repeat(m.RESULT_DEPTH_MAX) + "{}" + "}".repeat(m.RESULT_DEPTH_MAX),
        true),
      plain_text: m.resultLayout("From: acme\nSubject: hi", true),
      resource_header: m.resultLayout("[resource https://example.com]\n{}", true),
      placeholder: m.resultLayout("[a image block]", true),
      two_blocks: m.resultLayout('{"a":1}\n{"b":2}', true),
      trailing_comma: m.resultLayout('{"a":1,}', true),
      bad_escape: m.resultLayout('{"a":"\\x"}', true),
      lit_space: m.resultLayout('{ "s" : "a b" }'),
      lit_quote: m.resultLayout('{ "s" : "say \\" hi" }'),
      lit_escapes: m.resultLayout('{ "s" : "x\\ty\\u00e9" }'),
      lit_big_keys: m.resultLayout('{ "b" : 1 , "2" : 12345678901234567891 }'),
      indented_lit_space: m.indentPayload(
        m.resultLayout('{ "s" : "a b" }').stripped, { breaks: true }),
      indented_lit_quote: m.indentPayload(
        m.resultLayout('{ "s" : "say \\" hi" }').stripped, { breaks: true }),
      indented_lit_escapes: m.indentPayload(
        m.resultLayout('{ "s" : "x\\ty\\u00e9" }').stripped, { breaks: true }),
      indented_lit_big_keys: m.indentPayload(
        m.resultLayout('{ "b" : 1 , "2" : 12345678901234567891 }').stripped,
        { breaks: true }),
      indented_cut_u_escape: m.indentPayload(
        m.resultLayout('{ "a" : "b\\u20', true).stripped, { breaks: true }),
    },
    short: m.payloadDisclosure('{"a":1}'),
    long: m.payloadDisclosure("x".repeat(5000)),
    missing: m.payloadDisclosure(undefined),
    url: {
      at_max: m.urlDisclosure("u".repeat(200)),
      past_max: m.urlDisclosure("u".repeat(200) + "v"),
      emoji_at_max: m.urlDisclosure("\u{1F600}".repeat(200)),
      emoji_past_max: m.urlDisclosure("u" + "\u{1F600}".repeat(200)),
      missing: m.urlDisclosure(undefined),
      none: m.urlDisclosure(null),
    },
    nesting: {
      scalar: m.nestingDepth("null"),
      number: m.nestingDepth("123"),
      bare_string: m.nestingDepth('"hello"'),
      missing: m.nestingDepth(undefined),
      empty: m.nestingDepth(""),
      empty_obj: m.nestingDepth("{}"),
      inline_array: m.nestingDepth("[1,2]"),
      flat_obj: m.nestingDepth('{"a":1}'),
      nested_3: m.nestingDepth('{"a":[{"b":1}]}'),
      brackets_in_string: m.nestingDepth('{"a":"[[[{"}'),
      escaped_quote: m.nestingDepth('{"a":"\\"[[["}'),
      escaped_backslash: m.nestingDepth('{"a":"\\\\","b":[[1]]}'),
      unclosed_string: m.nestingDepth('{"a":"[[['),
      trailing_backslash: m.nestingDepth('{"a":"\\'),
      floor_at_zero: m.nestingDepth("]][[["),
      sibling_objs: m.nestingDepth('{"a":{},"b":{}}'),
      sibling_arrays: m.nestingDepth("[[],[]]"),
      deeper_then_shallower: m.nestingDepth("[[[]]][[]]"),
    },
    disclosure_at_max: m.payloadDisclosure(
      "[".repeat(m.RESULT_DEPTH_MAX) + "]".repeat(m.RESULT_DEPTH_MAX)),
    disclosure_past_max: m.payloadDisclosure(
      "[".repeat(m.RESULT_DEPTH_MAX + 1) + "]".repeat(m.RESULT_DEPTH_MAX + 1)),
    disclosure_4096: m.payloadDisclosure("[".repeat(4096) + "]".repeat(4096)),
    agree_at_max: (() => {
      const s = "[".repeat(m.RESULT_DEPTH_MAX - 1) + '["[["]'
        + "]".repeat(m.RESULT_DEPTH_MAX - 1);
      return { layout: m.resultLayout(s), disclosure: m.payloadDisclosure(s) };
    })(),
    agree_past_max: (() => {
      const s = "[".repeat(m.RESULT_DEPTH_MAX) + '["[["]'
        + "]".repeat(m.RESULT_DEPTH_MAX);
      return { layout: m.resultLayout(s), disclosure: m.payloadDisclosure(s) };
    })(),
    // Read off the card's own absolute deadline, so it works before /api/config has
    // answered and needs no knowledge of the backend's tool window.
    remaining_mid: m.toolRemaining(1000, 400 * 1000),
    remaining_past: m.toolRemaining(1000, 5000 * 1000),
    remaining_unknown: m.toolRemaining(undefined, 0),
    allowed: m.toolOutcomeMessage({ outcome: "allow" }),
    denied: m.toolOutcomeMessage({ outcome: "deny" }),
    nothing: m.toolOutcomeMessage(undefined),
    pinned: m.toolOutcomeMessage({ outcome: "allow",
                                   pin: { id: 3, fields: ["owner", "repo"],
                                          created: true } }),
    already_pinned: m.toolOutcomeMessage({ outcome: "allow",
                                           pin: { id: 3, fields: ["repo"],
                                                  created: false } }),
    // A timed pin, and the two ways a second grant widens one. 1786055405 is
    // 2026-08-07 00:30:05 in Stockholm, as in `stamps` below.
    pinned_timed: m.toolOutcomeMessage({ outcome: "allow",
                                         pin: { id: 4, fields: ["repo"], created: true,
                                                extended: false,
                                                expires_at: 1786055405 } }),
    renewed: m.toolOutcomeMessage({ outcome: "allow",
                                    pin: { id: 4, fields: ["repo"], created: false,
                                           extended: true, expires_at: 1786055405 } }),
    made_permanent: m.toolOutcomeMessage({ outcome: "allow",
                                           pin: { id: 4, fields: ["repo"],
                                                  created: false, extended: true,
                                                  expires_at: null } }),
    // A timed click on a pin that has more time left, after the duration was
    // configured shorter.
    already_timed: m.toolOutcomeMessage({ outcome: "allow",
                                          pin: { id: 4, fields: ["repo"],
                                                 created: false, extended: false,
                                                 expires_at: 1786055405 } }),
    // The card's pin panel. `repo` carries a U+0430, which the panel must spell out.
    pin_preview: (() => {
      const options = { fields: [{ field: "owner", value: '"acme"' },
                                 { field: "repo", value: '"d\u0430"' }],
                        unpinnable: [{ field: "reviewers", why: "a list" }],
                        refused: null };
      const bare = { ...options, unpinnable: [] };
      const p = (o, chosen, seconds = 14400) =>
        m.pinPreview(o, chosen, "create_pull_request", "mcp-github", seconds);
      return { none: p(options, []), both: p(options, ["owner", "repo"]),
               owner: p(options, ["owner"]), every: p(bare, ["owner", "repo"]),
               unoffered: p(options, ["reviewers", "nope"]),
               unknown_duration: p(options, ["owner"], null) };
    })(),
    // The announcement is the only place a screen-reader user learns WHICH decision
    // arrived, so a tool ask read out as a host describes the wrong sort of thing.
    say_tool: m.pendingAnnouncement(
      [{ kind: "tool", tool: "issue_write", server: "mcp-github" }], 1),
    say_tool_nameless: m.cardSubject({ kind: "tool" }),
    say_egress: m.pendingAnnouncement([{ host: "example.com" }], 1),
  },
  // The desktop notice for the same arrivals. Tagged with the approval id up to the
  // cap, because the tag is what lets a resolved hold take its notification with it.
  notify: {
    max: m.NOTIFY_MAX,
    none: m.approvalNotices([], 0),
    no_list: m.approvalNotices(null, 0),
    one: m.approvalNotices([{ id: "a1", host: "github.com" }], 1),
    one_of_many: m.approvalNotices([{ id: "a1", host: "github.com" }], 4),
    ask: m.approvalNotices(
      [{ id: "t1", kind: "tool", tool: "issue_write", server: "mcp-github" }], 1),
    unidentified: m.approvalNotices([{ host: "github.com" }], 1),
    at_cap: m.approvalNotices(
      Array.from({ length: m.NOTIFY_MAX }, (_, i) => ({ id: `a${i}`, host: `h${i}` })),
      m.NOTIFY_MAX),
    over_cap: m.approvalNotices(
      Array.from({ length: m.NOTIFY_MAX + 1 },
                 (_, i) => ({ id: `a${i}`, host: `h${i}` })),
      m.NOTIFY_MAX + 1),
    // permission, primed, visible, view
    gate: {
      background: m.shouldNotify("granted", true, false, "approvals"),
      other_view: m.shouldNotify("granted", true, true, "audit"),
      watching_the_queue: m.shouldNotify("granted", true, true, "approvals"),
      not_asked_yet: m.shouldNotify("default", true, false, "approvals"),
      refused: m.shouldNotify("denied", true, false, "approvals"),
      unavailable: m.shouldNotify("unavailable", true, false, "approvals"),
      first_push: m.shouldNotify("granted", false, false, "approvals"),
    },
    button: {
      granted: m.notifyButton("granted"),
      default: m.notifyButton("default"),
      denied: m.notifyButton("denied"),
      unavailable: m.notifyButton("unavailable"),
      junk: m.notifyButton("nonsense"),
    },
  },
  sweep: {
    idle_fresh: m.shouldSweep(false, 0),
    busy_fresh: m.shouldSweep(true, 0),
    busy_just_under: m.shouldSweep(true, m.STALE_MAX_MS - 1),
    busy_at_cap: m.shouldSweep(true, m.STALE_MAX_MS),
  },
  // The minimum dwell: an idle list must NOT sweep a card that has not been readable
  // for its kind's floor yet, which is the whole point of the parameter.
  dwell: {
    values: m.DWELL_MS,
    expired_idle_immediately: m.shouldSweep(false, 0, m.DWELL_MS.expired),
    expired_idle_just_under: m.shouldSweep(false, m.DWELL_MS.expired - 1,
                                           m.DWELL_MS.expired),
    expired_idle_at_floor: m.shouldSweep(false, m.DWELL_MS.expired,
                                         m.DWELL_MS.expired),
    // A dwell longer than STALE_MAX_MS is a floor, so a hovered list cannot shorten it
    // and the cap cannot either.
    expired_busy_at_stale_cap: m.shouldSweep(true, m.STALE_MAX_MS,
                                             m.DWELL_MS.expired),
    expired_busy_at_floor: m.shouldSweep(true, m.DWELL_MS.expired,
                                         m.DWELL_MS.expired),
    resolved_idle_just_under: m.shouldSweep(false, m.DWELL_MS.resolved - 1,
                                            m.DWELL_MS.resolved),
    resolved_idle_at_floor: m.shouldSweep(false, m.DWELL_MS.resolved,
                                          m.DWELL_MS.resolved),
    // No dwell (the old two-argument behaviour) must be unchanged.
    no_dwell_idle: m.shouldSweep(false, 0, 0),
    no_dwell_busy: m.shouldSweep(true, 0, 0),
  },
  // The hold countdown. Fixed clocks, not Date.now(), so the arithmetic is asserted
  // rather than the machine's mood: a hold requested at t=1000 with a 120s window.
  remaining: {
    at_start: m.holdRemaining(1000, 120, 1000 * 1000),
    halfway: m.holdRemaining(1000, 120, 1060 * 1000),
    at_deadline: m.holdRemaining(1000, 120, 1120 * 1000),
    past_deadline: m.holdRemaining(1000, 120, 5000 * 1000),
    browser_clock_behind: m.holdRemaining(1000, 120, 0),
  },
  countdown: {
    fresh: m.countdownState(120, 120),
    fractional: m.countdownState(43.2, 120),
    at_urgent_boundary: m.countdownState(m.COUNTDOWN_URGENT_S, 120),
    just_outside_urgent: m.countdownState(m.COUNTDOWN_URGENT_S + 1, 120),
    zero: m.countdownState(0, 120),
    unknown_window: m.countdownState(0, 0),
  },
  urgent_at: m.COUNTDOWN_URGENT_S,
  gone: {
    expired: m.departure(0, 120),
    time_left: m.departure(55, 120),
    window_unknown: m.departure(null, null),
    // The backend's word that the agent withdrew it outranks both clock readings.
    withdrawn_time_left: m.departure(55, 120, true),
    withdrawn_at_zero: m.departure(0, 120, true),
    withdrawn_window_unknown: m.departure(null, null, true),
  },
  // Not withdrawn, said explicitly: must read exactly as the two-argument calls do.
  gone_not_withdrawn: {
    expired: m.departure(0, 120, false),
    time_left: m.departure(55, 120, false),
    window_unknown: m.departure(null, null, false),
  },
  // The resolve 409 that says the ask or hold is no longer pending, by its `status`.
  conflict: {
    withdrawn: m.conflictDeparture("withdrawn"),
    expired: m.conflictDeparture("expired"),
    allowed: m.conflictDeparture("allowed"),
    absent: m.conflictDeparture(undefined),
  },
  preview: {
    exact: m.persistPreview("allow_persist",
                            { pattern: "example.com", scope: "exact host" }),
    wildcard: m.persistPreview("allow_persist",
                               { pattern: ".example.com",
                                 scope: "host + subdomains" }),
    blocking: m.persistPreview("deny_persist",
                               { pattern: "example.com", scope: "exact host" }),
    nothing: m.persistPreview(null, null),
    // A rule already holding the pattern. The opposite action is the case the backend
    // REFUSES; the same action is merely redundant.
    conflicting: m.persistPreview("deny_persist",
                                  { pattern: ".example.com",
                                    scope: "host + subdomains",
                                    existing: "allow" }),
    conflicting_allow: m.persistPreview("allow_persist",
                                        { pattern: "a.example",
                                          scope: "exact host",
                                          existing: "block" }),
    redundant: m.persistPreview("allow_persist",
                                { pattern: "a.example", scope: "exact host",
                                  existing: "allow" }),
    // A backend that has not been restarted into this change sends no `existing`.
    unannotated: m.persistPreview("deny_persist",
                                  { pattern: "a.example", scope: "exact host" }),
  },
  // Saturation. NOW is fixed at 1_000_000_000_000 ms (= 1e9 s) so every "how long
  // ago" below is arithmetic on constants rather than on the wall clock.
  saturation: (() => {
    const NOW = 1e12;
    // TWO global caps, so two gauges. `max_pending` counts cards and `max_waiters`
    // counts blocked requests; the cards cap is the lower of the two, exactly as the
    // shipped defaults are, so a case has to say which one it is driving.
    const base = { in_flight: 0, cards: 0, max_pending: 12, max_waiters: 16,
                   rejections: 0,
                   last_ts: null, last_scope: null, last_host: null, since: 1e9 };
    const rej = (over) => ({ ...base, rejections: 3, last_host: "pypi.org",
                             last_scope: "client 172.30.0.9 cards",
                             last_ts: (NOW - over) / 1000 });
    return {
      quiet: m.saturationState(base, NOW, 0),
      absent: m.saturationState(null, NOW, 0),
      // Two holds against a cap of 16 is not news; 12 is 75% of it.
      light_load: m.saturationState({ ...base, in_flight: 2 }, NOW, 0),
      near_cap: m.saturationState({ ...base, in_flight: 12 }, NOW, 0),
      at_cap: m.saturationState({ ...base, in_flight: 16 }, NOW, 0),
      // Duplicates grouped: 12 blocked requests on 2 cards. The gauge counts the
      // requests (that is what the cap bounds) and must say so, or it reads as a
      // queue of 12 that has stopped draining.
      grouped_load: m.saturationState(
        { ...base, in_flight: 12, cards: 2 }, NOW, 0).text,
      // Ungrouped, the two numbers agree and the extra clause is noise. `cards: 12`
      // against a card cap of 12 would otherwise be the fuller gauge, so this case
      // raises that cap to keep the WAITER gauge the one being asserted.
      ungrouped_load: m.saturationState(
        { ...base, in_flight: 12, cards: 12, max_pending: 100 }, NOW, 0).text,
      // An older backend sends no `cards` at all.
      no_cards_field: m.saturationState(
        { ...base, in_flight: 12, cards: undefined }, NOW, 0).text,
      // The CARD gauge as the fuller one: 11 cards against 12 is 92%, while 11
      // waiters against 16 is under the warn fraction. Reporting the waiter gauge
      // here would hide the cap that is actually about to deny.
      cards_are_the_fuller_gauge: m.saturationState(
        { ...base, in_flight: 11, cards: 11 }, NOW, 0).text,
      // A cap of 0 refuses everything, and a `0/0` gauge would divide by zero. The
      // rejection notice reports that situation far better, so the gauge drops it.
      zero_cap: m.saturationState(
        { ...base, in_flight: 5, max_pending: 0, max_waiters: 0 }, NOW, 0),
      scopes: ["global cards", "global waiters",
               "client 172.30.0.9 cards", "client 172.30.0.9 waiters",
               "global tool asks", "client 172.30.0.9 tool asks",
               "", "nonsense", "not global tool asks",
               "global tool asks again"].map(s => [s, m.capScope(s)]),
      recent: m.saturationState(rej(5000), NOW, 0),
      just_inside: m.saturationState(rej(m.SATURATION_RECENT_MS - 1), NOW, 0),
      just_outside: m.saturationState(rej(m.SATURATION_RECENT_MS + 1), NOW, 0),
      // A rejection with no usable stamp must not be silently downgraded to "past".
      no_stamp: m.saturationState({ ...base, rejections: 1 }, NOW, 0),
      global_scope: m.saturationState(
        { ...rej(5000), last_scope: "global waiters" }, NOW, 0).detail,
      tool_scopes: ["global tool asks", "client 172.30.0.9 tool asks"].map(
        s => m.saturationState({ ...rej(5000), last_scope: s,
                                 last_host: "issue_write on mcp-github" },
                               NOW, 0).detail),
      no_scope: m.saturationState(
        { ...rej(5000), last_scope: null, last_host: null }, NOW, 0).detail,
      dismissed: m.saturationState(rej(5000), NOW, 3),
      dismissed_then_more: m.saturationState({ ...rej(5000), rejections: 4 }, NOW, 3),
      // Two more after acknowledging three: the banner counts the UNREAD, not the
      // lifetime total, so it must say 2.
      unread_not_total: m.saturationState(
        { ...rej(5000), rejections: 5 }, NOW, 3).text,
      // A rejection outranks the gauge: the event matters more than the level.
      rejection_beats_load: m.saturationState(
        { ...rej(5000), in_flight: 16 }, NOW, 0).level,
      one: m.saturationState({ ...rej(5000), rejections: 1 }, NOW, 0).text,
      // Timestamps. TZ is pinned by the runner (see setUpClass), so these are exact
      // strings rather than "something date-shaped" — which is the whole point of
      // formatting here instead of deferring to the viewer's locale.
      stamps: {
        // 2026-08-06T22:30:05Z, which is 2026-08-07 00:30:05 in Stockholm. The UTC
        // and local DATES differ on purpose: a midday sample would let a UTC-vs-local
        // mix-up pass, and this is the row where getting it wrong misfiles a decision
        // by a day.
        time: m.fmtTime(1786055405),
        stamp: m.fmtStamp(1786055405),
        instant: m.fmtInstant(1786055405),
        // Single-digit month, day, hour, minute and second at once — the case
        // zero-padding exists for, which an unpadded format renders "2026-1-2 3:4:5".
        padded: m.fmtStamp(1767319445),
        bad_time: m.fmtTime("whenever"),
        bad_stamp: m.fmtStamp(undefined),
        // null and "" are the dangerous ones: Number() turns both into 0, so they
        // pass any isFinite check and render as the Unix epoch.
        bad_instant: m.fmtInstant(null),
        null_stamp: m.fmtStamp(null),
        empty_stamp: m.fmtStamp(""),
        null_row_ts: m.auditRow({ ts: null, host: "a.example" }).ts,
      },
      audit: {
        ordinary_stage: m.AUDIT_ORDINARY_STAGE,
        tunnelled: m.auditRow({ ts: 1e9, kind: "allow", stage: "connect",
                                host: "pypi.org", client: "172.30.0.7",
                                reason: "allowed by rule (pypi.org)" }),
        plaintext: m.auditRow({ ts: 1e9, kind: "deny", stage: "http",
                                host: "a.example", client: "172.30.0.2",
                                reason: "no matching rule" }),
        no_stage: m.auditRow({ ts: 1e9, kind: "hold", host: "a.example" }),
        // The TOOL-SHAPED rows, which had a stage and no target and so rendered a
        // separator with nothing after it. They carry `server`/`tool` columns and
        // simply were not using them.
        tool_held: m.auditRow({ ts: 1e9, kind: "hold", stage: "tool-call",
                                server: "mcp-github", tool: "create_pull_request",
                                client: "172.30.0.2" }),
        tool_answered: m.auditRow({ ts: 1e9, kind: "allow", stage: "tool-ask",
                                    server: "mcp-github", tool: "create_pull_request" }),
        tool_released: m.auditRow({ ts: 1e9, kind: "allow", stage: "tool-resume",
                                    server: "mcp-github", tool: "create_pull_request" }),
        // A server's surface moving names the SERVER; there is no one tool it is about.
        surface_moved: m.auditRow({ ts: 1e9, kind: "observe", stage: "mcp-tools",
                                    server: "mcp-github" }),
        // A policy row names the pattern it wrote, in `host` — the egress shape.
        rule_written: m.auditRow({ ts: 1e9, kind: "create", stage: "policy",
                                   host: ".github.com" }),
        // A tool rule names the tool it governs.
        tool_rule: m.auditRow({ ts: 1e9, kind: "revoke", stage: "tool-policy",
                               server: "mcp-github", tool: "get_me" }),
        // Neither a host nor a tool: the prefix goes too, rather than dangling.
        subjectless: m.auditRow({ ts: 1e9, kind: "edit", stage: "mcp-server" }),
        // OUTCOME rows: the status takes the prefix slot the stage uses, and the
        // subject is the flattened tool name. `tool-result` as a prefix would be pure
        // redundancy against the tag, and it rendered a dangling separator because a
        // tool call has no host.
        outcome_ok: m.auditRow({ ts: 1e9, kind: "outcome", stage: "tool-result",
                                 server: "mcp-github", tool: "get_me", status: "ok",
                                 client: "172.30.0.2" }),
        // INGEST rows name what stopped filling in their stage alone.
        ingest_egress: m.auditRow({ ts: 1e9, kind: "ingest", stage: "ingest-egress",
                                    reason: "egress ingest FAILING" }),
        ingest_other_kind: m.auditRow({ ts: 1e9, kind: "deny",
                                        stage: "ingest-egress" }).target,
        // A stage outside the shape names nothing, as it takes no prefix.
        ingest_long: m.auditRow({ ts: 1e9, kind: "ingest",
                                  stage: "ingest-" + "x".repeat(20) }).target,
        ingest_malformed: m.auditRow({ ts: 1e9, kind: "ingest",
                                       stage: "ingest-<b>egress</b>" }).target,
        outcome_failed: m.auditRow({ ts: 1e9, kind: "outcome",
                                     stage: "tool-result", server: "mcp-github",
                                     tool: "create_pull_request",
                                     status: "transport-error",
                                     reason: "no answer" }),
        // Half a name is reported as what there is, never assembled into something
        // that looks whole.
        outcome_half: m.auditRow({ ts: 1e9, kind: "outcome",
                                   server: "mcp-github", status: "ok" }).target,
        outcome_none: m.auditRow({ ts: 1e9, kind: "outcome",
                                   status: "ok" }).target,
        // A status the shape rejects is suppressed rather than rendered, exactly as a
        // malformed stage is — the column has to stay scannable whatever arrives.
        outcome_bad_status: m.auditRow({ ts: 1e9, kind: "outcome",
                                         server: "s", tool: "t",
                                         status: "evil.example" }).stagePrefix,
        // The record view answers "which one was it" — for an outcome that is WHICH
        // APPROVAL, and its absence means policy allowed the call outright.
        outcome_event: m.eventRow({ ts: 1e9, kind: "outcome", server: "mcp-github",
                                    tool: "get_me", status: "ok",
                                    approval_id: "a".repeat(32) }).request,
        outcome_event_unapproved: m.eventRow({ ts: 1e9, kind: "outcome",
                                               server: "s", tool: "t",
                                               stage: "tool-result",
                                               status: "ok" }).request,
        // Every allowed push has an approval, a push rule's included, so a result with
        // none is one the control plane could not credit.
        push_event: m.eventRow({ ts: 1e9, kind: "outcome", stage: "git-push-result",
                                 host: "github.com", repo: "github.com/acme/widgets",
                                 status: "pushed", approval_id: "b".repeat(32) }),
        push_event_uncredited: m.eventRow({ ts: 1e9, kind: "outcome",
                                            stage: "git-push-result",
                                            host: "github.com",
                                            status: "rejected" }),
        // The client class, which is what the decision was actually taken against.
        classed: m.auditRow({ ts: 1e9, kind: "allow", host: "api.github.com",
                              client: "172.28.0.11", client_class: "mcp" }),
        // A row from before the column existed, and one the backend could not place.
        // Both render nothing rather than an invented label — these rows are evidence.
        unclassed: m.auditRow({ ts: 1e9, kind: "allow", host: "a.example",
                                client: "172.30.0.2" }),
        // A stage a future hook might add still shows: the bound is on SHAPE, not on
        // a fixed vocabulary.
        future_stage: m.auditRow({ ts: 1e9, kind: "deny", stage: "tls",
                                   host: "a.example" }).stagePrefix,
        // A stage the control plane writes, longer than 12 characters.
        withdraw_stage: m.auditRow({ ts: 1e9, kind: "withdraw", stage: "tool-withdraw",
                                     server: "mcp-github", tool: "create_pull_request" })
                         .stagePrefix,
        // Case is not part of the bound: it does nothing to make a value blend into
        // the host, and suppressing a future `TLS` would be a silent surprise.
        uppercase_stage: m.auditRow({ ts: 1e9, stage: "TLS",
                                      host: "a.example" }).stagePrefix,
        // Values that must NOT reach the cell, one per excluded character class and
        // each rejected for ONE reason only. Named cases were tried first and were the
        // wrong SHAPE of test: every value failed for several reasons at once, so
        // mutations admitting whitespace, then dots, then colons each survived in turn
        // — the assertions could not say which rule was doing the work.
        rejected: [
          "x".repeat(21),      // too long
          "http ",             // trailing space
          "ht tp",             // inner space
          "evil.example",      // a dot: reads as a hostname beside the real one
          "http:8080",         // a colon
          "a/b",               // a slash
          "<b>http</b>",       // markup
          "http%20x",          // percent-encoding
          "http\\x",           // backslash
          "-http",             // leading punctuation
          "",                  // empty
        ].map(s => [s, m.auditRow({ ts: 1e9, stage: s,
                                    host: "a.example" }).stagePrefix]),
        at_the_length_limit: m.auditRow({ ts: 1e9, stage: "x".repeat(20),
                                          host: "a.example" }).stagePrefix,
        no_client: m.auditRow({ ts: 1e9, kind: "allow", host: "a.example" }),
        // WHO ACTED, beside who asked: a rule written has an actor and no client, and
        // a human's answer to a sandbox's request has both.
        acted: m.auditRow({ ts: 1e9, kind: "create", stage: "policy",
                            host: ".github.com",
                            actor: 'peer=172.31.0.3 via-ui=10.1.2.3 ua="curl/8.5.0"' }),
        answered: m.auditRow({ ts: 1e9, kind: "allow", host: "pypi.org",
                               client: "172.30.0.2", client_class: "sandbox",
                               actor: "peer=172.31.0.3 via-ui=10.1.2.3" }),
        junk_ts: m.auditRow({ ts: "soon", kind: "allow", host: "a.example" }).ts,
        empty: m.auditRow({}),
        nothing: m.auditRow(null),
      },
      repeats: {
        // n, and what the row should say about it.
        grouped: m.auditRow({ ts: 1e9, n: 47, first_ts: 1e9 - 2800,
                              host: "chatty.example" }),
        single: m.auditRow({ ts: 1e9, n: 1, first_ts: 1e9, host: "a.example" }),
        absent: m.auditRow({ ts: 1e9, host: "a.example" }),
        // n>1 but no span recorded — the count still stands on its own.
        no_first_ts: m.auditRow({ ts: 1e9, n: 3, host: "a.example" }),
        counts: [47, 1, 0, -5, null, undefined, "many", 2.7, 1e9, true]
          .map(n => [String(n), m.repeatCount({ n })]),
        no_row: m.repeatCount(null),
      },
      outage: {
        // Rows as /api/audit serves them; `fail_closed` is set by the backend.
        none: m.outageSummary([]),
        only_policy: m.outageSummary([{ fail_closed: false, host: "a", n: 9 }]),
        one: m.outageSummary([{ fail_closed: true, host: "a", n: 1 }]),
        // Counts REQUESTS not rows: the view is grouped, so one line can stand for
        // hundreds of refusals, and that is the number conveying the scale.
        grouped: m.outageSummary([{ fail_closed: true, host: "a", n: 12 },
                                  { fail_closed: true, host: "b", n: 3 },
                                  { fail_closed: false, host: "c", n: 900 }]),
        // Same host twice is one host, and a missing flag is not an outage.
        same_host: m.outageSummary([{ fail_closed: true, host: "a", n: 2 },
                                    { fail_closed: true, host: "a", n: 5 }]),
        no_flag: m.outageSummary([{ host: "a", n: 4 }]),
        nothing: m.outageSummary(null),
        // The row marker, from the same payload the renderer reads.
        row_marked: m.auditRow({ ts: 1e9, host: "a", fail_closed: true }).failClosed,
        row_plain: m.auditRow({ ts: 1e9, host: "a" }).failClosed,
      },
      coverage: {
        // rows (with grouped counts), and the total the backend reports.
        truncated: m.coverageSummary([{ n: 12 }, { n: 3 }], 1200),
        complete: m.coverageSummary([{ n: 12 }, { n: 3 }], 15),
        // A total BELOW what is shown is nonsense; say nothing rather than a
        // negative remainder.
        impossible: m.coverageSummary([{ n: 12 }], 3),
        no_total: m.coverageSummary([{ n: 12 }], undefined),
        junk_total: m.coverageSummary([{ n: 5 }], "lots"),
        empty: m.coverageSummary([], 0),
        counts_decisions: m.coverageSummary([{ n: 40 }], 900).shown,
        // With a filter applied the total is the MATCHING set, not the store.
        filtered_truncated: m.coverageSummary([{ n: 12 }], 1200, true),
        filtered_complete: m.coverageSummary([{ n: 12 }], 12, true),
        filtered_empty: m.coverageSummary([], 0, true),
      },
      // ── browsing the record ──────────────────────────────────────────────
      // A fixed clock: 2024-01-01T00:00:00Z is 1704067200s, so a 1h window starts
      // at 1704063600. Asserted arithmetic rather than the machine's mood.
      window: {
        any: m.timeWindow("", 1704067200000),
        hour: m.timeWindow("1h", 1704067200000),
        day: m.timeWindow("24h", 1704067200000),
        week: m.timeWindow("7d", 1704067200000),
        unknown_preset: m.timeWindow("all-of-it", 1704067200000),
        no_clock: m.timeWindow("1h", undefined),
        junk_clock: m.timeWindow("1h", "now"),
        // Sub-second clocks must not leak into the bound (see timeWindow).
        whole_seconds: m.timeWindow("1h", 1704067200999),
        presets: Object.keys(m.AUDIT_WINDOWS),
      },
      filter_active: {
        nothing: m.filterActive({ q: "", kind: "", preset: "" }),
        no_filter_object: m.filterActive(null),
        text: m.filterActive({ q: "evil" }),
        // Whitespace is not a filter: an accidental space must not relabel the view.
        whitespace: m.filterActive({ q: "   " }),
        kind: m.filterActive({ kind: "deny" }),
        window: m.filterActive({ preset: "24h" }),
        unknown_window: m.filterActive({ preset: "forever" }),
      },
      query: {
        bare: m.auditQuery({}, { limit: 40 }),
        everything: m.auditQuery(
          { q: "evil", kind: "deny", preset: "1h" },
          { limit: 100, nowMs: 1704067200000, before: "1704067200.5:42" }),
        // Free text is percent-encoded, or an `&` pasted from a URL splits the
        // query string into parameters the backend would misread or refuse.
        hostile_text: m.auditQuery({ q: "a&b=c #x/y" }, { limit: 40 }),
        trims: m.auditQuery({ q: "  evil  " }, { limit: 40 }),
        no_limit: m.auditQuery({ q: "x" }, {}),
        junk_limit: m.auditQuery({}, { limit: "lots" }),
        // A cursor must survive encoding intact: it is the position in the record,
        // and a mangled one either 400s or silently serves the newest page.
        cursor: m.auditQuery({}, { limit: 5, before: "1704067200.5:42" }),
      },
      event_row: {
        // A plaintext request: method and URL are what identify it.
        http: m.eventRow({ ts: 1e9, id: 7, kind: "deny", host: "a.example",
                           stage: "http", method: "GET", url: "https://a.example/x",
                           port: 80, proto: "http", client: "172.30.0.2",
                           client_class: "sandbox", reason: "blocked by rule" }),
        // A CONNECT tunnel has neither, and is identified by its port.
        tunnel: m.eventRow({ ts: 1e9, id: 8, kind: "allow", host: "b.example",
                             stage: "connect", port: 443, proto: "connect" }),
        // The same tunnel somewhere unusual. `:443` is the scheme restated; `:8443` is
        // a thing to stop on.
        odd_port: m.eventRow({ ts: 1e9, id: 10, kind: "allow", host: "b.example",
                               stage: "connect", port: 8443, proto: "connect" }),
        // Neither recorded — an empty cell rather than an invented one.
        bare: m.eventRow({ ts: 1e9, id: 9, host: "c.example" }),
        // A row that names its card: the id follows whatever the request says, after
        // its own separator, so every row the search finds by id shows it.
        held_tunnel: m.eventRow({ ts: 1e9, id: 11, kind: "hold", host: "b.example",
                                  stage: "connect", port: 443, proto: "connect",
                                  approval_id: "c".repeat(32) }),
        held_http: m.eventRow({ ts: 1e9, id: 12, kind: "hold", host: "a.example",
                                stage: "http", method: "GET",
                                url: "https://a.example/x", port: 80, proto: "http",
                                approval_id: "c".repeat(32) }),
        held_odd_port: m.eventRow({ ts: 1e9, id: 13, kind: "deny", host: "b.example",
                                    stage: "connect", port: 8443, proto: "connect",
                                    approval_id: "c".repeat(32) }),
        // A withdrawal shows its stage prefix and the id of the ask it withdrew.
        withdrawn: m.eventRow({ ts: 1e9, id: 14, kind: "withdraw",
                                stage: "tool-withdraw", server: "mcp-github",
                                tool: "create_pull_request",
                                approval_id: "d".repeat(32) }),
        nothing: m.eventRow(null),
        // What a tool call returned: size, duration and the whole hash, after the
        // approval id, or after the `—` of a call policy allowed outright.
        outcome_facts: m.eventRow({ ts: 1e9, id: 15, kind: "outcome",
                                    stage: "tool-result", server: "mcp-github",
                                    tool: "get_me", status: "ok",
                                    approval_id: "a".repeat(32),
                                    result_bytes: 1234567, duration: 1.234,
                                    result_sha256: "e".repeat(64) }),
        outcome_facts_unapproved: m.eventRow({ ts: 1e9, id: 16, kind: "outcome",
                                               stage: "tool-result", server: "s",
                                               tool: "t", status: "ok",
                                               result_bytes: 0, duration: 0,
                                               result_sha256: "f".repeat(64) }),
        // Ingested before the facts existed, or a call that never dialled.
        outcome_no_facts: m.eventRow({ ts: 1e9, id: 17, kind: "outcome",
                                       stage: "tool-result", server: "s", tool: "t",
                                       status: "unreachable",
                                       approval_id: "a".repeat(32) }),
        // The search reads the hash on every row, so any row carrying facts shows them.
        held_facts: m.eventRow({ ts: 1e9, id: 18, kind: "hold", host: "b.example",
                                 stage: "connect", port: 8443, proto: "connect",
                                 approval_id: "c".repeat(32), result_bytes: 1,
                                 duration: 0.004, result_sha256: "9".repeat(64) }),
        result_facts: {
          zero: m.resultFacts({ result_bytes: 0 }),
          one: m.resultFacts({ result_bytes: 1 }),
          grouped: m.resultFacts({ result_bytes: 1234567 }),
          // Beyond 2^53 a size is no longer exact, and String() writes 1e+21.
          unsafe: m.resultFacts({ result_bytes: 2 ** 53 }),
          huge: m.resultFacts({ result_bytes: 1e21 }),
          fraction: m.resultFacts({ result_bytes: 1.5 }),
          tiny: m.resultFacts({ duration: 0.004 }),
          threshold: m.resultFacts({ duration: 0.01 }),
          seconds: m.resultFacts({ duration: 12.5 }),
          none: m.resultFacts({}),
          nothing: m.resultFacts(null),
          // Each malformed value, for the size and the duration separately, beside a
          // good value of the other so a dropped row is not mistaken for a skipped fact.
          bad_size: [null, "12", NaN, -1, Infinity].map(v =>
            m.resultFacts({ result_bytes: v, duration: 1 })),
          bad_duration: [null, "12", NaN, -1, Infinity].map(v =>
            m.resultFacts({ result_bytes: 5, duration: v })),
          bad_hash: ["", "   ", 12, null, {}].map(v =>
            m.resultFacts({ result_bytes: 5, result_sha256: v })),
        },
        // The shared columns must be IDENTICAL to the folded view's, which is the
        // whole reason eventRow builds on auditRow.
        shares_shaping: (() => {
          const r = { ts: 1e9, kind: "deny", host: "a.example", stage: "http",
                      client_class: "mcp", fail_closed: true,
                      actor: "peer=172.31.0.3" };
          const folded = m.auditRow(r), raw = m.eventRow(r);
          return ["ts", "kind", "host", "client", "stagePrefix",
                  "clientClassPrefix", "actor", "actorTitle", "reason", "failClosed"]
            .every(k => JSON.stringify(folded[k]) === JSON.stringify(raw[k]));
        })(),
      },
      pager: {
        // page, pageSize, shown, total, hasNext, filtered
        first_of_many: m.historyPager(0, 100, 100, 4301, true, false),
        second_of_many: m.historyPager(1, 100, 100, 4301, true, false),
        last: m.historyPager(2, 100, 40, 240, false, false),
        only_page: m.historyPager(0, 100, 12, 12, false, false),
        empty: m.historyPager(0, 100, 0, 0, false, false),
        filtered: m.historyPager(1, 100, 100, 900, true, true),
        no_total: m.historyPager(0, 100, 5, undefined, false, false),
        junk: m.historyPager("x", "y", "z", "t", false, false),
      },
      audit_filtered_status: {
        // The empty sentence must not claim an empty RECORD when a filter is what
        // emptied the list.
        filtered_empty: m.auditStatus(0, false, true, true),
        unfiltered_empty: m.auditStatus(0, false, true, false),
        // A failed poll stays a failed poll — the more urgent fact either way.
        filtered_failed: m.auditStatus(0, true, true, true),
        filtered_has_rows: m.auditStatus(12, false, true, true),
        // A REFUSED filter: the backend's own sentence, and it outranks everything.
        refused: m.auditStatus(12, false, true, true,
                              "since (5) must be before until (2)"),
        refused_over_failed: m.auditStatus(0, true, true, true, "bad cursor"),
        refused_no_body: m.auditStatus(12, false, true, true, null),
      },
      revoke: {
        allow_rule: m.revokePreview({ pattern: ".github.com", action: "allow",
                                      source: "operator" }),
        block_rule: m.revokePreview({ pattern: "evil.example", action: "block",
                                      source: "operator" }),
        seed_rule: m.revokePreview({ pattern: "pypi.org", action: "allow",
                                     source: "seed" }),
        // An action the frontend does not recognise must warn as the DANGEROUS
        // direction, not the safe one.
        unknown_action: m.revokePreview({ pattern: "x", action: "", source: "op" }),
        nothing: m.revokePreview(null),
      },
      // The pattern as the STORE will hold it. Compared against the backend's own
      // normalizer by a test below, which is the whole reason these are echoed as
      // pairs rather than asserted here.
      normalize: ["Example.COM.", "  .Example.com  ", "example.com..", ".", "",
                  "EXAMPLE.com", "10.0.0.7.", ".co.uk"]
        .map(s => [s, m.normalizePattern(s)]),
      wildcard_min_labels: m.WILDCARD_MIN_LABELS,
      create: {
        nothing: m.createPreview("", "allow", "sandbox", []),
        no_class: m.createPreview("example.com", "allow", "", []),
        exact_allow: m.createPreview("pypi.example", "allow", "sandbox", []),
        // Normalization is visible in the preview, because the confirm has to be
        // about the rule that will actually land.
        normalized: m.createPreview(" PyPI.Example. ", "allow", "sandbox", []),
        wildcard_allow: m.createPreview(".example.com", "allow", "sandbox", []),
        exact_block: m.createPreview("evil.example", "block", "sandbox", []),
        // The floor: `.com` as an allow ends governance for a TLD, and as a block
        // only tightens.
        tld_allow: m.createPreview(".com", "allow", "sandbox", []),
        tld_block: m.createPreview(".com", "block", "sandbox", []),
        conflict: m.createPreview("evil.example", "allow", "sandbox",
          [{ pattern: "evil.example", action: "block", client_class: "sandbox",
             source: "operator" }]),
        seed_conflict: m.createPreview("pypi.org", "block", "sandbox",
          [{ pattern: "pypi.org", action: "allow", client_class: "sandbox",
             source: "seed" }]),
        redundant: m.createPreview("evil.example", "block", "sandbox",
          [{ pattern: "evil.example", action: "block", client_class: "sandbox" }]),
        // The same pattern in ANOTHER class is not a conflict — uniqueness is the
        // pair, and refusing here would make one class's policy unwritable.
        other_class: m.createPreview("evil.example", "allow", "sandbox",
          [{ pattern: "evil.example", action: "block", client_class: "mcp" }]),
        // An unrecognised action must preview as the SAFER reading.
        unknown_action: m.createPreview("example.com", "", "sandbox", []),
      },
      // The notice for a 201: with the backend's landing, with an allow every host of
      // which a wider block still denies, a wildcard allow only its apex loses, and a
      // body from before the landing fields.
      added: (() => {
        const created = { pattern: "api.example.com", action: "allow",
                          client_class: "sandbox" };
        return {
          landed: m.addedNotice({ ...created,
            landing: "for client class sandbox, api.example.com: allowed by rule "
                   + "(api.example.com for sandbox)",
            landing_decisions: ["allow"] }),
          denied: m.addedNotice({ ...created,
            landing: "for client class sandbox, api.example.com: blocked by rule "
                   + "(.example.com for sandbox)",
            landing_decisions: ["deny"] }),
          apex_denied: m.addedNotice({ ...created, pattern: ".example.com",
            landing: "…", landing_decisions: ["deny", "allow"] }),
          denied_block: m.addedNotice({ ...created, action: "block",
            landing: "…", landing_decisions: ["deny"] }),
          bare: m.addedNotice(created),
        };
      })(),
      // The notice for a saved edit, by the same cases as `added`.
      saved: (() => {
        const saved = { pattern: "api.example.com", action: "allow",
                        client_class: "sandbox",
                        previous: { pattern: "evil.example", action: "block" } };
        return {
          landed: m.savedNotice({ ...saved,
            landing: "for client class sandbox, api.example.com: allowed by rule "
                   + "(api.example.com for sandbox)",
            landing_decisions: ["allow"] }),
          denied: m.savedNotice({ ...saved,
            landing: "for client class sandbox, api.example.com: blocked by rule "
                   + "(.example.com for sandbox)",
            landing_decisions: ["deny"] }),
          apex_denied: m.savedNotice({ ...saved, pattern: ".example.com",
            landing: "…", landing_decisions: ["deny", "allow"] }),
          denied_block: m.savedNotice({ ...saved, action: "block",
            landing: "…", landing_decisions: ["deny"] }),
          bare: m.savedNotice(saved),
          no_previous: m.savedNotice({ ...saved, previous: undefined }),
        };
      })(),
      edit: (() => {
        const rule = { id: 7, pattern: ".example.com", action: "allow",
                       client_class: "sandbox", source: "operator" };
        const blockRule = { id: 7, pattern: "evil.example", action: "block",
                            client_class: "sandbox", source: "operator" };
        return {
          // Narrowing an allow: the subtree stops being allowed and one host starts.
          // Both halves have to be in the text or the confirm describes half an edit.
          narrowed: m.editPreview(rule, "api.example.com", "allow", [rule]),
          // Flipping an action on the same pattern. The rule holds its OWN pattern, so
          // this is the case a naive conflict check would refuse (the backend's `id<>?`).
          flipped: m.editPreview(blockRule, "evil.example", "allow", [blockRule]),
          tightened: m.editPreview(rule, ".example.com", "block", [rule]),
          // Narrowing a BLOCK loosens: the hosts falling out from under it stop being
          // denied. Flagged, which is why the old action matters and not only the new.
          narrowed_block: m.editPreview(blockRule, "one.evil.example", "block",
                                        [blockRule]),
          unchanged: m.editPreview(rule, ".example.com", "allow", [rule]),
          normalized: m.editPreview(rule, "  API.Example.COM.  ", "allow", [rule]),
          tld_allow: m.editPreview(rule, ".com", "allow", [rule]),
          tld_block: m.editPreview(rule, ".com", "block", [rule]),
          // Another rule already holding the target, versus the same pattern in another
          // class — which is not a collision, because uniqueness is the pair.
          conflict: m.editPreview(rule, "evil.example", "allow",
            [rule, { id: 9, pattern: "evil.example", action: "block",
                     client_class: "sandbox", source: "operator" }]),
          seed_conflict: m.editPreview(rule, "pypi.org", "block",
            [rule, { id: 9, pattern: "pypi.org", action: "allow",
                     client_class: "sandbox", source: "seed" }]),
          other_class: m.editPreview(rule, "evil.example", "allow",
            [rule, { id: 9, pattern: "evil.example", action: "block",
                     client_class: "mcp" }]),
          seed: m.editPreview({ id: 7, pattern: "pypi.org", action: "allow",
                                client_class: "sandbox", source: "seed" },
                              "evil.example", "allow", []),
          // The row went away under the form.
          gone: m.editPreview(undefined, "example.com", "allow", []),
          empty: m.editPreview(rule, "", "allow", [rule]),
          unknown_action: m.editPreview(rule, "api.example.com", "", [rule]),
        };
      })(),
      announce: {
        nothing: m.pendingAnnouncement([], 0),
        no_list: m.pendingAnnouncement(null, 0),
        one: m.pendingAnnouncement([{ host: "github.com" }], 1),
        one_of_many: m.pendingAnnouncement([{ host: "github.com" }], 3),
        several: m.pendingAnnouncement([{ host: "a" }, { host: "b" }], 5),
        nameless: m.pendingAnnouncement([{}], 1),
      },
      audit_status: {
        // rowCount, failed, loaded
        first_load_in_flight: m.auditStatus(0, false, false),
        genuinely_empty: m.auditStatus(0, false, true),
        has_rows: m.auditStatus(12, false, true),
        failed_with_rows: m.auditStatus(12, true, true),
        failed_from_cold: m.auditStatus(0, true, false),
      },
      rules_status: {
        // Same three states, same argument order — the policy view is filled by its
        // own poll and can be stale while the header reads `live`, exactly like the
        // decisions view.
        first_load_in_flight: m.rulesStatus(0, false, false),
        genuinely_empty: m.rulesStatus(0, false, true),
        has_rows: m.rulesStatus(12, false, true),
        failed_with_rows: m.rulesStatus(12, true, true),
        failed_from_cold: m.rulesStatus(0, true, false),
      },
      requests: {
        one: m.requestsLabel(1),
        four: m.requestsLabel(4),
        two: m.requestsLabel(2),
        missing: m.requestsLabel(undefined),
        zero: m.requestsLabel(0),
        junk: m.requestsLabel("lots"),
      },
      ack: {
        counts_what_happened: m.ackCount({ rejections: 7 }),
        nothing_to_ack: m.ackCount(null),
        absent_field: m.ackCount({}),
        never_negative: m.ackCount({ rejections: -2 }),
        junk: m.ackCount({ rejections: "three" }),
      },
    };
  })(),
  // The lease helpers. Fixed clocks throughout, like the hold countdown above: a
  // deadline at t=2000 read from a browser clock at t=1000s.
  lease: {
    label_default: m.leaseLabel(1800),
    label_five: m.leaseLabel(300),
    label_hour: m.leaseLabel(3600),
    label_odd: m.leaseLabel(90),
    // Before /api/config answers, and for anything unusable. The button still works —
    // the backend owns the duration — so what is unknown is only what to call it.
    label_unknown: m.leaseLabel(null),
    label_zero: m.leaseLabel(0),
    label_junk: m.leaseLabel("soon"),
    remaining_mid: m.leaseRemaining(2000, 1000 * 1000),
    // The backend serves only live leases, so a past deadline means the two clocks
    // disagree — and "0" is the reading that cannot mislead.
    remaining_past: m.leaseRemaining(1000, 5000 * 1000),
    remaining_unknown: m.leaseRemaining(undefined, 0),
    cell_minutes: m.leaseCountdown(1805),
    cell_hour: m.leaseCountdown(3600),
    cell_hours: m.leaseCountdown(14399),
    words: [14400, 1800, 90, null, 0, "soon"].map(m.durationWords),
    cell_seconds: m.leaseCountdown(9),
    cell_at_urgent: m.leaseCountdown(m.COUNTDOWN_URGENT_S),
    cell_outside_urgent: m.leaseCountdown(m.COUNTDOWN_URGENT_S + 1),
    cell_unknown: m.leaseCountdown(null),
    status_empty: m.leasesStatus(0, false, true),
    status_stale: m.leasesStatus(2, true, true),
    status_cold: m.leasesStatus(0, true, false),
    status_quiet: m.leasesStatus(2, false, true),
    status_before_first_load: m.leasesStatus(0, false, false),
  },
  // Folding sibling hosts. The rows are the shape `/api/egress/leases` serves, trimmed
  // to the fields the grouping reads.
  group: {
    threshold: m.LEASE_GROUP_MIN,
    domain_plain: m.leaseDomain("cdn.example.com"),
    domain_deep: m.leaseDomain("a.b.c.example.com"),
    domain_apex: m.leaseDomain("example.com"),
    domain_single_label: m.leaseDomain("localhost"),
    domain_case: m.leaseDomain("CDN.Example.COM"),
    // An address has no domain to group under.
    domain_ipv4: m.leaseDomain("10.1.2.3"),
    domain_ipv6: m.leaseDomain("2001:db8::1"),
    // The public-suffix limitation, asserted so it is a KNOWN answer rather than a
    // surprise. Harmless here — it can only put two rows under one heading.
    domain_public_suffix: m.leaseDomain("shop.example.co.uk"),
    // Four siblings on one class fold into one group.
    siblings: (() => {
      const g = m.groupLeases([
        { id: 1, host: "cdn.example.com", client_class: "sandbox", expires_at: 300 },
        { id: 2, host: "api.example.com", client_class: "sandbox", expires_at: 200 },
        { id: 3, host: "www.example.com", client_class: "sandbox", expires_at: 400 },
      ]);
      return { count: g.length, grouped: g[0].grouped, members: g[0].count,
               domain: g[0].domain, soonest: g[0].soonest,
               order: g[0].leases.map(r => r.id), key: g[0].key };
    })(),
    // One lease is NOT a group of one — that would make every single lease cost a
    // click to read, which is worse than the clutter grouping exists to fix.
    lone: (() => {
      const g = m.groupLeases(
        [{ id: 1, host: "solo.example.com", client_class: "sandbox",
           expires_at: 100 }]);
      return { count: g.length, grouped: g[0].grouped, members: g[0].count };
    })(),
    // Two client populations under one domain are TWO groups. Folding them together
    // would read as one grant covering both tenants.
    split_by_class: (() => {
      const g = m.groupLeases([
        { id: 1, host: "api.example.com", client_class: "sandbox", expires_at: 300 },
        { id: 2, host: "cdn.example.com", client_class: "sandbox", expires_at: 300 },
        { id: 3, host: "api.example.com", client_class: "mcp", expires_at: 200 },
        { id: 4, host: "cdn.example.com", client_class: "mcp", expires_at: 250 },
      ]);
      return { count: g.length,
               keys: g.map(x => x.key),
               classes: g.map(x => x.clientClass) };
    })(),
    // Groups sort by the SOONEST expiry in each, which is the next thing about a group
    // that will actually change.
    order: (() => {
      const g = m.groupLeases([
        { id: 1, host: "a.later.com", client_class: "s", expires_at: 900 },
        { id: 2, host: "b.later.com", client_class: "s", expires_at: 950 },
        { id: 3, host: "a.sooner.com", client_class: "s", expires_at: 60 },
        { id: 4, host: "b.sooner.com", client_class: "s", expires_at: 70 },
      ]);
      return g.map(x => x.domain);
    })(),
    empty: m.groupLeases([]),
    absent: m.groupLeases(undefined),
  },
  // Provenance in a table cell. The long input is a REAL `_actor` string, copied from
  // a live lease — which is how the width problem was found.
  actor: {
    full: m.shortActor(
      'peer=172.31.0.10 via-ui=172.18.0.1 origin=http://localhost:28090 ' +
      'ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
      '(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"'),
    // A direct host-local caller: peer only, nothing asserted.
    peer_only: m.shortActor("peer=172.31.0.9"),
    // No headers at all, so `_actor` cannot even name the socket.
    unknown_peer: m.shortActor("peer=?"),
    // An unrecognized shape falls back whole rather than emptying the cell.
    unrecognized: m.shortActor("actor unrecorded"),
    absent: m.shortActor(undefined),
    blank: m.shortActor("   "),
    // Forged labels, as `_actor` writes them now, `origin` and `ua` quoted and escaped:
    // relayed, and direct with nothing asserted.
    quoted: m.shortActor(
      'peer=172.25.0.2 via-ui=172.18.0.1 origin="http://x via-ui=10.9.9.9" ' +
      'ua="curl\\" via-ui=10.9.9.8 \\\\"'),
    quoted_direct: m.shortActor(
      'peer=172.25.0.2 origin="http://x via-ui=10.9.9.9" ua="curl"'),
    // Forged labels, as `_actor` wrote them before it quoted `origin` and escaped
    // `ua`: the self-reported fields come after the trusted ones, and any caller can
    // type a label into them. Stored rows keep this shape.
    forged_in_ua: m.shortActor(
      'peer=172.25.0.2 via-ui=172.18.0.1 origin=http://localhost:28090 ' +
      'ua="curl via-ui=10.9.9.9"'),
    forged_in_origin: m.shortActor(
      'peer=172.25.0.2 via-ui=172.18.0.1 origin=http://x via-ui=10.9.9.9 ' +
      'peer=10.9.9.8 ua="curl/8.5.0"'),
    // A direct caller: nothing asserted, so whatever follows `peer` is self-reported.
    forged_direct: m.shortActor(
      'peer=172.25.0.2 origin=http://x via-ui=10.9.9.9 ua="curl via-ui=10.9.9.8"'),
    // A UA that closes its own quote to look like a field of its own.
    forged_closing_quote: m.shortActor(
      'peer=172.25.0.2 via-ui=172.18.0.1 ua="curl" via-ui=10.9.9.9"'),
    // A header a host process set, holding a space: `_actor` writes it as it came, and
    // only its first token is the asserted field.
    repeated_via_ui: m.shortActor("peer=a via-ui=b via-ui=c origin=x"),
    // The fields, but not leading: no `_actor` string starts this way, so it shows
    // whole rather than having labels picked out of it.
    not_leading: m.shortActor("unrecorded peer=10.9.9.9 via-ui=10.9.9.8"),
  },
  // Each read's checks, in the order they are made: true is overtaken.
  answer_order: (() => {
    const reads = (n, order = m.answerOrder()) => Array.from({ length: n }, () => order());
    const asked = (() => { const [a, b, c] = reads(3); return [a(), b(), c()]; })();
    const late = (() => { const [a, b, c] = reads(3); return [b(), a(), c()]; })();
    const repeated = (() => { const [a, b] = reads(2); return [b(), b(), a(), a()]; })();
    const after = (() => {
      const order = m.answerOrder();
      const [a] = reads(1, order);
      const first = a();
      const [b, c] = reads(2, order);
      return [first, c(), b()];
    })();
    const tables = (() => {
      const [a] = reads(1);
      const [, y] = reads(2);
      return [y(), a()];
    })();
    return { asked, late, repeated, after, tables };
  })(),
}));
"""


@functools.cache
def _probe() -> dict:
    if not _NODE:
        raise AssertionError(
            "node is not installed and DOCKADE_REQUIRE_TOOLS is set — refusing to "
            "report success for the control-plane-ui JS tests, which are the only unit "
            "coverage those modules get. Install node, or drop strict mode to skip them "
            "knowingly.")
    # _NODE comes from shutil.which (absolute path, no shell), and both arguments
    # are repo paths — no untrusted input reaches the command line.
    # TZ is PINNED, and not to UTC. The formatters render LOCAL time, so a UTC
    # runner would let a UTC-vs-local mix-up pass unnoticed; a zone two hours off
    # makes that mistake a failing assertion. The offset also has to be one whose
    # local date differs from the UTC date for the sample instants below.
    proc = subprocess.run(  # noqa: S603 (absolute path, fixed args — see above)
        [_NODE, "--input-type=module", "-e", _PROBE],
        env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
             "TZ": "Europe/Stockholm"},
        capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise AssertionError(
            "importing the control-plane-ui modules under node failed. Each must be "
            "importable with NO side effects — everything that touches the DOM runs "
            "from start(), which only a browser calls. node said:\n"
            + proc.stderr)
    return json.loads(proc.stdout)


# `resultFacts` alone, under a locale the caller names: the main probe's other counts
# (the pager's `4,301`) follow the process locale on purpose, so this runs apart.
_FACTS_LOCALE_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/audit.js`).href);
console.log(JSON.stringify({
  control: (1234567).toLocaleString(),
  facts: m.resultFacts({ result_bytes: 1234567 }),
}));
"""


def _facts_under_locale(locale: str) -> dict:
    # Only called from PageScriptTests, which already skips (or, strict, fails)
    # without node.
    proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
        [_NODE, "--input-type=module", "-e", _FACTS_LOCALE_PROBE],
        # LC_ALL, not LANG: it overrides every other locale variable.
        env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()), "LC_ALL": locale},
        capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"node could not run the audit.js probe:\n{proc.stderr}")
    return json.loads(proc.stdout)


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class PageScriptTests(unittest.TestCase):
    """The pure decision helpers across the control-plane-ui modules."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_every_helper_is_exported(self):
        # Guards the export blocks: dropping a name there silently disables its tests,
        # and a name exported twice would hide one of the two from them.
        self.assertEqual(self.probe["missing"], [])
        self.assertEqual(self.probe["duplicated"], [])

    def test_the_bearer_preset_ignores_stale_custom_fields(self):
        # The custom inputs stay in the DOM when the preset changes back, so a form
        # that read them regardless would register a descriptor the operator did not
        # choose — and a descriptor decides which header a credential is sent in.
        srv = self.probe["server"]
        self.assertEqual(srv["bearer"], srv["bearer_with_stale_custom"])
        self.assertEqual(srv["bearer"]["auth_header"], "Authorization")

    def test_the_basic_preset_is_a_header_descriptor_and_ignores_custom_fields(self):
        # No `basic` auth type: the backend stores a header and a template, and the
        # gateway substitutes the token into it without knowing the scheme.
        srv = self.probe["server"]
        self.assertEqual(srv["basic"], {"auth_type": "header",
                                        "auth_header": "Authorization",
                                        "auth_template": "Basic {secret}"})
        self.assertEqual(srv["basic"], srv["basic_with_stale_custom"])

    def test_the_basic_preview_says_the_token_is_stored_encoded(self):
        # The gateway encodes nothing, so a raw `user:password` in the secret file is
        # sent as it is and the server answers 401.
        preview = self.probe["server"]["preview_basic"]
        self.assertTrue(preview["ok"])
        self.assertIn("base64", preview["text"])
        self.assertIn("mcp-jira.json", preview["text"])
        self.assertNotIn("base64", self.probe["server"]["preview_bearer"])
        # The scheme name is case-insensitive, so a custom spelling is the same Basic.
        self.assertIn("base64", self.probe["server"]["preview_basic_custom"])

    def test_a_none_descriptor_carries_no_header_fields(self):
        # `policy._auth_descriptor_error` refuses a 'none' descriptor carrying header
        # fields — "configuration that says two things at once" — so the form must not
        # build one. Asserted here because the backend's refusal would surface as a 400
        # the operator has to decode.
        self.assertEqual(self.probe["server"]["none"],
                         {"auth_type": "none", "auth_header": None,
                          "auth_template": None})

    def test_a_custom_descriptor_is_trimmed(self):
        # A trailing space in a header NAME is not a header the server will match, and
        # it is invisible in the field it was typed into.
        self.assertEqual(self.probe["server"]["custom"],
                         {"auth_type": "header", "auth_header": "X-Api-Key",
                          "auth_template": "{secret}"})

    #: The probe's `_row`, and a row with neither auth nor endpoint, as an edit says it
    #: saw them.
    _EXPECTED: ClassVar[dict] = {
        "expected_enabled": False, "expected_auth_type": "header",
        "expected_auth_header": "Authorization",
        "expected_auth_template": "Bearer {secret}",
        "expected_port": 3000, "expected_path": "/v1/mcp"}
    _EXPECTED_BARE: ClassVar[dict] = {
        "expected_enabled": True, "expected_auth_type": "none",
        "expected_auth_header": None, "expected_auth_template": None,
        "expected_port": None, "expected_path": None}

    def test_the_expectation_is_the_row_as_served(self):
        srv = self.probe["server"]
        self.assertEqual(srv["expected"], self._EXPECTED)
        self.assertEqual(srv["expected_bare"], self._EXPECTED_BARE)

    def test_an_edit_echoes_the_descriptor_back(self):
        # THE trap in this endpoint. `ServerEditRequest` takes the TARGET state and
        # defaults `auth_type` to "none", so a body carrying only `enabled` does not
        # mean "leave auth alone" — it means "set it to none". Toggling a server off
        # and on would strip its credential descriptor, and the resulting 401 reads
        # like an expired token rather than like a UI bug.
        srv = self.probe["server"]
        for key, enabled in (("edit_enable", True), ("edit_disable", False)):
            with self.subTest(body=key):
                self.assertEqual(srv[key], {"enabled": enabled,
                                            "auth_type": "header",
                                            "auth_header": "Authorization",
                                            "auth_template": "Bearer {secret}",
                                            "port": 3000, "path": "/v1/mcp",
                                            **self._EXPECTED})

    def test_an_edit_on_a_server_with_no_descriptor_sends_none(self):
        # The other direction: absent auth must produce a well-formed 'none', not
        # undefined fields that serialize out of the body entirely.
        self.assertEqual(self.probe["server"]["edit_no_auth"],
                         {"enabled": False, "auth_type": "none",
                          "auth_header": None, "auth_template": None,
                          "port": None, "path": None, **self._EXPECTED_BARE})

    def test_the_preview_refuses_a_name_that_is_not_a_dns_label(self):
        # The name becomes a path segment at the relay and a hostname at the gateway.
        # The backend validates too — this only keeps the form from offering a
        # registration that cannot succeed.
        srv = self.probe["server"]
        self.assertFalse(srv["preview_upper"]["ok"])
        self.assertFalse(srv["preview_traversal"]["ok"])
        self.assertTrue(srv["preview_single"], "a one-character label is legal")
        # Empty is not an error, it is nothing typed yet: no text at all.
        self.assertEqual(srv["preview_blank"], {"ok": False, "text": ""})

    def test_the_preview_names_the_secret_file_it_will_make_load_bearing(self):
        # Derived from the server name with no prefix added (#40). Showing the actual
        # filename is what lets an operator put the token in the right place first
        # time; describing it in prose is what got the path wrong for three files.
        self.assertIn("mcp-github.json", self.probe["server"]["preview_bearer"])
        self.assertNotIn("mcp-mcp-github.json", self.probe["server"]["preview_bearer"])

    def test_the_preview_says_registering_does_not_run_anything(self):
        # Registering is not enabling and enabling is not permitting. The page has to
        # say so, because "register" reads like "turn on" everywhere else.
        self.assertIn("disabled", self.probe["server"]["preview_none"])

    def test_the_endpoint_fields_become_what_the_api_takes(self):
        srv = self.probe["server"]
        self.assertEqual(srv["endpoint"], {"port": 3000, "path": "/v1/mcp"})
        # Null, not a default: the backend refuses it rather than dialling 8082.
        self.assertEqual(srv["endpoint_bad_ports"], [None] * 7)

    def test_the_preview_names_the_url_the_gateway_will_dial(self):
        srv = self.probe["server"]
        self.assertTrue(srv["preview_endpoint"]["ok"])
        self.assertIn("http://mcp-x:3000/v1/mcp", srv["preview_endpoint"]["text"])
        self.assertFalse(srv["preview_bad_port"]["ok"])
        self.assertFalse(srv["preview_bad_path"]["ok"])

    def test_a_stored_descriptor_opens_on_the_preset_that_made_it(self):
        # Otherwise every bearer server opens as "custom", and saving it unchanged
        # would look like an edit to the operator, if not to the backend.
        srv = self.probe["server"]
        self.assertEqual(srv["presets"], ["none", "header", "basic"])
        self.assertEqual(srv["preset_custom"], {"kind": "custom", "header": "X-Api-Key",
                                                "template": "{secret}"})
        self.assertEqual(srv["preset_missing"], "none")

    def test_the_edit_preview_states_only_what_moves(self):
        srv = self.probe["server"]
        self.assertEqual((srv["edit_same"]["ok"], srv["edit_same"]["unchanged"]),
                         (False, True))
        endpoint = srv["edit_endpoint"]
        self.assertTrue(endpoint["ok"])
        self.assertIn("http://mcp-github:3000/v1/mcp → http://mcp-github:8082/mcp",
                      endpoint["text"])
        self.assertNotIn("auth", endpoint["text"])
        auth = srv["edit_auth"]
        self.assertIn("Bearer {secret} → Authorization: Basic {secret}", auth["text"])
        self.assertIn("base64", auth["text"])
        self.assertNotIn("endpoint", auth["text"])

    def test_a_path_alone_is_a_change(self):
        # The port is unchanged here, so a comparison that read only the port would
        # call this "nothing to save".
        preview = self.probe["server"]["edit_path_only"]
        self.assertTrue(preview["ok"])
        self.assertIn("http://mcp-github:3000/v1/mcp → http://mcp-github:3000/nope",
                      preview["text"])

    def test_the_basic_note_comes_only_with_an_auth_change(self):
        # Moving a Basic server's port changes nothing about its token.
        preview = self.probe["server"]["edit_basic_endpoint_only"]
        self.assertTrue(preview["ok"])
        self.assertNotIn("base64", preview["text"])

    def test_the_edit_preview_names_the_token_file_when_one_starts_being_read(self):
        self.assertIn("mcp-github.json", self.probe["server"]["edit_to_header"]["text"])
        self.assertNotIn("mcp-github.json", self.probe["server"]["edit_auth"]["text"])

    def test_the_edit_preview_says_when_an_enabled_server_moves(self):
        srv = self.probe["server"]
        self.assertIn("next roster poll", srv["edit_enabled"]["text"])
        self.assertIn("stays disabled", srv["edit_endpoint"]["text"])

    def test_the_edit_preview_refuses_what_cannot_be_saved(self):
        srv = self.probe["server"]
        for key in ("edit_gone", "edit_bad_port", "edit_half_custom"):
            with self.subTest(key=key):
                self.assertFalse(srv[key]["ok"])
        self.assertIn("revoked", srv["edit_gone"]["text"])

    def test_saving_an_edit_keeps_the_server_enabled_or_disabled(self):
        # The form does not show the switch, so it must not move it.
        srv = self.probe["server"]
        self.assertEqual(srv["save_disabled"],
                         {"enabled": False, "auth_type": "none", "auth_header": None,
                          "auth_template": None, "port": 3000, "path": "/v1/mcp",
                          **self._EXPECTED})
        self.assertTrue(srv["save_enabled"])

    def test_a_half_filled_custom_descriptor_is_not_ok(self):
        # A `header` descriptor with no template builds a header with no credential,
        # and the upstream answer is a 401 — indistinguishable from an expired token.
        self.assertFalse(self.probe["server"]["preview_half_custom"]["ok"])

    # ── tool policy: the join, and the previews written from it ──────────────

    def test_the_picker_separates_the_undecided_tools_from_the_ruled_ones(self):
        # The whole point of the join. A tool a server exposes with no rule is denied
        # AND is the one needing a human, so it cannot be mixed into one alphabetical
        # list with the tools already decided.
        github = self.probe["toolpolicy"]["github"]
        self.assertEqual([t["tool"] for t in github["unruled"]], ["issue_write"])
        self.assertEqual([t["tool"] for t in github["ruled"]], ["issue_read"])
        self.assertEqual(github["ruled"][0]["action"], "allow")
        # `readOnlyHint` is the server's own claim, carried because it is the one
        # annotation a human choosing rules actually reads.
        self.assertTrue(github["ruled"][0]["readOnly"])
        self.assertFalse(github["unruled"][0]["readOnly"])

    def test_the_join_is_scoped_to_one_server(self):
        # `issue_read` is ruled on mcp-quiet too. A join that filtered only by tool
        # name would report mcp-github's copy as decided by another server's rule.
        quiet = self.probe["toolpolicy"]["quiet"]
        self.assertEqual(quiet["unruled"], [])
        self.assertEqual(quiet["ruled"], [])
        # And the rule that names a tool the server does not offer is reported as
        # absent rather than silently dropped.
        self.assertEqual(quiet["absent"], ["issue_read"])

    def test_a_rule_for_a_tool_the_server_does_not_offer_is_named(self):
        # The gateway's `ruled_but_absent`, seen from the operator's end: such a rule
        # decides nothing while reading in the table exactly like policy in force.
        github = self.probe["toolpolicy"]["github"]
        self.assertEqual(github["absent"], ["ghost"])
        self.assertIn("ghost", github["note"])
        self.assertIn("1 rule below names a tool mcp-quiet did not offer: issue_read.",
                      self.probe["toolpolicy"]["quiet"]["note"])

    def test_a_ruled_tool_missing_from_a_cut_list_is_not_called_absent(self):
        # mcp-github left a tool out of its list, and it may be the ruled one: an
        # operator told the server did not offer it could revoke a working rule.
        note = self.probe["toolpolicy"]["github"]["note"]
        self.assertIn("1 rule below names a tool that is not in this list, which is "
                      "incomplete, so whether mcp-github offers it is unknown: ghost.",
                      note)
        self.assertNotIn("did not offer", note)

    def test_the_note_does_not_call_a_tool_denied_before_the_rules_load(self):
        tp = self.probe["toolpolicy"]
        self.assertIn("The tool rules have not loaded, so which of the tools mcp-github "
                      "exposes have a rule is unknown.", tp["unloaded"])
        self.assertNotIn("denied", tp["unloaded"])
        self.assertIn("2 of the 2 tools mcp-github exposes have no rule, so they are "
                      "denied.", tp["no_rules"])
        # True whatever the rules say, so it stands.
        self.assertEqual(tp["unloaded_quiet"], "mcp-quiet answered, and offers no tools.")

    def test_the_preview_says_a_rule_may_exist_before_the_rules_load(self):
        for action, got in self.probe["toolpolicy"]["previews"].items():
            with self.subTest(action=action):
                plain = got["no_rules"]
                self.assertNotIn("unknown", plain["text"])
                self.assertIn("issue_write on mcp-github", plain["text"])
                # Only the text differs: the button and the warning do not.
                self.assertEqual(got["unloaded"], {**plain, "text": (
                    "The tool rules have not loaded, so whether issue_write on "
                    "mcp-github already has a rule is unknown. If it has one, nothing "
                    f"added here replaces it. If it has none: {plain['text']}")})

    def test_never_enumerated_is_not_the_same_as_exposing_nothing(self):
        """Two empty tool lists that mean opposite things. `inventory.py` takes
        deliberate trouble to keep them apart — a server the gateway could not ask
        keeps its last known surface and says `enumerated: false` — and a picker that
        collapsed them would tell an operator a server offers no tools at the exact
        moment the real answer is that its credential is missing."""
        tp = self.probe["toolpolicy"]
        self.assertFalse(tp["cold"]["enumerated"])
        self.assertTrue(tp["quiet"]["enumerated"])
        self.assertIn("never been enumerated", tp["cold"]["note"])
        self.assertNotIn("never been enumerated", tp["quiet"]["note"])
        self.assertIn("offers no tools", tp["quiet"]["note"])
        # The gateway's own word for why, carried verbatim — this is the state that
        # otherwise reaches the operator as an empty list with no explanation.
        self.assertIn("secret missing", tp["cold"]["note"])

    def test_nothing_is_called_absent_before_the_server_has_been_asked(self):
        # Every rule would look absent against a server nobody could enumerate, which
        # would turn one credential problem into a list of apparently broken rules.
        self.assertEqual(self.probe["toolpolicy"]["absent_while_cold"], [])

    def test_a_server_the_gateway_has_not_reported_on_says_so(self):
        # Distinct again from both empty cases: there is no entry at all, which on a
        # freshly restarted control plane is the ordinary state for a few seconds.
        tp = self.probe["toolpolicy"]
        self.assertFalse(tp["unreported"]["known"])
        self.assertIn("not reported", tp["unreported"]["note"])
        self.assertIn("Pick a server", tp["none_picked"]["note"])

    def test_the_names_it_could_not_store_are_counted_not_dropped_silently(self):
        # The gateway's push and `inventory._clean_tools` leave out a name outside
        # `policy._TOOL_RE` and tools past the per-server limit. Showing fewer tools
        # than the server has, without saying so, is what that count prevents.
        one = self.probe["toolpolicy"]["github"]["note"]
        many = self.probe["toolpolicy"]["many_omitted"]["note"]
        self.assertIn(
            "1 tool was not listed (the name could not be written as a rule, "
            "or the server listed more than the limit).", one)
        self.assertIn(
            "3 tools were not listed (the name could not be written as a rule, "
            "or the server listed more than the limit).", many)
        self.assertNotIn("256", one)
        self.assertNotIn("256", many)
        self.assertNotIn("not listed", self.probe["toolpolicy"]["quiet"]["note"])

    def test_only_allow_is_flagged_as_the_loosening_direction(self):
        # `ask` and `deny` both leave a call unable to proceed on its own, so neither
        # grants anything the missing rule did not already withhold. `allow` is a
        # standing grant with no hold behind it — the one worth a warning.
        tp = self.probe["toolpolicy"]
        self.assertTrue(tp["create_allow"]["danger"])
        self.assertFalse(tp["create_ask"]["danger"])
        self.assertFalse(tp["create_deny"]["danger"])
        self.assertTrue(all(tp[k]["ok"] for k in
                            ("create_allow", "create_ask", "create_deny")))

    def test_an_unknown_action_previews_as_the_safest_one(self):
        # The same default createPreview takes: a preview showing `deny` where `allow`
        # was meant is caught by the operator; the reverse is what this step prevents.
        tp = self.probe["toolpolicy"]
        self.assertEqual(tp["create_bogus_action"]["action"], "deny")
        self.assertFalse(tp["create_bogus_action"]["danger"])
        self.assertEqual(tp["edit_bogus_action"]["action"], "deny")

    def test_an_existing_rule_is_not_replaced_by_adding_another(self):
        # The backend answers 409 and says nothing here replaces a rule; the preview
        # mirrors it because the fix — revoke or move that row — is on screen already.
        tp = self.probe["toolpolicy"]
        self.assertFalse(tp["create_conflict"]["ok"])
        self.assertTrue(tp["create_conflict"]["conflict"])
        self.assertEqual(tp["create_conflict"]["existing"], "allow")
        # An identical rule is a 200 that writes nothing, which is easy to misread as
        # a write — so it is refused here rather than sent.
        self.assertFalse(tp["create_redundant"]["ok"])
        self.assertTrue(tp["create_redundant"]["redundant"])

    def test_the_order_the_load_is_answered_in_does_not_pick_the_tool(self):
        # A default drawn before the rules are known looks unruled whatever they say;
        # kept as if chosen, it left the picker on an allowed tool, the add disabled.
        for order, got in self.probe["toolpick"]["orders"].items():
            with self.subTest(servers_inventory_rules=order):
                self.assertEqual(got, {"server": "mcp-github", "tool": "list_commits",
                                       "origin": "page"})

    def test_a_default_drawn_before_the_rules_is_provisional(self):
        self.assertEqual(self.probe["toolpick"]["before_rules"],
                         {"server": "mcp-github", "tool": "get_me",
                          "origin": "provisional"})
        # Replaced once the rules arrive even when it is still unruled then.
        self.assertEqual(self.probe["toolpick"]["provisional_still_unruled"],
                         {"server": "mcp-github", "tool": "list_commits",
                          "origin": "page"})

    def test_a_standing_notice_never_hides_what_the_button_would_write(self):
        # After an add the picker may move on to another tool, and the add has no
        # confirm because its sentence is on screen before the click: the notice
        # comes first, the sentence for what is selected now always with it.
        s = self.probe["toolpick"]["shown"]
        self.assertEqual(s["added_then_allow"]["text"],
                         "Added: list_commits on mcp-github now asks. " + s["allow_text"])
        self.assertTrue(s["added_then_allow"]["wild"], "an allow is flagged under a notice")
        self.assertEqual(s["refused_then_deny"]["text"],
                         "Not added: unreachable. " + s["deny_text"])
        self.assertTrue(s["refused_then_deny"]["wild"], "a refusal is flagged")
        self.assertEqual(s["no_notice"], {"text": s["deny_text"], "wild": False})
        self.assertEqual(s["notice_alone"],
                         {"text": "Added: list_commits on mcp-github now asks.",
                          "wild": False})

    def test_the_operators_pick_is_kept_while_the_server_offers_it(self):
        tp = self.probe["toolpick"]
        # Through rules and inventory refreshes, and a switch to a server offering it.
        self.assertEqual(tp["operator_kept"],
                         {"server": "mcp-other", "tool": "get_me", "origin": "operator"})
        # A server that does not offer it falls back to its first unruled tool.
        self.assertEqual(tp["operator_not_offered"],
                         {"server": "mcp-other", "tool": "get_me", "origin": "page"})

    def test_a_page_default_stays_put_while_it_is_unruled(self):
        # Neither a new unruled tool ahead of it nor a revoke freeing an earlier one
        # moves the selection under an operator reading its preview.
        tp = self.probe["toolpick"]
        for case in ("page_new_tool_first", "page_revoke"):
            with self.subTest(case=case):
                self.assertEqual(tp[case], {"server": "mcp-github",
                                            "tool": "list_commits", "origin": "page"})

    def test_a_page_default_moves_on_once_a_rule_is_added_for_it(self):
        self.assertEqual(self.probe["toolpick"]["page_added"],
                         {"server": "mcp-github", "tool": "list_issues", "origin": "page"})

    def test_a_page_default_moves_on_a_switch_to_a_server_that_ruled_it(self):
        tp = self.probe["toolpick"]
        # By a change event on the server select, or by its option going.
        for case in ("page_switch_event", "page_switch_option_gone"):
            with self.subTest(case=case):
                self.assertEqual(tp[case], {"server": "mcp-other", "tool": "get_me",
                                            "origin": "page"})

    def test_a_page_default_falls_to_a_ruled_tool_only_with_no_unruled_one_left(self):
        # The qualifier on "never sits on a ruled tool": with every tool ruled, the
        # first ruled one is all there is.
        self.assertEqual(self.probe["toolpick"]["page_added_none_unruled"],
                         {"server": "mcp-github", "tool": "get_me", "origin": "page"})

    def test_nothing_selected_yet_is_not_an_error(self):
        # Reachable without any typing: a server that has reported no tools leaves the
        # picker empty, so the selection is "". Silence is the right answer — an error
        # shown before anything has failed is simply wrong, and the note beside the
        # form is where that state is explained.
        tp = self.probe["toolpolicy"]
        self.assertEqual(tp["create_no_tool"]["text"], "")
        self.assertFalse(tp["create_no_tool"]["ok"])
        # A missing SERVER does say something, because the picker should never be
        # empty unless nothing is registered.
        self.assertIn("Pick the server", tp["create_no_server"]["text"])

    def test_an_edit_describes_the_transition_and_ranks_the_direction(self):
        """Three actions, so "is it an allow?" is not the question — deny → ask is a
        loosening too, and a confirm that flagged only `allow` would wave it through.
        """
        tp = self.probe["toolpolicy"]
        self.assertEqual(tp["rank"], {"deny": 0, "ask": 1, "allow": 2})
        self.assertTrue(tp["edit_promote"]["danger"])
        self.assertTrue(tp["edit_deny_to_ask"]["danger"])
        self.assertFalse(tp["edit_demote"]["danger"])
        # Both ends named, as the audit row names them: "will allow" alone describes a
        # row, not what changes about the world.
        self.assertIn("denies now", tp["edit_promote"]["text"])
        self.assertIn("allow instead", tp["edit_promote"]["text"])

    def test_an_edit_that_changes_nothing_says_so(self):
        tp = self.probe["toolpolicy"]
        self.assertTrue(tp["edit_unchanged"]["unchanged"])
        self.assertFalse(tp["edit_unchanged"]["ok"])
        # The row went away under the button — revoked in another tab. Said out loud
        # rather than left as a click that silently does nothing.
        self.assertFalse(tp["edit_missing"]["ok"])
        self.assertIn("no longer in the table", tp["edit_missing"]["text"])

    def test_revoking_a_tool_rule_is_never_the_dangerous_direction(self):
        """The one place this differs from revoking an EGRESS rule, and the reason
        `toolRevokePreview` is its own function rather than a reworded copy: removing
        an egress block returns a host to being held, and therefore to being approvable
        by someone who never knew it had been refused. Removing a tool rule returns the
        tool to unconfigured, which denies."""
        tp = self.probe["toolpolicy"]
        self.assertFalse(tp["revoke_allow"]["danger"])
        self.assertFalse(tp["revoke_deny"]["danger"])
        self.assertIn("take capability away", tp["revoke_allow"]["text"])
        # Revoking a DENY changes nothing the gateway will do, so the sentence has to
        # be about the record instead: "reviewed and refused" becomes "never looked at",
        # which is the whole reason an explicit deny row is worth writing.
        self.assertIn("denied either way", tp["revoke_deny"]["text"])
        self.assertIn("never looked at", tp["revoke_deny"]["text"])

    def test_the_verbs_are_conjugated(self):
        # "denys" in a confirm dialog is the kind of thing that makes an operator
        # distrust the sentence they are being asked to agree to.
        tp = self.probe["toolpolicy"]
        for key in ("edit_promote", "edit_unchanged", "create_conflict",
                    "create_redundant", "revoke_deny"):
            with self.subTest(preview=key):
                self.assertNotIn("denys", tp[key]["text"])

    def test_an_empty_tool_policy_says_everything_is_denied(self):
        """Not the egress wording with a noun swapped: an empty egress policy holds
        every request for a human, an empty TOOL policy refuses every call outright.
        One says a queue is coming, the other says nothing will ever arrive."""
        tp = self.probe["toolpolicy"]
        self.assertTrue(tp["status_empty"]["show"])
        self.assertIn("denied", tp["status_empty"]["text"])
        self.assertNotIn("held", tp["status_empty"]["text"].split("rather than")[0])
        # Stale outranks empty, and says what is at stake: this table is what the
        # gateway is enforcing.
        self.assertEqual(tp["status_stale"]["level"], "warn")
        self.assertEqual(tp["status_cold"]["level"], "warn")
        # Rows and no failure is the ordinary state, and says nothing at all.
        self.assertFalse(tp["status_quiet"]["show"])

    def test_the_tool_rules_table_shows_the_picked_servers_rules(self):
        """The table follows the form's server select: that server's rows in the API's
        order, none for a server with none or for no server, and a count that adds
        "of M" whenever the rows are not every rule loaded."""
        shown = self.probe["toolrulesshown"]
        expected = {
            "acme": {"ids": [7, 3], "total": 3, "label": "· 2 rules of 3"},
            "widgets": {"ids": [5], "total": 3, "label": "· 1 rule of 3"},
            "unknown": {"ids": [], "total": 3, "label": "· 0 rules of 3"},
            "no_server": {"ids": [], "total": 3, "label": "· 0 rules of 3"},
            "only_server": {"ids": [7, 3], "total": 2, "label": "· 2 rules"},
            "one_only": {"ids": [5], "total": 1, "label": "· 1 rule"},
            "none_loaded": {"ids": [], "total": 0, "label": "· none"},
            "not_loaded": {"ids": [], "total": 0, "label": ""},
        }
        for key, want in expected.items():
            with self.subTest(case=key):
                self.assertEqual(shown[key], want)

    def test_an_empty_filtered_table_says_which_empty_it_is(self):
        """One server's table empty is not an empty tool policy, and no server to pick
        is neither: each has its own sentence, and a failure outranks all of them."""
        shown = self.probe["toolrulesshown"]
        tp = self.probe["toolpolicy"]
        self.assertEqual(shown["status_elsewhere"], {
            "show": True, "level": "none",
            "text": "No tool rules for mcp-gone, so every call to its tools is denied. "
                    "Other servers have rules: pick one above to see them."})
        self.assertEqual(shown["status_nowhere"], tp["status_empty"])
        self.assertEqual(shown["status_waiting"], {
            "show": True, "level": "none",
            "text": "3 tool rules loaded, shown here once a server can be picked "
                    "above."})
        self.assertEqual(shown["status_waiting_one"]["text"],
                         "1 tool rule loaded, shown here once a server can be picked "
                         "above.")
        # Failed reads as failed whether or not the filter hides every row.
        self.assertEqual(shown["status_stale_hidden"], tp["status_stale"])
        self.assertEqual(shown["status_cold_hidden"], tp["status_cold"])
        # Before the first load nothing is claimed; with rows, nothing is said.
        quiet = {"show": False, "level": "none", "text": ""}
        self.assertEqual(shown["status_unloaded"], quiet)
        self.assertEqual(shown["status_shown"], quiet)

    def test_the_lamp_treats_being_blind_as_worse_than_being_busy(self):
        lamp = self.probe["lamp"]
        # Red for a dead feed, even with approvals waiting: an unseen hold
        # default-denies when CONTROL_HOLD_TIMEOUT elapses, so a stale amber (let
        # alone green) would understate it.
        self.assertEqual(lamp["down_idle"], "red")
        self.assertEqual(lamp["down_busy"], "red")
        self.assertEqual(lamp["up_busy"], "amber")
        self.assertEqual(lamp["up_idle"], "green")

    def test_favicon_uri_lights_only_the_active_lamp(self):
        fav = self.probe["favicon"]
        dim = fav["lamp_dim"]
        self.assertLess(dim, 1)
        prefix = "data:image/svg+xml,"
        for state in ("red", "amber", "green"):
            uri = fav[state]
            self.assertTrue(uri.startswith(prefix))
            # A raw '#' starts a URL fragment and truncates the SVG.
            self.assertNotIn("#", uri)
            svg = urllib.parse.unquote(uri[len(prefix):])
            circles = re.findall(r"<circle\b[^>]*>", svg)
            self.assertEqual(len(circles), len(fav["lamps"]))
            for circle, (name, _cy, colour) in zip(circles, fav["lamps"], strict=True):
                self.assertIn(f'fill="{colour}"', circle)
                expected = "1" if name == state else str(dim)
                self.assertIn(f'fill-opacity="{expected}"', circle)

    def test_backoff_doubles_from_one_second_and_caps(self):
        limits = self.probe["limits"]
        self.assertEqual(self.probe["backoff"][:6],
                         [1000, 2000, 4000, 8000, 16000, 30000])
        self.assertEqual(self.probe["backoff"][-1], limits["max"])
        self.assertEqual(self.probe["backoff"][0], limits["min"])

    def test_backoff_is_monotonic_and_never_zero(self):
        # A zero or shrinking delay would turn a permanently-closed stream into a
        # reconnect loop against a backend that is already struggling.
        delays = self.probe["backoff"]
        self.assertEqual(delays, sorted(delays))
        self.assertTrue(all(d >= self.probe["limits"]["min"] for d in delays))
        # A negative attempt counter must clamp, not produce a sub-millisecond retry.
        self.assertEqual(self.probe["backoff_negative"], self.probe["limits"]["min"])

    def test_a_surviving_approval_is_not_re_added(self):
        # THE property behind keyed rendering: an unchanged push must be a no-op, so a
        # card is never re-created underneath the operator. The old code assigned the
        # whole list to innerHTML on every push (up to 1/s), which discarded in-flight
        # button state and let a removal shift the row of egress-granting buttons
        # upwards between the eye and the click.
        self.assertEqual(self.probe["diff"]["unchanged"], {"add": [], "gone": []})

    def test_new_approvals_are_reported_as_additions(self):
        self.assertEqual(self.probe["diff"]["fresh"]["gone"], [])
        self.assertEqual([a["id"] for a in self.probe["diff"]["fresh"]["add"]],
                         ["a", "b"])

    def test_a_removal_from_the_middle_touches_only_that_card(self):
        diff = self.probe["diff"]["gone_from_middle"]
        self.assertEqual(diff["add"], [])
        self.assertEqual(diff["gone"], ["b"])

    def test_additions_and_removals_are_reported_independently(self):
        diff = self.probe["diff"]["added_and_gone"]
        self.assertEqual([a["id"] for a in diff["add"]], ["c"])
        self.assertEqual(diff["gone"], ["a"])

    def test_all_card_kinds_are_rendered(self):
        # The queue is ONE list over four builders (egress, repo, tool, push), and
        # the page draws all four. If this ever drops a kind the backend can raise, that
        # surface's decisions are held by governance and invisible to the human — which
        # is the failure the single merged stream exists to prevent, arriving by the
        # other door.
        self.assertEqual(self.probe["kinds"]["all"], ["a", "b", "c", "d"])
        self.assertEqual(sorted(self.probe["kinds"]["known"]),
                         ["egress", "push", "repo", "tool"])

    def test_an_unknown_card_kind_is_dropped_rather_than_drawn(self):
        # A backend one step ahead of the page — in this repo, a container rebuilt
        # while a tab stayed open. Filtered once at the payload, so the count, the
        # announcement and the cards all read the same list: showing fewer cards than
        # exist is survivable, while claiming a number the list does not match is what
        # makes an operator believe they have cleared a queue they have not.
        self.assertEqual(self.probe["kinds"]["unknown_dropped"], ["a"])

    def test_a_card_with_no_kind_is_still_drawn(self):
        # The shape every payload had before the tool surface existed. Dropping it
        # would blank the queue of a page cached across that upgrade.
        self.assertEqual(self.probe["kinds"]["legacy_kept"], ["a"])
        self.assertEqual(self.probe["kinds"]["empty"], [])
        self.assertEqual(self.probe["kinds"]["absent"], [])

    def test_the_summary_counts_the_payload_whatever_its_size(self):
        # The card starts open at any size (see the source check in
        # PayloadHazardTests); the count is what says how much there is to scroll.
        tool = self.probe["tool"]
        self.assertEqual(tool["short"]["bytes"], 7)
        self.assertIs(tool["short"]["indented"], True)
        self.assertEqual(tool["long"]["bytes"], 5000)
        self.assertIs(tool["long"]["indented"], True)
        self.assertIn("5000 bytes", tool["long"]["summary"])

    def test_a_missing_payload_is_zero_bytes_rather_than_a_crash(self):
        # A card that threw while building would take the whole queue's render with
        # it, which is a governance outage caused by one malformed row.
        self.assertEqual(self.probe["tool"]["missing"]["bytes"], 0)
        self.assertIs(self.probe["tool"]["missing"]["indented"], True)

    def test_a_tool_countdown_reads_its_own_deadline(self):
        # Absolute and per-card, so it counts down before /api/config has answered and
        # does not need the page to know what CONTROL_TOOL_HOLD_TIMEOUT is set to.
        tool = self.probe["tool"]
        self.assertEqual(tool["remaining_mid"], 600)
        self.assertEqual(tool["remaining_past"], 0)     # clamped, never negative
        self.assertIsNone(tool["remaining_unknown"])

    def test_an_allowed_tool_ask_does_not_claim_the_call_ran(self):
        # The gateway executes on RESUMPTION, when the agent comes back and claims the
        # approval. A message reading like a completed action would misreport the one
        # property that keeps an approved side effect from happening with nobody left
        # to receive it.
        tool = self.probe["tool"]
        self.assertIn("returns", tool["allowed"]["text"])
        self.assertEqual(tool["allowed"]["tone"], "ok")
        # What the backend PINNED, and whether it was new.
        self.assertIn("pinned for good on owner, repo (pin 3)", tool["pinned"]["text"])
        self.assertIn("already pinned for good on repo", tool["already_pinned"]["text"])
        self.assertNotIn("until", tool["pinned"]["text"])
        self.assertNotIn("pinned", tool["allowed"]["text"])
        self.assertIn("not run", tool["denied"]["text"])
        self.assertEqual(tool["nothing"]["tone"], "bad")   # unknown fails to denied

    def test_a_timed_pin_says_until_when_as_stored(self):
        # The deadline the backend returned, with its date: four hours from the
        # evening is tomorrow.
        tool = self.probe["tool"]
        self.assertIn("pinned on repo until 2026-08-07 00:30:05 (pin 4)",
                      tool["pinned_timed"]["text"])
        self.assertIn("pin extended on repo until 2026-08-07 00:30:05",
                      tool["renewed"]["text"])
        self.assertIn("pin made permanent on repo (pin 4)",
                      tool["made_permanent"]["text"])
        self.assertIn("already pinned on repo until 2026-08-07 00:30:05 (pin 4)",
                      tool["already_timed"]["text"])

    def test_a_new_tool_ask_is_announced_as_a_tool_and_not_as_a_host(self):
        # The live region is the only place a screen-reader user learns which decision
        # arrived. Before this, a tool ask read out as "an unnamed host": not merely
        # vague but a description of the wrong sort of thing, on the one surface where
        # the subject is what decides whether it needs attention now.
        tool = self.probe["tool"]
        self.assertIn("issue_write on mcp-github", tool["say_tool"])
        self.assertNotIn("host", tool["say_tool"])
        self.assertIn("example.com", tool["say_egress"])
        # A server-less ask still names the tool rather than falling back to a host.
        self.assertEqual(tool["say_tool_nameless"], "an unnamed tool")

    def test_an_emptied_queue_reports_every_card_gone(self):
        # What a backend restart looks like: startup expires every stale 'pending' row.
        self.assertEqual(self.probe["diff"]["emptied"], {"add": [], "gone": ["a"]})
        # And a card still on screen afterwards is not resurrected by the next push.
        self.assertEqual(self.probe["diff"]["lingering"]["add"], [])

    def test_a_stale_card_is_not_swept_while_the_list_is_in_use(self):
        sweep = self.probe["sweep"]
        # The misclick guard: while the pointer or focus is inside the list, removing
        # a card could move a button under it, so the removal waits.
        self.assertFalse(sweep["busy_fresh"])
        self.assertFalse(sweep["busy_just_under"])
        # Idle: remove immediately, nothing can shift under anyone.
        self.assertTrue(sweep["idle_fresh"])
        # But a parked cursor must not freeze the list forever.
        self.assertTrue(sweep["busy_at_cap"])


    def test_the_countdown_measures_the_hold_window(self):
        rem = self.probe["remaining"]
        self.assertEqual(rem["at_start"], 120)
        self.assertEqual(rem["halfway"], 60)
        self.assertEqual(rem["at_deadline"], 0)

    def test_a_skewed_browser_clock_cannot_produce_an_absurd_deadline(self):
        # `ts` is the BACKEND's clock and `now` the browser's. They agree in the
        # intended deployment, and where they don't the countdown should be wrong
        # rather than nonsense — never negative, never longer than the whole window.
        rem = self.probe["remaining"]
        self.assertEqual(rem["past_deadline"], 0)
        self.assertEqual(rem["browser_clock_behind"], 120)

    def test_the_countdown_reads_as_a_deadline_and_a_bar(self):
        cd = self.probe["countdown"]
        self.assertEqual(cd["fresh"]["text"], "expires in 120s")
        self.assertEqual(cd["fresh"]["frac"], 1)
        # Rounded UP, so the text never claims less time than there is.
        self.assertEqual(cd["fractional"]["text"], "expires in 44s")
        self.assertAlmostEqual(cd["fractional"]["frac"], 43.2 / 120)

    def test_the_last_seconds_are_called_out(self):
        cd = self.probe["countdown"]
        self.assertTrue(cd["at_urgent_boundary"]["urgent"])
        self.assertFalse(cd["just_outside_urgent"]["urgent"])
        self.assertTrue(cd["zero"]["urgent"])

    def test_zero_says_expiring_not_expired_because_the_backend_decides(self):
        # The browser's clock is not authoritative: a click at 0 may still land, and if
        # it doesn't the 409 path reports that. Claiming "expired" here would be the UI
        # asserting an outcome it doesn't know.
        self.assertEqual(self.probe["countdown"]["zero"]["text"], "expiring now")

    def test_an_unusable_window_cannot_divide_by_zero(self):
        self.assertEqual(self.probe["countdown"]["unknown_window"]["frac"], 0)

    def test_the_lease_button_says_how_long_it_grants_for(self):
        lease = self.probe["lease"]
        # Derived from `/api/config`, never written into the markup: a button reading
        # "Allow for 30 min" on a store configured for five is the same class of lie
        # as a countdown that invents its own window.
        self.assertEqual(lease["label_default"], "Allow for 30 min")
        self.assertEqual(lease["label_five"], "Allow for 5 min")
        self.assertEqual(lease["label_hour"], "Allow for 1 h")
        self.assertEqual(lease["label_odd"], "Allow for 90 s")

    def test_the_lease_button_promises_no_number_it_does_not_know(self):
        lease = self.probe["lease"]
        # Before the first /api/config, and for anything unusable. It must not fall
        # back to a DEFAULT number — a wrong duration on a button that grants egress
        # is worse than a vague one, because the operator would have no reason to
        # doubt it.
        for case in ("label_unknown", "label_zero", "label_junk"):
            self.assertEqual(lease[case], "Allow for a while", case)

    def test_a_lease_counts_down_from_its_own_deadline(self):
        lease = self.probe["lease"]
        # The absolute instant comes from the backend, so this works with a stale
        # /api/config and needs no knowledge of the configured duration.
        self.assertEqual(lease["remaining_mid"], 1000)
        # Never negative: the backend serves only live leases, so a past deadline means
        # the clocks disagree rather than that the grant ran over.
        self.assertEqual(lease["remaining_past"], 0)
        self.assertIsNone(lease["remaining_unknown"])

    def test_a_lease_cell_reads_as_a_clock(self):
        lease = self.probe["lease"]
        self.assertEqual(lease["cell_minutes"]["text"], "30m 05s")
        self.assertEqual(lease["cell_hour"]["text"], "1h 00m")
        self.assertEqual(lease["cell_hours"]["text"], "3h 59m")
        self.assertEqual(lease["cell_seconds"]["text"], "9s")
        # A deadline the page cannot compute says so rather than showing "0s", which
        # would read as a grant about to lapse — the one thing an urgency signal must
        # never say when it does not know.
        self.assertEqual(lease["cell_unknown"]["text"], "unknown")
        self.assertFalse(lease["cell_unknown"]["urgent"])

    def test_both_expiring_grants_name_their_duration_in_the_same_words(self):
        self.assertEqual(self.probe["lease"]["words"],
                         ["4 h", "30 min", "90 s", None, None, None])

    def test_a_lease_about_to_lapse_is_flagged_at_the_same_threshold_as_a_hold(self):
        # One threshold, so the same colour means one thing across the page.
        lease = self.probe["lease"]
        self.assertTrue(lease["cell_at_urgent"]["urgent"])
        self.assertFalse(lease["cell_outside_urgent"]["urgent"])

    def test_an_empty_lease_table_is_not_reported_as_a_fault(self):
        lease = self.probe["lease"]
        # No leases is the normal resting state of this table, so the sentence says
        # what that MEANS for the next request rather than that a table is short.
        self.assertTrue(lease["status_empty"]["show"])
        self.assertEqual(lease["status_empty"]["level"], "none")
        self.assertIn("held for approval", lease["status_empty"]["text"])

    def test_a_failed_lease_poll_says_the_table_may_be_wrong(self):
        lease = self.probe["lease"]
        # The rows stay — blanking a table whose subject is what is in force RIGHT NOW
        # would read as "nothing is granted", which is the reassuring reading and the
        # wrong one — so the staleness has to be stated instead.
        self.assertEqual(lease["status_stale"]["level"], "warn")
        self.assertIn("lapsed or been revoked", lease["status_stale"]["text"])
        self.assertIn("unreachable", lease["status_cold"]["text"])

    def test_a_healthy_lease_table_says_nothing(self):
        lease = self.probe["lease"]
        self.assertFalse(lease["status_quiet"]["show"])
        # And before the first response there is nothing to claim in either direction:
        # "none in force" here would be an all-clear the page has not earned.
        self.assertFalse(lease["status_before_first_load"]["show"])

    def test_a_provenance_cell_drops_the_forgeable_fields_and_keeps_the_addresses(self):
        """Found by using it: a live lease's `granted_by` ran to ~180 characters of
        Chrome version string in a middle column, pushing the revoke button off the
        table. `origin` and `ua` go — the two longest fields, and the two the client
        self-reports, so they are evidence to read in the trail rather than an answer
        to "who granted this"."""
        a = self.probe["actor"]
        self.assertEqual(a["full"], "peer=172.31.0.10 via-ui=172.18.0.1")
        self.assertNotIn("Chrome", a["full"])
        self.assertNotIn("origin", a["full"])

    def test_a_provenance_cell_keeps_the_labels_that_carry_the_trust_level(self):
        """Showing a bare address would be shorter and would misrepresent it. `peer` is
        the socket address this process observed and the caller cannot forge it;
        `via-ui` is the relay's ASSERTION about the browser behind it. That difference
        is why `_actor` labels its fields at all, so a cell reading `172.18.0.1` would
        present an assertion as a fact."""
        a = self.probe["actor"]
        self.assertTrue(a["full"].startswith("peer="))
        self.assertIn("via-ui=", a["full"])
        # Nothing asserted: peer alone, still labelled.
        self.assertEqual(a["peer_only"], "peer=172.31.0.9")
        self.assertEqual(a["unknown_peer"], "peer=?")

    def test_an_unrecognized_provenance_string_is_shown_whole(self):
        # A provenance cell that silently emptied itself would be worse than a wide
        # one; the CSS width cap catches whatever length arrives.
        a = self.probe["actor"]
        self.assertEqual(a["unrecognized"], "actor unrecorded")
        # And nothing at all reads as nothing recorded, not as a broken column.
        self.assertEqual(a["absent"], "—")
        self.assertEqual(a["blank"], "—")

    def test_a_provenance_cell_reads_its_fields_by_position_not_by_label(self):
        """`via-ui=` and `peer=` are text any caller can type into its Origin or
        User-Agent, which `_actor` writes after the trusted fields. Picked out by label,
        a forged `via-ui=` showed in the cell as if the relay had asserted it; only the
        leading `peer`, and a `via-ui` straight after it, are the trusted ones."""
        a = self.probe["actor"]
        for case in ("quoted", "forged_in_ua", "forged_in_origin",
                     "forged_closing_quote"):
            with self.subTest(case=case):
                self.assertEqual(a[case], "peer=172.25.0.2 via-ui=172.18.0.1")
                self.assertNotIn("10.9.9.", a[case])
        for case in ("quoted_direct", "forged_direct"):
            with self.subTest(case=case):
                self.assertEqual(a[case], "peer=172.25.0.2")
        self.assertEqual(a["repeated_via_ui"], "peer=a via-ui=b")

    def test_provenance_fields_that_do_not_lead_are_shown_whole_not_picked(self):
        # Every `_actor` string from a request starts with `peer=`, so only this case
        # holds the start anchor: labels later in an unrecognized string are not
        # fields at all.
        a = self.probe["actor"]
        self.assertEqual(a["not_leading"], "unrecorded peer=10.9.9.9 via-ui=10.9.9.8")

    def test_sibling_hosts_fold_under_their_registrable_domain(self):
        g = self.probe["group"]["siblings"]
        self.assertEqual(g["count"], 1)
        self.assertTrue(g["grouped"])
        self.assertEqual(g["members"], 3)
        self.assertEqual(g["domain"], "example.com")
        # The group counts down by its soonest member, not by whichever row the backend
        # happened to return first.
        self.assertEqual(g["soonest"], 200)
        # And within the group, soonest first — so the row about to vanish is the one
        # nearest the summary line that says it is about to vanish.
        self.assertEqual(g["order"], [2, 1, 3])

    def test_a_lone_lease_is_not_a_group_of_one(self):
        # Grouping a single lease would make every one of them cost a click to read,
        # which is worse than the clutter the folding exists to fix.
        g = self.probe["group"]["lone"]
        self.assertEqual(g["count"], 1)
        self.assertFalse(g["grouped"])
        self.assertEqual(g["members"], 1)
        self.assertEqual(self.probe["group"]["threshold"], 2)

    def test_two_client_classes_are_never_folded_together(self):
        """The key is (class, domain), not domain. Two populations under one heading
        would imply they interact — the same mistake `api_rules` avoids by grouping the
        standing rules by class first. A lease for `sandbox` and one for `mcp` are two
        grants to two tenants, and one line for both would read as a single grant
        covering the pair."""
        g = self.probe["group"]["split_by_class"]
        self.assertEqual(g["count"], 2)
        self.assertEqual(sorted(g["classes"]), ["mcp", "sandbox"])
        # The class is IN the key, which is what makes the two groups distinct rather
        # than one group that happens to be rendered twice.
        for key, cls in zip(g["keys"], g["classes"]):
            self.assertTrue(key.startswith(f"{cls}|"), key)

    def test_groups_are_ordered_by_the_one_expiring_soonest(self):
        self.assertEqual(self.probe["group"]["order"],
                         ["sooner.com", "later.com"])

    def test_a_domain_is_the_two_label_suffix_and_carries_no_dot(self):
        g = self.probe["group"]
        self.assertEqual(g["domain_plain"], "example.com")
        self.assertEqual(g["domain_deep"], "example.com")
        self.assertEqual(g["domain_apex"], "example.com")
        self.assertEqual(g["domain_case"], "example.com")
        # No leading dot: nothing here is a pattern and nothing here grants, so the
        # wildcard marker `policy._persist_candidates` adds would be a lie.
        for key in ("domain_plain", "domain_deep", "domain_apex"):
            self.assertFalse(g[key].startswith("."), key)

    def test_a_host_with_no_domain_to_group_under_is_its_own_group(self):
        g = self.probe["group"]
        self.assertEqual(g["domain_single_label"], "localhost")
        self.assertEqual(g["domain_ipv4"], "10.1.2.3")
        self.assertEqual(g["domain_ipv6"], "2001:db8::1")

    def test_the_public_suffix_limitation_is_a_known_answer_here(self):
        """With no public-suffix list the two-label suffix of `example.co.uk` is
        `co.uk`. On the persist path that would be a grant far wider than it looks,
        which is why an operator picks the pattern and sees it verbatim. Here it can
        only put two rows under one heading, so the wrong answer costs an odd grouping
        and nothing else — asserted so that stays a decision rather than a discovery."""
        self.assertEqual(self.probe["group"]["domain_public_suffix"], "co.uk")

    def test_an_empty_or_absent_lease_list_groups_into_nothing(self):
        self.assertEqual(self.probe["group"]["empty"], [])
        self.assertEqual(self.probe["group"]["absent"], [])

    def test_a_departed_card_says_which_way_it_went(self):
        gone = self.probe["gone"]
        # An expiry is a governance outcome — the agent was denied because nobody
        # looked in time — and it used to be indistinguishable from someone else
        # resolving the hold.
        self.assertIn("default-denied", gone["expired"]["text"])
        self.assertIn("120s", gone["expired"]["text"])
        # With time left, every cause is named: none of the three can be ruled out.
        self.assertEqual(gone["time_left"]["text"],
                         "no longer pending — resolved elsewhere, or its request "
                         "failed, or the control plane restarted")
        # With the window unknown we genuinely cannot tell, and say so.
        self.assertIn("or was resolved elsewhere", gone["window_unknown"]["text"])

    def test_the_wording_and_the_dwell_come_from_one_decision(self):
        # The dwell is returned WITH the text it belongs to, so there is no second
        # kind→duration lookup that could disagree with the message on screen.
        gone = self.probe["gone"]
        dwell = self.probe["dwell"]["values"]
        self.assertEqual(gone["expired"]["kind"], "expired")
        self.assertEqual(gone["expired"]["dwellMs"], dwell["expired"])
        self.assertEqual(gone["time_left"]["kind"], "gone")
        self.assertEqual(gone["time_left"]["dwellMs"], dwell["gone"])
        # A card we cannot classify must not claim the expiry wording OR its long dwell.
        self.assertEqual(gone["window_unknown"]["kind"], "gone")
        self.assertEqual(gone["window_unknown"]["dwellMs"], dwell["gone"])

    def test_a_withdrawn_card_says_the_agent_withdrew_it_whatever_the_clock(self):
        # The backend's status, not the browser's arithmetic: a card withdrawn at the
        # last second must not claim the expiry, and an unknown window must not hedge.
        gone = self.probe["gone"]
        dwell = self.probe["dwell"]["values"]
        for case in ("withdrawn_time_left", "withdrawn_at_zero",
                     "withdrawn_window_unknown"):
            with self.subTest(case=case):
                self.assertIn("withdrawn by the agent", gone[case]["text"])
                self.assertEqual(gone[case]["kind"], "withdrawn")
                self.assertEqual(gone[case]["dwellMs"], dwell["gone"])

    def test_a_card_not_withdrawn_reads_as_it_did(self):
        # Also the other half of the cap's risk: a withdrawn id pushed out of the
        # backend's list gets today's hedge, never a wrong claim.
        self.assertEqual(self.probe["gone_not_withdrawn"],
                         {k: self.probe["gone"][k]
                          for k in ("expired", "time_left", "window_unknown")})
        for text in (v["text"] for v in self.probe["gone_not_withdrawn"].values()):
            self.assertNotIn("withdrawn", text)

    def test_a_409_names_a_withdrawal_and_keeps_todays_text_otherwise(self):
        conflict = self.probe["conflict"]
        dwell = self.probe["dwell"]["values"]
        self.assertEqual(conflict["withdrawn"], self.probe["gone"]["withdrawn_time_left"])
        for status in ("expired", "allowed", "absent"):
            with self.subTest(status=status):
                self.assertEqual(conflict[status], {
                    "kind": "gone", "dwellMs": dwell["gone"],
                    "text": "no longer pending — the hold expired or was already "
                            "resolved"})

    def test_an_expired_card_cannot_be_swept_before_it_can_be_read(self):
        # THE defect this fixes: the sweep fires as soon as removal cannot move a
        # button under the pointer, so with the cursor anywhere else the
        # `expired — default-denied` marker — the one departure that reports a
        # governance failure — was on screen for about a second.
        dwell = self.probe["dwell"]
        self.assertFalse(dwell["expired_idle_immediately"])
        self.assertFalse(dwell["expired_idle_just_under"])
        self.assertTrue(dwell["expired_idle_at_floor"])

    def test_the_dwell_floor_outlasts_the_parked_cursor_cap(self):
        # STALE_MAX_MS exists so a hovered list cannot freeze the queue forever. A dwell
        # LONGER than it is a deliberate floor, so the cap must not cut it short.
        dwell = self.probe["dwell"]
        self.assertGreater(dwell["values"]["expired"], self.probe["limits"]["stale"])
        self.assertFalse(dwell["expired_busy_at_stale_cap"])
        self.assertTrue(dwell["expired_busy_at_floor"])

    def test_a_resolve_stays_readable_after_the_mouse_leaves(self):
        # Same bug, milder: clicking leaves the pointer inside the list, which is the
        # only reason the outcome message appeared to work — move the mouse away and it
        # went with the card.
        dwell = self.probe["dwell"]
        self.assertFalse(dwell["resolved_idle_just_under"])
        self.assertTrue(dwell["resolved_idle_at_floor"])

    def test_the_dwells_are_ordered_by_how_much_they_matter(self):
        # An expiry is a governance failure; a resolve the operator's own action; a
        # card resolved elsewhere purely informational.
        v = self.probe["dwell"]["values"]
        self.assertGreater(v["expired"], v["resolved"])
        self.assertGreater(v["resolved"], v["gone"])

    def test_no_dwell_behaves_exactly_as_before(self):
        # The gating properties the sweep already had must survive the new parameter.
        dwell = self.probe["dwell"]
        self.assertTrue(dwell["no_dwell_idle"])
        self.assertFalse(dwell["no_dwell_busy"])

    def test_the_persist_preview_names_the_pattern_and_flags_a_wildcard(self):
        prev = self.probe["preview"]
        self.assertEqual(prev["exact"]["pattern"], "example.com")
        self.assertEqual(prev["exact"]["scope"], "exact host")
        self.assertFalse(prev["exact"]["wild"])
        # A leading dot is the whole grant, so the wildcard flag is what the confirm
        # step shouts about — the rule covers hosts nothing has requested yet.
        self.assertTrue(prev["wildcard"]["wild"])
        self.assertEqual(prev["wildcard"]["pattern"], ".example.com")

    def test_the_preview_verb_follows_the_action(self):
        prev = self.probe["preview"]
        self.assertEqual(prev["exact"]["verb"], "allow")
        self.assertEqual(prev["blocking"]["verb"], "block")
        # Missing input defaults to the safer reading: previewing "block" where an
        # allow was meant gets caught by the operator; the reverse is the mistake the
        # confirm step exists to prevent.
        self.assertEqual(prev["nothing"]["verb"], "block")

    def test_the_preview_knows_a_rule_already_holds_the_pattern(self):
        """Nothing in this system replaces a rule, so persisting the opposite action
        writes nothing. That used to be reported as success — the card confirmed a
        standing block while policy still said allow. The backend refuses it now; this
        is what lets the panel say so before the click rather than after it."""
        prev = self.probe["preview"]
        # Opposite action: refused by the backend, so the panel must not present it as
        # an available choice.
        self.assertTrue(prev["conflicting"]["conflict"])
        self.assertFalse(prev["conflicting"]["redundant"])
        self.assertEqual(prev["conflicting"]["existing"], "allow")
        # Both directions, because a response claiming a write that did not happen is
        # the defect regardless of which way it fails.
        self.assertTrue(prev["conflicting_allow"]["conflict"])

    def test_a_rule_already_present_in_the_same_direction_is_only_redundant(self):
        prev = self.probe["preview"]
        # Not a conflict: the policy asked for is already in force. Worth saying, so
        # the operator is not told a rule was written when none was — but nothing to
        # refuse.
        self.assertFalse(prev["redundant"]["conflict"])
        self.assertTrue(prev["redundant"]["redundant"])

    def test_an_unannotated_option_claims_no_conflict(self):
        # A backend that predates this sends no `existing`. Failing open here is right:
        # the backend check is the enforcement, and inventing a conflict would block a
        # legitimate persist against a control plane that simply has not restarted.
        prev = self.probe["preview"]
        self.assertFalse(prev["unannotated"]["conflict"])
        self.assertFalse(prev["unannotated"]["redundant"])
        self.assertIsNone(prev["unannotated"]["existing"])
        # And the pre-existing wildcard caution is untouched by any of this.
        self.assertTrue(prev["wildcard"]["wild"])
        self.assertFalse(prev["wildcard"]["conflict"])

    # ── saturation banner ────────────────────────────────────────────────────

    def test_nothing_is_shown_while_nothing_has_gone_wrong(self):
        sat = self.probe["saturation"]
        # The banner is HIDDEN at zero rather than reporting "0 rejections". An
        # in-memory counter resets on restart, so a rendered zero would be a positive
        # all-clear the page is not entitled to give.
        self.assertFalse(sat["quiet"]["show"])
        self.assertFalse(sat["light_load"]["show"])
        # An absent payload (older backend, or a parse that yielded nothing) must not
        # throw and must not claim health either.
        self.assertFalse(sat["absent"]["show"])

    def test_the_gauge_appears_only_once_the_cap_is_within_reach(self):
        sat = self.probe["saturation"]
        self.assertTrue(sat["near_cap"]["show"])
        self.assertEqual(sat["near_cap"]["level"], "load")
        self.assertIn("12/16", sat["near_cap"]["text"])
        # At the cap the wording moves from conditional to actual, because it is no
        # longer a warning about what would happen.
        self.assertIn("would be denied", sat["near_cap"]["detail"])
        self.assertIn("at the cap", sat["at_cap"]["detail"])

    def test_the_gauge_distinguishes_held_requests_from_cards_on_screen(self):
        sat = self.probe["saturation"]
        # The two diverge as soon as duplicates group, and the divergence is the
        # confusing part: 12 requests on 2 cards looks like a stuck queue unless the
        # banner says which number is which.
        self.assertIn("12/16 requests held on 2 cards", sat["grouped_load"])
        # When they agree, the extra clause would be noise — and an older backend
        # sending no `cards` field must not render "on 0 cards".
        self.assertEqual(sat["ungrouped_load"], "12/16 requests held")
        self.assertEqual(sat["no_cards_field"], "12/16 requests held")

    def test_the_gauge_reports_whichever_cap_is_nearer_its_limit(self):
        """Two global caps, and cards are always <= waiters — so the fuller gauge is
        not always the same one. A fixed choice would hide the cap that is about to
        deny, which is the only thing this banner exists to say early."""
        sat = self.probe["saturation"]
        self.assertEqual(sat["cards_are_the_fuller_gauge"], "11/12 cards")

    def test_a_cap_of_zero_is_dropped_rather_than_divided_by(self):
        # Zero on a global cap means "refuse everything", which the rejection notice
        # reports properly. A gauge would render `5/0` or NaN.
        self.assertFalse(self.probe["saturation"]["zero_cap"]["show"])

    def test_the_scope_phrase_names_both_axes(self):
        """`last_scope` carries which cap fired as "<who> <what>", and both halves
        change what the operator should do: cards versus blocked workers is attention
        versus capacity, global versus per-client is "the plane is loaded" versus "one
        agent is hammering"."""
        phrases = dict((k, v) for k, v in self.probe["saturation"]["scopes"])
        self.assertEqual(phrases["global cards"], "the global card cap")
        self.assertEqual(phrases["global waiters"], "the global blocked-request cap")
        self.assertEqual(phrases["client 172.30.0.9 cards"],
                         "the per-client card cap for 172.30.0.9")
        self.assertEqual(phrases["client 172.30.0.9 waiters"],
                         "the per-client blocked-request cap for 172.30.0.9")
        self.assertEqual(phrases["global tool asks"], "the global tool-ask cap")
        self.assertEqual(phrases["client 172.30.0.9 tool asks"],
                         "the per-client tool-ask cap for 172.30.0.9")
        # An absent or unrecognised scope shortens the sentence rather than inventing
        # a phrase around a word this does not know.
        self.assertEqual(phrases[""], "")
        self.assertEqual(phrases["nonsense"], "")
        # A known scope inside a longer string is not that scope.
        self.assertEqual(phrases["not global tool asks"], "")
        self.assertEqual(phrases["global tool asks again"], "")

    def test_a_rejection_is_reported_as_an_event_not_a_level(self):
        sat = self.probe["saturation"]
        r = sat["recent"]
        self.assertTrue(r["show"])
        self.assertEqual(r["level"], "recent")
        # The wording has to name the thing that is invisible everywhere else: the
        # request was refused and NO CARD was ever raised for it.
        self.assertIn("denied unheard", r["text"])
        self.assertIn("no approval card", r["text"])
        self.assertIn("pypi.org", r["detail"])
        # Saturation outranks the gauge — the burst is the news, not the level it
        # left behind.
        self.assertEqual(sat["rejection_beats_load"], "recent")

    def test_the_detail_line_says_which_cap_was_hit(self):
        sat = self.probe["saturation"]
        # Not in the headline (the operator's response is the same either way), but
        # carried here, because "one agent hammering" and "the whole control plane
        # loaded" are different situations.
        self.assertIn("per-client card cap for 172.30.0.9", sat["recent"]["detail"])
        self.assertIn("the global blocked-request cap", sat["global_scope"])
        # A refused tool ask names the tool and its server where a hold names its host.
        self.assertEqual(sat["tool_scopes"], [
            "last: issue_write on mcp-github — hit the global tool-ask cap",
            "last: issue_write on mcp-github — hit the per-client tool-ask cap for "
            "172.30.0.9"])
        # A rejection with neither host nor scope must still render a sentence.
        self.assertEqual(sat["no_scope"], "last: unknown host")

    def test_the_notice_persists_after_it_stops_being_recent(self):
        sat = self.probe["saturation"]
        # Emphasis decays; the notice does not. Auto-clearing would re-create the
        # exact failure being reported — that nobody was looking at the time.
        self.assertEqual(sat["just_inside"]["level"], "recent")
        self.assertEqual(sat["just_outside"]["level"], "past")
        self.assertTrue(sat["just_outside"]["show"])
        self.assertEqual(sat["just_outside"]["text"], sat["just_inside"]["text"])

    def test_an_unusable_timestamp_does_not_downgrade_the_alert(self):
        sat = self.probe["saturation"]
        # No stamp means we cannot say it was long ago, so it must not be styled as
        # though it were — but it still shows.
        self.assertTrue(sat["no_stamp"]["show"])
        self.assertIsNone(sat["no_stamp"]["lastTs"])

    def test_dismissing_acknowledges_a_count_not_a_flag(self):
        sat = self.probe["saturation"]
        # Dismissed at 3 of 3: gone. One more arrives: back. A boolean flag here
        # would swallow every rejection after the first dismissal.
        self.assertFalse(sat["dismissed"]["show"])
        self.assertTrue(sat["dismissed_then_more"]["show"])

    def test_the_banner_counts_what_is_unread_not_what_has_ever_happened(self):
        sat = self.probe["saturation"]
        # After acknowledging 3, a 4th reads "1" — and the backend moves `since` to
        # the dismissal, so the number and the window beside it agree. Reporting the
        # lifetime total here would answer a question the operator did not ask.
        self.assertEqual(sat["dismissed_then_more"]["count"], 1)
        self.assertIn("1 request denied", sat["dismissed_then_more"]["text"])
        self.assertIn("2 requests denied", sat["unread_not_total"])

    def test_the_count_reads_as_english_for_one(self):
        self.assertIn("1 request denied", self.probe["saturation"]["one"])

    def test_a_dismissal_acknowledges_everything_currently_reported(self):
        """`ackCount` exists to be the ONE expression behind both the optimistic hide
        and the POST body. Written twice, the two could disagree and the failure would
        be silent: the banner hides, the POST returns 200, and the dismissal simply
        does not persist — which is the bug server-side acknowledgement was added to
        fix. It is also the only part of the dismiss path a unit test can reach, since
        the click handler is DOM code, in saturation.js's `mountSaturation`."""
        ack = self.probe["saturation"]["ack"]
        self.assertEqual(ack["counts_what_happened"], 7)
        # Nothing on screen, nothing to acknowledge — and never a number the backend
        # would have to clamp.
        self.assertEqual(ack["nothing_to_ack"], 0)
        self.assertEqual(ack["absent_field"], 0)
        self.assertEqual(ack["never_negative"], 0)
        self.assertEqual(ack["junk"], 0)

    # ── duplicate holds on one card ──────────────────────────────────────────

    def test_a_card_says_when_one_click_decides_several_requests(self):
        """Grouping changed what the buttons mean: "Allow once" can release four
        blocked requests. An operator granting egress to four believing it is one is
        the surprise this whole system exists to prevent, so the count is on the card
        — and only when it is news."""
        r = self.probe["saturation"]["requests"]
        self.assertIn("4 identical requests", r["four"])
        self.assertIn("one decision releases all of them", r["four"])
        self.assertIn("2 identical requests", r["two"])
        # Empty on the ordinary card. A badge on every row is one nobody reads on the
        # row where it matters — and "1 identical request" is not even English.
        self.assertEqual(r["one"], "")
        # Absent, zero or junk render nothing rather than a number: a card claiming
        # to decide "0 requests" would be worse than a card that says nothing.
        self.assertEqual(r["missing"], "")
        self.assertEqual(r["zero"], "")
        self.assertEqual(r["junk"], "")


    # ── timestamps ───────────────────────────────────────────────────────────

    def test_a_stamp_reads_the_same_for_every_operator(self):
        """The format is fixed rather than taken from the viewer's locale, and that is
        a correctness property, not a preference. `toLocaleString()` with no argument
        follows the BROWSER's language — so the same audit row read `8/6/2026` for one
        operator and `06/08/2026` for another. Those are different dates, in a table
        whose entire job is to say when something happened.

        Being able to write this assertion at all is the second half of the change: a
        locale-driven format could only ever be tested for shape."""
        s = self.probe["saturation"]["stamps"]
        self.assertEqual(s["stamp"], "2026-08-07 00:30:05")
        self.assertEqual(s["time"], "00:30:05")
        # ISO-8601 ordering, 24-hour, no AM/PM, no ambiguity about which number is
        # the month.
        self.assertRegex(s["stamp"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertNotIn("PM", s["stamp"])

    def test_the_displayed_stamp_is_local_and_the_title_is_absolute(self):
        s = self.probe["saturation"]["stamps"]
        # Same instant, two renderings: local for reading, UTC for correlating. The
        # dates differ here, which is exactly why the tooltip is worth carrying.
        self.assertTrue(s["stamp"].startswith("2026-08-07"), s["stamp"])
        self.assertEqual(s["instant"], "2026-08-06T22:30:05.000Z")

    def test_every_field_is_zero_padded(self):
        # Otherwise columns fail to align and, worse, sort wrong as text — the
        # property ISO ordering was chosen for in the first place.
        self.assertEqual(self.probe["saturation"]["stamps"]["padded"],
                         "2026-01-02 03:04:05")

    def test_an_unusable_timestamp_renders_empty_not_invalid_date(self):
        s = self.probe["saturation"]["stamps"]
        # `new Date(NaN)` stringifies to "Invalid Date", which in an audit cell reads
        # like a finding the system is reporting rather than a missing value.
        #
        # null and "" are the ones that actually bit: Number() maps both to 0, not
        # NaN, so they cleared every plausible numeric guard and rendered
        # "1970-01-01 01:00:00" — a real-looking decision time for a row that has none.
        for key in ("bad_time", "bad_stamp", "bad_instant",
                    "null_stamp", "empty_stamp"):
            self.assertEqual(s[key], "", key)
        self.assertIsNone(s["null_row_ts"],
                          "auditRow had the same hole and must not reintroduce it")

    # ── the decisions table ──────────────────────────────────────────────────

    def test_a_decision_row_carries_who_asked(self):
        a = self.probe["saturation"]["audit"]
        # The whole point of the change: one control plane serves every sandbox, so
        # "allowed egress to pypi.org" is only half a record.
        self.assertEqual(a["tunnelled"]["client"], "172.30.0.7")
        # An em dash, not a blank cell — blank reads as a broken column, whereas the
        # honest statement is that no client was recorded on this row.
        self.assertEqual(a["no_client"]["client"], "—")

    def test_a_decision_row_carries_which_client_population_asked(self):
        a = self.probe["saturation"]["audit"]
        # The address says which container; the class says which POPULATION, and the
        # class is what the rule was written for. An operator scanning this column
        # wants "agent or MCP server", not a fourth octet.
        self.assertEqual(a["classed"]["clientClassPrefix"], "mcp · ")
        self.assertEqual(a["classed"]["client"], "172.28.0.11")
        # Absent for a row that predates the column, or one the backend could not
        # place. Nothing is rendered rather than a guess: an invented label would be
        # a claim, and these rows are evidence.
        self.assertEqual(a["unclassed"]["clientClassPrefix"], "")
        # The address is still there — losing the class must not lose the row.
        self.assertEqual(a["unclassed"]["client"], "172.30.0.2")

    def test_a_row_says_who_acted_on_a_line_of_its_own(self):
        a = self.probe["saturation"]["audit"]
        # A rule written: no sandbox asked, so no client and no em dash — the actor
        # line fills the cell, shortened to the fields that say who, with the whole
        # string kept for the title.
        self.assertEqual(a["acted"]["client"], "")
        self.assertEqual(a["acted"]["actor"], "by peer=172.31.0.3 via-ui=10.1.2.3")
        self.assertEqual(a["acted"]["actorTitle"],
                         'peer=172.31.0.3 via-ui=10.1.2.3 ua="curl/8.5.0"')
        # A human answering a sandbox: both, and the client is unchanged by the actor.
        self.assertEqual(a["answered"]["client"], "172.30.0.2")
        self.assertEqual(a["answered"]["clientClassPrefix"], "sandbox · ")
        # An agent's own row has no actor line at all, not an empty one.
        self.assertEqual((a["tunnelled"]["actor"], a["tunnelled"]["actorTitle"]),
                         ("", ""))

    def test_the_actor_line_carries_its_own_separator(self):
        # The line break is `display: block`, which `textContent` does not see, so
        # a copied cell would read "172.30.0.2by peer=…" without the space. Only a
        # client needs separating from; alone, the line starts at `by`.
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["answered"]["actor"],
                         " by peer=172.31.0.3 via-ui=10.1.2.3")
        self.assertTrue(a["acted"]["actor"].startswith("by "))

    def test_the_class_prefix_carries_its_own_separator(self):
        # The `denyhttp` lesson again: a CSS margin gives the right pixels and the
        # wrong `textContent`, so a row copied into a ticket reads as one word. This
        # table exists to be quotable evidence.
        a = self.probe["saturation"]["audit"]
        self.assertTrue(a["classed"]["clientClassPrefix"].endswith(" · "))

    def test_the_stage_shows_only_when_it_is_not_the_ordinary_tunnel(self):
        a = self.probe["saturation"]["audit"]
        # Nearly every governed request is a CONNECT tunnel, so a column of `stage`
        # would be forty repetitions of one word and the one row worth noticing —
        # a plaintext HTTP decision — would not stand out at all.
        self.assertEqual(a["ordinary_stage"], "connect")
        self.assertEqual(a["tunnelled"]["stagePrefix"], "")
        # A PREFIX ON THE HOST — `http · example.com`, reading as the scheme it
        # effectively is. It does not qualify the decision (a deny at the http stage is
        # the same deny as at connect); it describes how the request was made. Keeping
        # it out of the decision cell also leaves that column uniform, which is the one
        # an operator scans vertically.
        #
        # The SEPARATOR is part of the value, not a CSS margin. A margin spaced it on
        # screen while textContent read "denyhttp" — which is what an operator gets
        # copying the row into a ticket, and what a screen reader says out loud. Live
        # testing surfaced it in the first pasted row.
        self.assertEqual(a["plaintext"]["stagePrefix"], "http · ")
        # Absent stage renders nothing rather than inventing "connect".
        self.assertEqual(a["no_stage"]["stagePrefix"], "")

    def test_an_outcome_row_qualifies_itself_by_status_and_names_its_tool(self):
        """The same slot, a different qualifier, and the rule is unchanged: the prefix
        says HOW, the cell says WHAT.

        For an outcome the stage is `tool-result`, which is pure redundancy against the
        `outcome` already in the tag — and a tool call has no host, so it rendered a
        dangling `tool-result · ` in front of an empty cell. The STATUS is the
        information: `ok` against `tool-error` is the difference between "a human
        approved a PR being opened" and "a PR was opened"."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["outcome_ok"]["stagePrefix"], "ok · ")
        self.assertEqual(a["outcome_ok"]["target"], "mcp-github__get_me")
        self.assertEqual(a["outcome_failed"]["stagePrefix"], "transport-error · ")
        self.assertEqual(a["outcome_failed"]["target"],
                         "mcp-github__create_pull_request")

    def test_an_ingest_row_names_what_stopped_filling(self):
        """An `ingest` row has no host and no tool; what failed is in its stage, so the
        cell reads it from there rather than staying empty and taking the prefix with
        it. Only for that kind: a stage is not what any other row is about."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["ingest_egress"]["target"], "egress")
        self.assertEqual(a["ingest_egress"]["stagePrefix"], "ingest-egress · ")
        self.assertEqual(a["ingest_other_kind"], "")
        # The cell is held to the stage shape as the prefix is: a stage outside it
        # leaves the cell empty rather than putting unbounded text beside the tag.
        self.assertEqual(a["ingest_long"], "")
        self.assertEqual(a["ingest_malformed"], "")

    def test_every_kind_of_row_names_what_it_is_about(self):
        """`target` was empty for four of the seven row kinds, which is how the column
        ended up rendering `tool-call · ` — a separator with nothing after it.

        The columns to fill it from have existed since the trail became joinable; the
        shaping simply was not using them outside outcome rows. An egress row names its
        host, a policy row the pattern it wrote, and every tool-shaped row the tool."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["tool_held"]["target"], "mcp-github__create_pull_request")
        self.assertEqual(a["tool_answered"]["target"],
                         "mcp-github__create_pull_request")
        self.assertEqual(a["tool_released"]["target"],
                         "mcp-github__create_pull_request")
        self.assertEqual(a["tool_rule"]["target"], "mcp-github__get_me")
        self.assertEqual(a["surface_moved"]["target"], "mcp-github")
        self.assertEqual(a["rule_written"]["target"], ".github.com")

    def test_the_stage_still_qualifies_the_target_it_now_has(self):
        """The prefix was never the problem — an empty cell beside it was. With the
        target filled, `tool-call · mcp-github__create_pull_request` says which point
        of the lifecycle the row is, which is exactly what the stage is for."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["tool_held"]["stagePrefix"], "tool-call · ")
        self.assertEqual(a["tool_answered"]["stagePrefix"], "tool-ask · ")
        self.assertEqual(a["tool_released"]["stagePrefix"], "tool-resume · ")

    def test_a_row_with_nothing_to_name_drops_the_prefix_too(self):
        """A separator with nothing on its right is not a separator. `auditTarget`
        fills the cell for every kind that exists today, so this is belt-and-braces —
        and it is the guard that stops the bug coming back the next time a row shape is
        added that neither names a host nor a tool."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["subjectless"]["target"], "")
        self.assertEqual(a["subjectless"]["stagePrefix"], "")

    def test_the_tool_name_is_the_one_the_agent_was_served(self):
        """Flattened `server__tool`, because that is the name in the tool list, in the
        agent's transcript and in the gateway's own log — an operator searching for
        what they saw has to find it here."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["outcome_ok"]["target"], "mcp-github__get_me")
        # Half a name reports what there is rather than assembling something that looks
        # whole: `mcp-github__` would read as a tool whose name is empty.
        self.assertEqual(a["outcome_half"], "mcp-github")
        self.assertEqual(a["outcome_none"], "")

    def test_a_malformed_status_is_suppressed_like_a_malformed_stage(self):
        """The ingest validates `status` against a fixed vocabulary, so nothing
        legitimate is excluded — and this cell does not depend on that holding. It is
        the same reasoning as the stage bound: the column stays scannable whatever
        arrives, and a value that would read as a hostname beside a real one is exactly
        what the shape test exists to keep out."""
        self.assertEqual(
            self.probe["saturation"]["audit"]["outcome_bad_status"], "")

    def test_the_record_view_answers_which_approval_for_an_outcome(self):
        """`request` is the "which one was it" cell. For an egress row that is the
        method and URL, then the approval id where the row has one; for an outcome it is the approval id, which ties the row to the
        hold, the human's answer and the claim the control plane recorded separately.

        Its ABSENCE is information too — a call policy allowed outright never had an
        approval — so it renders an em dash rather than a blank that would read as a
        value the store failed to keep."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["outcome_event"], "a" * 32)
        self.assertEqual(a["outcome_event_unapproved"], "—")

    def test_a_push_result_with_no_approval_is_not_shown_as_an_outright_allow(self):
        a = self.probe["saturation"]["audit"]
        credited, uncredited = a["push_event"], a["push_event_uncredited"]
        self.assertEqual(credited["request"], "b" * 32)
        self.assertEqual((credited["stagePrefix"], credited["target"]),
                         ("pushed · ", "github.com/acme/widgets"))
        self.assertEqual(uncredited["request"], "not credited to a push")
        self.assertEqual((uncredited["stagePrefix"], uncredited["target"]),
                         ("rejected · ", "github.com"))

    def test_only_a_short_plain_word_can_prefix_the_host(self):
        """`stage` is unvalidated free text from the API model all the way to this
        cell, and the prefix now sits immediately before the host without wrapping —
        so an unbounded value would run into the host it precedes or push it out of
        view.

        A SHAPE bound, deliberately not a vocabulary one: a stage a future hook adds
        still shows, which is the entire point of displaying the unusual ones. And not
        a security control either — `/authorize` is reachable only from authorize-net,
        and a compromised proxy could do far worse than mislabel a row."""
        a = self.probe["saturation"]["audit"]
        self.assertEqual(a["future_stage"], "tls · ")
        self.assertEqual(a["uppercase_stage"], "TLS · ")
        self.assertEqual(a["at_the_length_limit"], "x" * 20 + " · ")
        self.assertEqual(a["withdraw_stage"], "tool-withdraw · ")
        for value, prefix in a["rejected"]:
            self.assertEqual(prefix, "", f"stage {value!r} must not reach the cell")

    def test_a_malformed_row_still_renders(self):
        a = self.probe["saturation"]["audit"]
        # This list is fed from a table the agent influences the contents of, so a
        # missing field must degrade to a readable cell, never to a thrown render
        # that leaves the operator with a blank decisions view.
        self.assertEqual(a["empty"]["kind"], "?")
        self.assertEqual(a["nothing"]["kind"], "?")
        self.assertEqual(a["nothing"]["target"], "")
        self.assertIsNone(a["junk_ts"], "a non-numeric ts must not reach Date()")

    def test_an_outage_is_not_reported_when_every_denial_was_policy(self):
        """The banner must stay silent in the ordinary case. A warning that is present
        during normal operation is one nobody reads during an abnormal one, and this
        list is mostly denials by design — default-deny means refusals are the
        expected content, not the alarming content."""
        o = self.probe["saturation"]["outage"]
        for case in ("none", "only_policy", "no_flag", "nothing"):
            with self.subTest(case=case):
                self.assertFalse(o[case]["show"])
                self.assertEqual(o[case]["text"], "")

    def test_an_outage_counts_requests_rather_than_rows(self):
        """The decisions view is GROUPED, so one line can stand for hundreds of refused
        requests. Counting lines would report `2` for an outage that denied fifteen
        things, and the scale is the whole point of saying anything."""
        o = self.probe["saturation"]["outage"]["grouped"]
        self.assertTrue(o["show"])
        self.assertEqual(o["level"], "warn")
        self.assertEqual(o["decisions"], 15)   # 12 + 3, not 2 rows
        self.assertEqual(o["hosts"], 2)        # the policy-denied host is not counted

    def test_the_outage_wording_agrees_with_itself_at_one(self):
        # A banner that says "1 requests were denied" reads as broken, and a reader who
        # doubts the sentence doubts the number in it.
        o = self.probe["saturation"]["outage"]["one"]
        self.assertIn("1 request to 1 host", o["text"])
        self.assertIn("was denied", o["text"])
        self.assertNotIn("requests", o["text"])
        self.assertNotIn("they were", o["text"])

    def test_the_outage_banner_says_it_is_not_policy(self):
        """The distinction IS the message. Without those words the banner is just a
        second count of denials, and the reader is left where they started: unable to
        tell a rule refusing traffic from governance being unreachable."""
        text = self.probe["saturation"]["outage"]["grouped"]["text"]
        self.assertIn("not policy", text)
        self.assertIn("could not reach the control plane", text)
        # Scoped to what was served — never a claim about the store, or about now.
        self.assertIn("below", text)

    def test_repeated_hosts_count_once(self):
        o = self.probe["saturation"]["outage"]["same_host"]
        self.assertEqual(o["hosts"], 1)
        self.assertEqual(o["decisions"], 7)

    def test_a_row_carries_the_marker_only_when_the_backend_sets_it(self):
        """Colour is not the only cue (the banner carries words), but the row edge is
        what ties the sentence to the specific lines — and it must default OFF so a
        backend that does not send the field renders exactly as it did before."""
        self.assertIs(self.probe["saturation"]["outage"]["row_marked"], True)
        self.assertIs(self.probe["saturation"]["outage"]["row_plain"], False)

    def test_revoking_an_allow_and_a_block_do_not_read_alike(self):
        """They are opposites. Revoking an allow TIGHTENS — with no other rule, the
        host reverts to unknown and the next request is held. Revoking a block
        LOOSENS: an explicit operator denial becomes a request that can then be
        approved, possibly by someone who never knew it had been deliberately
        refused. A single "delete this?" hides exactly that."""
        r = self.probe["saturation"]["revoke"]
        self.assertIn("no longer be allowed", r["allow_rule"]["text"])
        self.assertIn("no longer be blocked", r["block_rule"]["text"])
        self.assertFalse(r["allow_rule"]["danger"])
        self.assertTrue(r["block_rule"]["danger"])

    def test_the_dangerous_direction_says_it_can_then_be_allowed(self):
        # The consequence an operator is least likely to have in mind: removing a
        # block does not merely stop denying, it opens the host to approval.
        self.assertIn("can then be allowed",
                      self.probe["saturation"]["revoke"]["block_rule"]["text"])

    def test_both_say_the_consequence_rather_than_the_row(self):
        """`Delete .github.com?` asks about a table row. `Requests to .github.com
        will no longer be allowed` asks about the world, which is what the operator
        is actually deciding — the same discipline persistPreview follows."""
        r = self.probe["saturation"]["revoke"]
        for case in ("allow_rule", "block_rule"):
            with self.subTest(case=case):
                self.assertIn("held for approval", r[case]["text"])

    def test_a_revoke_and_an_edit_hedge_where_the_hosts_land(self):
        """Another rule or a live lease may still decide the hosts a revoked rule
        named, and the page keeps no copy of `_decide` to say which, so the confirm
        says "by this rule" and conditions the hold. The edit's leaving clause makes
        the same claim and takes the same qualifier."""
        r = self.probe["saturation"]["revoke"]
        for case in ("allow_rule", "block_rule"):
            with self.subTest(case=case):
                self.assertIn("by this rule", r[case]["text"])
                self.assertIn("Unless another rule or a live lease decides them",
                              r[case]["text"])
        edit = self.probe["saturation"]["edit"]
        for case in ("narrowed", "narrowed_block"):
            with self.subTest(case=case):
                self.assertIn("by this rule", edit[case]["text"])

    def test_the_added_notice_shows_the_backends_landing(self):
        a = self.probe["saturation"]["added"]
        self.assertIn("Added the allow rule api.example.com for sandbox.",
                      a["landed"]["text"])
        self.assertIn("Now, for client class sandbox, api.example.com: allowed by "
                      "rule", a["landed"]["text"])
        self.assertFalse(a["landed"]["bad"])

    def test_an_allow_that_decides_nothing_is_a_bad_notice(self):
        # A wider block still denies every host the allow names, so the rule just
        # written changes nothing. Only when EVERY landing is a deny: a wildcard whose
        # apex alone is blocked still allows its subdomains, and a block that lands as
        # a deny is what was asked for.
        a = self.probe["saturation"]["added"]
        self.assertTrue(a["denied"]["bad"])
        self.assertFalse(a["apex_denied"]["bad"])
        self.assertFalse(a["denied_block"]["bad"])

    def test_an_added_notice_without_a_landing_says_only_what_was_written(self):
        bare = self.probe["saturation"]["added"]["bare"]
        self.assertEqual(bare["text"],
                         "Added the allow rule api.example.com for sandbox.")
        self.assertFalse(bare["bad"])

    def test_the_saved_notice_shows_both_states_and_the_backends_landing(self):
        s = self.probe["saturation"]["saved"]
        both = "Saved: evil.example (block) is now api.example.com (allow) for sandbox."
        self.assertEqual(s["landed"], {
            "bad": False,
            "text": f"{both} Now, for client class sandbox, api.example.com: allowed "
                    f"by rule (api.example.com for sandbox)."})
        # A body without the landing fields says only what was written.
        self.assertEqual(s["bare"], {"bad": False, "text": both})
        # Nor does one without `previous` throw, which would read as "Not saved".
        self.assertIn("is now api.example.com (allow) for sandbox.",
                      s["no_previous"]["text"])

    def test_an_edit_into_an_allow_that_decides_nothing_is_a_bad_notice(self):
        # As for a create, above.
        s = self.probe["saturation"]["saved"]
        self.assertEqual({case: notice["bad"] for case, notice in s.items()},
                         {"landed": False, "denied": True, "apex_denied": False,
                          "denied_block": False, "bare": False,
                          "no_previous": False})

    def test_an_allow_preview_hedges_for_a_wider_block(self):
        # A block covering the same hosts is decided first, so a promised allow is
        # conditional; a promised denial is not, and stays as it was.
        create, edit = self.probe["saturation"]["create"], \
            self.probe["saturation"]["edit"]
        for name, p in (("create", create["exact_allow"]),
                        ("edit", edit["narrowed"])):
            with self.subTest(preview=name):
                self.assertIn("unless a block covering them denies them first",
                              p["text"])
        for name, p in (("create", create["exact_block"]),
                        ("edit", edit["tightened"])):
            with self.subTest(preview=name):
                self.assertNotIn("unless a block", p["text"])

    def test_a_seed_rule_is_not_revocable_and_says_how_it_changes(self):
        """Shown WITH the reason rather than as a missing control, so nobody wonders
        whether the button failed to render. The backend refuses it too — this is the
        explanation, not the enforcement."""
        seed = self.probe["saturation"]["revoke"]["seed_rule"]
        self.assertFalse(seed["allowed"])
        self.assertEqual(seed["text"],
                         f"pypi.org comes from the policy seed and cannot be revoked "
                         f"here. {SEED_RULE_CHANGE}")

    def test_an_unrecognised_action_warns_as_the_dangerous_one(self):
        # Under-warning is the failure worth avoiding; an over-warned allow costs the
        # operator one extra sentence.
        r = self.probe["saturation"]["revoke"]
        self.assertTrue(r["unknown_action"]["danger"])
        self.assertTrue(r["nothing"]["danger"])

    # ── writing a rule with no held request behind it ────────────────────────

    def test_the_page_normalizes_a_pattern_exactly_as_the_backend_does(self):
        """Two implementations of one rule, in two languages, with nothing between
        them. They have to agree or the confirm step lies: it quotes what the page
        thinks will be stored, and the backend stores something else. `Example.COM.`
        and `example.com` are the same rule; `.example.com` and `example.com` are not,
        and the difference is one character of punctuation."""
        for typed, in_page in self.probe["saturation"]["normalize"]:
            with self.subTest(pattern=typed):
                self.assertEqual(in_page, cp.policy._normalize_pattern(typed))

    def test_the_wildcard_floor_is_the_same_number_on_both_sides(self):
        # The one piece of the grammar the page duplicates (see createPreview). A page
        # with a lower floor offers a grant the backend refuses; a higher one hides a
        # rule the operator is entitled to write.
        self.assertEqual(self.probe["saturation"]["wildcard_min_labels"],
                         cp.policy._WILDCARD_MIN_LABELS)

    def test_the_preview_says_the_consequence_and_names_the_class(self):
        """Same discipline as revokePreview: the world, not the row. And the class is
        in the sentence because a rule is the pattern AND the class — the same pattern
        written for two classes is two different rules with two different effects."""
        c = self.probe["saturation"]["create"]["exact_allow"]
        self.assertTrue(c["ok"])
        self.assertIn("sandbox", c["text"])
        self.assertIn("pypi.example", c["text"])
        self.assertIn("without being held for approval", c["text"])

    def test_the_preview_quotes_the_pattern_that_will_actually_be_stored(self):
        # The typed string and the stored one differ whenever normalization does
        # anything, and it is the stored one the confirm has to be about.
        c = self.probe["saturation"]["create"]["normalized"]
        self.assertEqual(c["pattern"], "pypi.example")
        self.assertIn("pypi.example", c["text"])

    def test_an_allow_is_the_flagged_direction_and_a_block_is_not(self):
        # An allow grants egress with no hold and no click; a block only tightens, and
        # is revocable. The asymmetry the whole endpoint is shaped around.
        create = self.probe["saturation"]["create"]
        self.assertTrue(create["exact_allow"]["danger"])
        self.assertFalse(create["exact_block"]["danger"])

    def test_a_wildcard_spells_out_the_subtree_rather_than_naming_it(self):
        """A leading dot is the entire grant and it looks like punctuation. `.example
        .com` covers hosts nobody has ever requested, which is precisely what an
        operator typing a domain into a box is least likely to be picturing."""
        c = self.probe["saturation"]["create"]["wildcard_allow"]
        self.assertTrue(c["wild"])
        self.assertIn("every subdomain", c["text"])
        self.assertIn("never been requested", c["text"])

    def test_a_single_label_wildcard_can_be_blocked_but_not_allowed(self):
        create = self.probe["saturation"]["create"]
        self.assertFalse(create["tld_allow"]["ok"])
        self.assertIn(".com", create["tld_allow"]["text"])
        self.assertTrue(create["tld_block"]["ok"])

    def test_a_conflicting_rule_is_reported_with_its_fix(self):
        # Nothing ADDED here replaces a rule, so the next step is to revoke or edit the
        # one in the way, which is on screen already.
        c = self.probe["saturation"]["create"]["conflict"]
        self.assertFalse(c["ok"])
        self.assertTrue(c["conflict"])
        self.assertEqual(c["text"],
                         "evil.example is already a standing BLOCK rule for sandbox, "
                         "and nothing ADDED here replaces a rule. Revoke that one first, "
                         "edit it in place, or write a different pattern.")

    def test_a_conflicting_seed_rule_is_reported_with_how_it_changes(self):
        # The backend refuses to revoke or edit one, so neither is the fix. The add
        # button is off here, so this text is what the operator sees.
        c = self.probe["saturation"]["create"]["seed_conflict"]
        self.assertFalse(c["ok"])
        self.assertTrue(c["conflict"])
        self.assertEqual(c["text"],
                         f"pypi.org is already a standing ALLOW rule for sandbox, and "
                         f"nothing ADDED here replaces a rule. {SEED_RULE_CHANGE} Or "
                         f"write a different pattern.")

    def test_an_identical_rule_is_a_no_op_rather_than_an_error(self):
        # The backend answers 200 with created:false, which is easy to misread as a
        # write. Better not to make the call.
        c = self.probe["saturation"]["create"]["redundant"]
        self.assertFalse(c["ok"])
        self.assertTrue(c["redundant"])
        self.assertFalse(c["conflict"])

    def test_the_same_pattern_in_another_class_is_not_a_conflict(self):
        # Uniqueness is the PAIR. Treating this as a conflict would make one class's
        # policy unwritable because another's already covered the host.
        c = self.probe["saturation"]["create"]["other_class"]
        self.assertTrue(c["ok"])
        self.assertFalse(c["conflict"])

    def test_an_incomplete_form_previews_nothing_it_could_be_read_as_agreeing_to(self):
        create = self.probe["saturation"]["create"]
        self.assertFalse(create["nothing"]["ok"])
        self.assertEqual(create["nothing"]["text"], "")
        self.assertFalse(create["no_class"]["ok"])
        self.assertIn("client class", create["no_class"]["text"])

    def test_an_unrecognised_action_previews_as_the_safer_reading(self):
        # An over-warned block costs a sentence; an under-warned allow is the mistake
        # the confirm exists to prevent. Same rule persistPreview follows.
        c = self.probe["saturation"]["create"]["unknown_action"]
        self.assertEqual(c["verb"], "block")
        self.assertFalse(c["danger"])

    def test_an_edit_preview_states_both_halves_of_the_transition(self):
        """The only operation on this page that takes something away and gives something
        back in one click, so a preview naming just the end state describes half of what
        the operator is agreeing to."""
        e = self.probe["saturation"]["edit"]["narrowed"]
        self.assertTrue(e["ok"])
        self.assertIn(".example.com", e["text"])            # what it was
        self.assertIn("no longer be allowed", e["text"])
        self.assertIn("api.example.com", e["text"])         # what it becomes
        self.assertIn("without being held for approval", e["text"])

    def test_an_action_flip_is_previewed_not_refused_as_a_conflict(self):
        """A rule always holds its own pattern, so the conflict check has to exclude the
        row being edited — the frontend half of the backend's ``id<>?`` clause. Without
        it every action flip previews as a collision with itself."""
        e = self.probe["saturation"]["edit"]["flipped"]
        self.assertTrue(e["ok"])
        self.assertFalse(e["conflict"])
        # What the rule IS, not what the host decides to: another rule may decide it.
        self.assertIn("is currently a standing block rule", e["text"])

    def test_both_loosening_directions_are_flagged_not_only_the_new_action(self):
        """What makes this different from createPreview, which only has a new action to
        judge. Narrowing a BLOCK loosens — the hosts falling out from under it stop being
        denied — so the old action decides the warning as much as the new one."""
        edit = self.probe["saturation"]["edit"]
        self.assertTrue(edit["narrowed"]["danger"])         # ends as an allow
        self.assertTrue(edit["narrowed_block"]["danger"])   # stops blocking some hosts
        self.assertFalse(edit["tightened"]["danger"])       # allow -> block, strictly

    def test_an_edit_that_changes_nothing_is_reported_rather_than_sent(self):
        e = self.probe["saturation"]["edit"]["unchanged"]
        self.assertFalse(e["ok"])
        self.assertTrue(e["unchanged"])
        self.assertIn("Nothing to change", e["text"])
        self.assertIn("is already a standing allow rule", e["text"])

    def test_the_edit_preview_quotes_the_pattern_that_will_be_stored(self):
        e = self.probe["saturation"]["edit"]["normalized"]
        self.assertEqual(e["pattern"], "api.example.com")
        self.assertIn("api.example.com", e["text"])

    def test_the_wildcard_floor_applies_to_an_edit_too(self):
        # The same asymmetry, on the operation that can walk a narrow allow outward one
        # save at a time — which is the shape this floor exists to stop.
        edit = self.probe["saturation"]["edit"]
        self.assertFalse(edit["tld_allow"]["ok"])
        self.assertTrue(edit["tld_block"]["ok"])

    def test_an_edit_onto_another_rule_is_a_conflict_and_not_a_merge(self):
        edit = self.probe["saturation"]["edit"]
        # A seed rule cannot be revoked here, so a clash with one says how it changes.
        for key, held, fix in (
                ("conflict", "evil.example is already a standing BLOCK",
                 "Revoke one of them first, or write a different pattern."),
                ("seed_conflict", "pypi.org is already a standing ALLOW",
                 f"{SEED_RULE_CHANGE} Or write a different pattern.")):
            with self.subTest(key=key):
                self.assertFalse(edit[key]["ok"])
                self.assertTrue(edit[key]["conflict"])
                self.assertEqual(edit[key]["text"],
                                 f"{held} rule for sandbox, and nothing here merges two "
                                 f"rules. {fix}")
        # And the same pattern in ANOTHER class is not one — uniqueness is the pair.
        self.assertTrue(edit["other_class"]["ok"])
        self.assertFalse(edit["other_class"]["conflict"])

    def test_a_seed_rule_previews_as_uneditable_with_the_reason(self):
        # The backend refuses it too; this is the explanation, not the control — the
        # same division revokePreview draws.
        e = self.probe["saturation"]["edit"]["seed"]
        self.assertFalse(e["ok"])
        self.assertEqual(e["text"],
                         f"pypi.org comes from the policy seed and cannot be edited "
                         f"here. {SEED_RULE_CHANGE}")

    def test_a_rule_that_vanished_under_the_form_says_so(self):
        """Revoked in another tab while the form was open. The alternative is a disabled
        button with an empty preview, which reads as the page being broken."""
        e = self.probe["saturation"]["edit"]["gone"]
        self.assertFalse(e["ok"])
        self.assertIn("no longer in the table", e["text"])

    def test_an_incomplete_or_unrecognised_edit_previews_safely(self):
        edit = self.probe["saturation"]["edit"]
        self.assertFalse(edit["empty"]["ok"])
        self.assertEqual(edit["empty"]["text"], "")
        # Same rule the create form follows: an unknown action reads as the block.
        self.assertEqual(edit["unknown_action"]["verb"], "block")

    def test_the_list_says_when_it_is_a_window(self):
        """Forty rows silently stood for the whole record. Grouping made that worse,
        not better: counts on the rows read as an explanation of the volume, so the
        list looks complete precisely when it is least so."""
        c = self.probe["saturation"]["coverage"]["truncated"]
        self.assertTrue(c["show"])
        self.assertIn("15", c["text"])
        self.assertIn("1,200", c["text"])

    def test_coverage_compares_decisions_with_decisions(self):
        """Both numbers are RAW decisions. Comparing rows against decisions would be
        a ratio of unlike quantities — "2 of 1,200" for a list accounting for fifteen
        of them — and would read as truncation even where there was none."""
        self.assertEqual(
            self.probe["saturation"]["coverage"]["counts_decisions"], 40)

    def test_the_list_stays_quiet_when_it_shows_everything(self):
        """The ordinary state on a quiet system. A permanent "showing 15 of 15" is
        furniture, and furniture is what stops a real message being read."""
        c = self.probe["saturation"]["coverage"]
        for case in ("complete", "impossible", "empty"):
            with self.subTest(case=case):
                self.assertFalse(c[case]["show"])
                self.assertEqual(c[case]["text"], "")

    def test_a_missing_total_makes_no_claim(self):
        """A backend that does not send the field must not produce "0 of 0". The
        frontend also accepts a bare array from such a backend, so this is the state
        that pairs with it."""
        c = self.probe["saturation"]["coverage"]
        for case in ("no_total", "junk_total"):
            with self.subTest(case=case):
                self.assertFalse(c[case]["show"])
                self.assertIsNone(c[case]["total"])

    def test_a_filtered_view_measures_itself_against_the_matching_set(self):
        """"of 1,200 recorded decisions" under an active filter reads as the size of
        the store, which makes a narrowed view look like a shrunken record. The noun is
        the whole fix, and it comes from the BACKEND's answer rather than from the
        controls on screen — an older backend that ignored the parameters served an
        unfiltered list."""
        c = self.probe["saturation"]["coverage"]
        self.assertIn("matching", c["filtered_truncated"]["text"])
        self.assertNotIn("recorded", c["filtered_truncated"]["text"])
        self.assertIn("recorded", c["truncated"]["text"])

    def test_a_complete_filtered_view_says_so_instead_of_going_quiet(self):
        """The exception to "silent when it shows everything". Unfiltered, that silence
        is right — a permanent "12 of 12" is furniture. Under a filter the reader is
        looking at a short list they just narrowed, where silence is indistinguishable
        from truncation, so the completeness is worth one sentence."""
        c = self.probe["saturation"]["coverage"]
        self.assertTrue(c["filtered_complete"]["show"])
        self.assertIn("All 12 matching", c["filtered_complete"]["text"])
        # Nothing on screen means the status line owns the message (see auditStatus);
        # two sentences arguing about an empty list is noise.
        self.assertFalse(c["filtered_empty"]["show"])

    def test_an_empty_filtered_list_does_not_claim_an_empty_record(self):
        """The same empty-versus-stale discipline, one level in. "Nothing recorded
        yet" in front of a full store — because the operator searched a host that never
        asked for anything — reads as governance not running at all."""
        s = self.probe["saturation"]["audit_filtered_status"]
        self.assertIn("No events match", s["filtered_empty"]["text"])
        self.assertIn("record itself is not empty", s["filtered_empty"]["text"])
        self.assertIn("Nothing recorded yet", s["unfiltered_empty"]["text"])
        # A failed poll outranks the filter: it is the more urgent fact either way.
        self.assertIn("Could not refresh", s["filtered_failed"]["text"])
        self.assertFalse(s["filtered_has_rows"]["show"])

    def test_a_refused_filter_says_which_one_rather_than_blaming_the_transport(self):
        """The backend spends a 400 and a sentence saying which filter it refused and
        why (`_bad_filter`); this is the only place that sentence can reach the person
        who typed it. Reporting it as "could not refresh" sends them to look at the
        control plane for something the filter bar did."""
        s = self.probe["saturation"]["audit_filtered_status"]
        # Verbatim, not paraphrased: the parameter and the value are the useful part.
        self.assertIn("since (5) must be before until (2)", s["refused"]["text"])
        self.assertTrue(s["refused"]["show"])
        self.assertEqual(s["refused"]["level"], "warn")
        # Outranks a stale poll, unlike the filtered-empty sentence above: a refusal is
        # the one state here the operator can fix from the controls on screen.
        self.assertIn("bad cursor", s["refused_over_failed"]["text"])
        # And absent, it changes nothing — every other state keeps its own wording.
        self.assertFalse(s["refused_no_body"]["show"])

    def test_the_time_window_is_arithmetic_on_a_clock_it_is_given(self):
        """A relative window, computed from a clock passed IN — which is what makes it
        assertable at all, and the same choice the hold countdown made."""
        w = self.probe["saturation"]["window"]
        self.assertIsNone(w["any"])
        self.assertEqual(w["hour"], 1704063600)
        self.assertEqual(w["day"], 1704067200 - 86400)
        self.assertEqual(w["week"], 1704067200 - 604800)
        # Whole seconds: a sub-second clock must not produce a different query string
        # for two identical clicks.
        self.assertEqual(w["whole_seconds"], w["hour"])

    def test_an_unusable_window_becomes_no_window_rather_than_a_wrong_one(self):
        # A bound derived from a junk clock would silently hide the record. "Any time"
        # is the safe direction: it shows more, not less.
        w = self.probe["saturation"]["window"]
        for case in ("unknown_preset", "no_clock", "junk_clock"):
            with self.subTest(case=case):
                self.assertIsNone(w[case])

    def test_the_window_presets_are_the_ones_the_page_offers(self):
        """Two ends, no compiler: an <option> value app.js does not know is a control
        that silently does nothing — the query goes out unfiltered and the table looks
        like an answer."""
        section = re.search(r'<select id="audit-window".*?</select>',
                            INDEX_HTML.read_text(), re.S)
        self.assertIsNotNone(section, "the time facet moved in index.html")
        offered = [v for v in re.findall(r'value="([^"]*)"', section.group(0)) if v]
        self.assertEqual(sorted(offered),
                         sorted(self.probe["saturation"]["window"]["presets"]))

    def test_a_filter_is_only_active_when_it_narrows_something(self):
        f = self.probe["saturation"]["filter_active"]
        self.assertFalse(f["nothing"])
        self.assertFalse(f["no_filter_object"])
        self.assertTrue(f["text"])
        self.assertTrue(f["kind"])
        self.assertTrue(f["window"])
        # Whitespace is not a filter, and an unknown preset narrows nothing — treating
        # either as active would relabel the whole view for no change in its contents.
        self.assertFalse(f["whitespace"])
        self.assertFalse(f["unknown_window"])

    def test_the_query_string_carries_exactly_what_was_asked_for(self):
        q = self.probe["saturation"]["query"]
        self.assertEqual(q["bare"], "limit=40")
        self.assertEqual(
            q["everything"],
            "limit=100&q=evil&kind=deny&since=1704063600"
            "&before=1704067200.5%3A42")
        self.assertEqual(q["trims"], "limit=40&q=evil")
        # An absent or unusable limit is omitted rather than sent as junk — the
        # backend's own default is the better answer than a guess.
        self.assertEqual(q["no_limit"], "q=x")
        self.assertEqual(q["junk_limit"], "")

    def test_free_text_is_encoded_before_it_reaches_the_query_string(self):
        """The search box takes anything, including strings pasted out of a URL. An
        unencoded `&` splits the query into parameters the backend never received as
        typed — so the operator's search silently means something else."""
        q = self.probe["saturation"]["query"]["hostile_text"]
        self.assertEqual(q, "limit=40&q=a%26b%3Dc%20%23x%2Fy")

    def test_the_page_cursor_survives_the_round_trip(self):
        """It is the position in the record. Mangled, the backend either refuses it or
        serves the newest page while the pager claims to be twelve pages back."""
        self.assertEqual(self.probe["saturation"]["query"]["cursor"],
                         "limit=5&before=1704067200.5%3A42")

    def test_an_event_row_says_what_was_asked_for_only_when_it_is_unusual(self):
        """The cell used to read `:443 connect` on almost every row, because almost
        every governed request is a CONNECT tunnel — a port implied by the scheme,
        beside a host already in `target`. A column that repeats itself down the page
        is noise, and it is worst in the view meant for reading carefully.

        So it follows the rule the stage prefix already does: suppress what is true of
        nearly every row, and a non-empty cell then MEANS something."""
        e = self.probe["saturation"]["event_row"]
        # A plaintext URL exists only because the proxy does not decrypt TLS, so its
        # presence is itself the finding.
        self.assertEqual(e["http"]["request"], "GET https://a.example/x")
        # The ordinary tunnel says nothing, because there is nothing to say.
        self.assertEqual(e["tunnel"]["request"], "")
        # An unusual port is worth stopping on, and survives.
        self.assertEqual(e["odd_port"]["request"], ":8443")
        # Neither recorded: an empty cell, not an invented one.
        self.assertEqual(e["bare"]["request"], "")
        self.assertEqual(e["nothing"]["request"], "")

    def test_an_event_row_shows_what_it_searches_wherever_it_is_searchable(self):
        """The record view displays what it searches (`audit.EVENT_SEARCH`): the id
        and the hash follow the request parts, after a separator in the string, so a
        copied row carries them."""
        e = self.probe["saturation"]["event_row"]
        card = "c" * 32
        self.assertEqual(e["held_tunnel"]["request"], card)
        self.assertEqual(e["held_http"]["request"], f"GET https://a.example/x · {card}")
        self.assertEqual(e["held_odd_port"]["request"], f":8443 · {card}")
        withdrawn = e["withdrawn"]
        self.assertEqual(withdrawn["stagePrefix"], "tool-withdraw · ")
        self.assertEqual(withdrawn["target"], "mcp-github__create_pull_request")
        self.assertEqual(withdrawn["request"], "d" * 32)
        # The hash, searched on every row, is shown on every row that carries it.
        self.assertEqual(e["held_facts"]["request"],
                         f":8443 · {card} · 1 byte · <0.01 s · sha256 {'9' * 64}")

    def test_an_outcome_row_shows_what_the_call_returned(self):
        """Size, duration and the WHOLE hash, after the approval id: the hash is the
        key `make tool-content` reads, so what the search matched is on screen and a
        copied row carries it."""
        e = self.probe["saturation"]["event_row"]
        self.assertEqual(
            e["outcome_facts"]["request"],
            f"{'a' * 32} · 1,234,567 bytes · 1.23 s · sha256 {'e' * 64}")
        # Allowed outright: the `—` still says so, and the facts follow it. Zero is a
        # size and a duration, not an absence.
        self.assertEqual(e["outcome_facts_unapproved"]["request"],
                         f"— · 0 bytes · <0.01 s · sha256 {'f' * 64}")
        # No facts: the cell is what it was before they existed.
        self.assertEqual(e["outcome_no_facts"]["request"], "a" * 32)

    def test_result_facts_show_only_values_they_can_show_right(self):
        """A malformed fact is left out rather than shown wrong: ingest NULLs them
        already, and this is the second guard."""
        f = self.probe["saturation"]["event_row"]["result_facts"]
        self.assertEqual(f["zero"], ["0 bytes"])
        self.assertEqual(f["one"], ["1 byte"])
        self.assertEqual(f["grouped"], ["1,234,567 bytes"])
        # Beyond 2^53 a size is no longer exact, and String() writes `1e+21`.
        self.assertEqual(f["unsafe"], [])
        self.assertEqual(f["huge"], [])
        self.assertEqual(f["fraction"], [])
        # A threshold, not rounding: toFixed(2) would print `0.00 s`.
        self.assertEqual(f["tiny"], ["<0.01 s"])
        self.assertEqual(f["threshold"], ["0.01 s"])
        self.assertEqual(f["seconds"], ["12.50 s"])
        self.assertEqual(f["none"], [])
        self.assertEqual(f["nothing"], [])
        for i, got in enumerate(f["bad_size"]):
            with self.subTest(size=i):
                self.assertEqual(got, ["1.00 s"])
        for i, got in enumerate(f["bad_duration"]):
            with self.subTest(duration=i):
                self.assertEqual(got, ["5 bytes"])
        for i, got in enumerate(f["bad_hash"]):
            with self.subTest(hash=i):
                self.assertEqual(got, ["5 bytes"])

    def test_result_facts_group_the_size_the_same_in_every_locale(self):
        """Beside `1.23 s`, a German `1.234.567 bytes` would read as a decimal, so the
        size is grouped with a fixed comma rather than the viewer's locale. Run under
        de-DE, with the locale's own grouping as the control that it took effect."""
        got = _facts_under_locale("de_DE.UTF-8")
        self.assertEqual(got["control"], "1.234.567",
                         "node did not take the de-DE locale; the test proves nothing")
        self.assertEqual(got["facts"], ["1,234,567 bytes"])

    def test_both_views_shape_their_shared_columns_identically(self):
        """The reason `eventRow` is built ON `auditRow` rather than beside it. The two
        tables show the same five columns, and a second implementation of the stage
        prefix, the class prefix, the em-dash for a missing client or the fail-closed
        marker is one that can drift in a view nobody is currently looking at."""
        self.assertIs(self.probe["saturation"]["event_row"]["shares_shaping"], True)

    def test_the_pager_reports_row_numbers_not_a_page_count(self):
        """"decisions 101 to 200 of 4,301" says where the reader is in the record;
        "page 2" needs the page size before it means anything. Exact, because every
        page but the last is full by construction."""
        p = self.probe["saturation"]["pager"]
        self.assertEqual((p["first_of_many"]["from"], p["first_of_many"]["to"]), (1, 100))
        self.assertEqual((p["second_of_many"]["from"], p["second_of_many"]["to"]),
                         (101, 200))
        # The range separator is an EN DASH, written as an escape here because ruff
        # rejects the raw character in a string as confusable with a hyphen.
        self.assertIn("101\u2013200", p["second_of_many"]["text"])
        self.assertIn("4,301", p["second_of_many"]["text"])
        # A partial last page reports what it actually holds.
        self.assertEqual((p["last"]["from"], p["last"]["to"]), (201, 240))

    def test_the_pager_offers_only_the_directions_that_exist(self):
        """`older` follows the CURSOR, not arithmetic on the total: the record takes an
        insert on every governed request, so a page derived from the two would disagree
        with the record while it was being read."""
        p = self.probe["saturation"]["pager"]
        self.assertTrue(p["first_of_many"]["older"])
        self.assertFalse(p["first_of_many"]["newer"])
        self.assertTrue(p["second_of_many"]["newer"])
        self.assertFalse(p["last"]["older"])
        for k in ("older", "newer"):
            self.assertFalse(p["only_page"][k])
            self.assertFalse(p["junk"][k])

    def test_the_pager_says_nothing_about_an_empty_page(self):
        # The list's own status line already says whether that is an empty record or an
        # unmatched filter; a "0 to 0" beside it would be a second sentence arguing
        # with the first.
        p = self.probe["saturation"]["pager"]
        self.assertEqual(p["empty"]["text"], "")
        self.assertEqual(p["junk"]["text"], "")
        # And it says "matching" for the same reason the coverage line does.
        self.assertIn("matching", p["filtered"]["text"])
        # A backend without the total still gets a usable label.
        self.assertIn("Events 1\u20135", p["no_total"]["text"])
        self.assertNotIn(" of ", p["no_total"]["text"])

    def test_an_arriving_approval_is_announced_with_its_host(self):
        """The host IS the decision. "One approval pending" says something is
        waiting; it does not say whether the agent wants the package registry or an
        address nobody recognises, which is the question being asked."""
        a = self.probe["saturation"]["announce"]
        self.assertIn("github.com", a["one"])
        self.assertIn("github.com", a["one_of_many"])
        self.assertIn("3 pending", a["one_of_many"])
        self.assertIn("2 new approvals", a["several"])

    def test_nothing_is_announced_when_nothing_arrived(self):
        """ARRIVALS only. A live region that spoke on every push would read the
        countdown aloud once a second for the life of every hold — which is why this
        is a separate element from the card list rather than an attribute on it."""
        a = self.probe["saturation"]["announce"]
        self.assertEqual(a["nothing"], "")
        self.assertEqual(a["no_list"], "")

    def test_an_unnamed_host_still_announces(self):
        # Degrades to a sentence rather than to "Approval needed for undefined."
        self.assertIn("unnamed host", self.probe["saturation"]["announce"]["nameless"])

    def test_an_arriving_approval_notifies_with_its_subject(self):
        """Same reasoning as the announcement: the subject IS the decision. A notice
        reading "approval needed" tells the operator to walk back to the machine
        without telling them whether it is worth doing now."""
        n = self.probe["notify"]
        self.assertEqual(len(n["one"]), 1)
        self.assertEqual(n["one"][0]["body"], "github.com")
        self.assertEqual(n["one"][0]["tag"], "a1")
        # A tool ask names the tool, not a host it does not have.
        self.assertEqual(n["ask"][0]["body"], "issue_write on mcp-github")

    def test_every_title_names_the_app(self):
        """The OS credits the notification to the BROWSER. "Approval needed" from
        Google Chrome says neither which of its dozens of pages is asking nor that
        the question is a governance decision — the one thing the title must carry
        that a heading inside the page never has to."""
        n = self.probe["notify"]
        for case in ("one", "ask", "at_cap", "over_cap"):
            for notice in n[case]:
                with self.subTest(case=case):
                    self.assertIn("Dockade", notice["title"])

    def test_the_backlog_is_named_only_when_it_exceeds_the_arrival(self):
        # "1 approval needed · 1 pending" is the notice restating itself; the count is
        # worth saying exactly when it reports holds this notice is NOT about.
        n = self.probe["notify"]
        self.assertIn("4 pending", n["one_of_many"][0]["body"])
        self.assertNotIn("pending", n["one"][0]["body"])
        self.assertNotIn("pending", n["at_cap"][0]["body"])

    def test_nothing_is_notified_when_nothing_arrived(self):
        n = self.probe["notify"]
        self.assertEqual(n["none"], [])
        self.assertEqual(n["no_list"], [])

    def test_a_burst_collapses_into_one_notice(self):
        """One notice per arrival is what makes a notification closable when its hold
        leaves — but a dozen separate notices is not information. Past the cap the
        count is the message, and the summary carries no tag precisely because it
        stands for several holds and belongs to none of them."""
        n = self.probe["notify"]
        self.assertEqual(len(n["at_cap"]), n["max"])
        self.assertEqual(len(n["over_cap"]), 1)
        self.assertEqual(n["over_cap"][0]["tag"], "")
        self.assertIn(str(n["max"] + 1), n["over_cap"][0]["title"])
        # The summary still says WHICH, even though it cannot be closed per hold.
        self.assertIn("h0", n["over_cap"][0]["body"])

    def test_an_approval_with_no_id_still_notifies(self):
        # Degrades to an untaggable notice — shown, never closed early — rather than
        # to no notice at all. The id is how it is closed, not whether it is raised.
        n = self.probe["notify"]
        self.assertEqual(len(n["unidentified"]), 1)
        self.assertEqual(n["unidentified"][0]["tag"], "")

    def test_only_a_granted_permission_notifies(self):
        """`default` must not notify: requesting permission needs a user gesture in
        Firefox and Safari, and the header button is the only thing that supplies
        one. A page that asked on load would be refused and never ask again."""
        g = self.probe["notify"]["gate"]
        self.assertTrue(g["background"])
        self.assertFalse(g["not_asked_yet"])
        self.assertFalse(g["refused"])
        self.assertFalse(g["unavailable"])

    def test_the_first_push_never_notifies(self):
        """A reload delivers every waiting hold as an arrival. Notifying there would
        fire once per hold for approvals that arrived while the page was shut —
        loudest exactly when nothing new has happened."""
        self.assertFalse(self.probe["notify"]["gate"]["first_push"])

    def test_watching_the_queue_suppresses_the_notice(self):
        """The card is already on screen. Visible is not focused — a second monitor
        counts — but either way the notification would point at what is being looked
        at. Any other view still notifies: a hidden tab and a hidden VIEW have the
        same consequence for a hold that default-denies."""
        g = self.probe["notify"]["gate"]
        self.assertFalse(g["watching_the_queue"])
        self.assertTrue(g["other_view"])

    def test_a_blocked_permission_is_shown_rather_than_hidden(self):
        """Script cannot undo a denial — only the browser's site settings can. Hiding
        the button is how a misclicked "Block" becomes a feature that is silently gone
        forever, with nothing on screen to say why the notices stopped."""
        b = self.probe["notify"]["button"]
        self.assertTrue(b["granted"]["hidden"])       # working, nothing to offer
        self.assertFalse(b["default"]["hidden"])      # the only clickable state
        self.assertFalse(b["default"]["disabled"])
        self.assertFalse(b["denied"]["hidden"])
        self.assertTrue(b["denied"]["disabled"])
        self.assertTrue(b["denied"]["title"])         # and says who can undo it

    def test_an_insecure_origin_says_so_rather_than_going_quiet(self):
        """Notification needs a secure context. Compose publishes this UI on
        127.0.0.1, which counts as one over plain HTTP — so the ordinary deployment
        works and only a UI fronted under another name loses the API. That operator is
        exactly the one who needs telling, and the API gives them no signal itself."""
        b = self.probe["notify"]["button"]
        self.assertFalse(b["unavailable"]["hidden"])
        self.assertTrue(b["unavailable"]["disabled"])
        self.assertIn("secure origin", b["unavailable"]["title"])
        # An unknown state fails toward the same dead end rather than toward a button
        # that offers a permission the page may not be able to ask for.
        self.assertEqual(b["junk"], b["unavailable"])

    def test_a_repeated_decision_says_how_many_and_over_what_span(self):
        """`/api/audit` groups identical decisions, so a row can stand for many. The
        count without the span is not enough: 47x cannot distinguish a burst from a
        client retrying once a minute all afternoon, and those want different
        responses from whoever reads the row."""
        r = self.probe["saturation"]["repeats"]
        self.assertEqual(r["grouped"]["repeat"], "47x")
        self.assertEqual(r["grouped"]["firstTs"], 1e9 - 2800)

    def test_an_ordinary_row_is_untouched_by_grouping(self):
        """n==1 is the majority case and must render exactly as it did before grouping
        existed. A literal "1x" on every row would be noise on all of them to annotate
        a few — and `absent` covers a payload with no `n` at all, so the frontend
        degrades to the old behaviour rather than to a broken group."""
        r = self.probe["saturation"]["repeats"]
        for case in ("single", "absent"):
            with self.subTest(case=case):
                self.assertEqual(r[case]["repeat"], "")
                self.assertIsNone(r[case]["firstTs"])

    def test_a_count_with_no_span_still_reports_the_count(self):
        r = self.probe["saturation"]["repeats"]
        self.assertEqual(r["no_first_ts"]["repeat"], "3x")
        self.assertIsNone(r["no_first_ts"]["firstTs"])

    def test_only_a_real_count_above_one_groups(self):
        # Same trust posture as the rest of this row: the value comes from a table the
        # agent influences, so anything unusable reads as the ordinary single row.
        r = dict(self.probe["saturation"]["repeats"]["counts"])
        self.assertEqual(r["47"], 47)
        self.assertEqual(r["2.7"], 2, "a fractional count must not reach the cell")
        self.assertEqual(r["1000000000"], 1000000000)
        for junk in ("1", "0", "-5", "null", "undefined", "many", "true"):
            with self.subTest(n=junk):
                self.assertEqual(r[junk], 1)
        self.assertEqual(self.probe["saturation"]["repeats"]["no_row"], 1)

    def test_answers_in_the_order_asked_are_all_used(self):
        # The first while later reads are out: dropping it for that would freeze a list
        # whose answers are slower than its poll.
        self.assertEqual(self.probe["answer_order"]["asked"], [False, False, False])

    def test_an_answer_a_later_read_overtook_is_dropped(self):
        self.assertEqual(self.probe["answer_order"]["late"], [False, True, False])
        self.assertEqual(self.probe["answer_order"]["after"], [False, False, True])

    def test_a_reads_check_repeats_its_answer(self):
        # So a render that throws after the check still lands in the catch as a failure.
        self.assertEqual(self.probe["answer_order"]["repeated"],
                         [False, False, True, True])

    def test_two_tables_answer_orders_are_independent(self):
        self.assertEqual(self.probe["answer_order"]["tables"], [False, False])

    def test_an_empty_list_and_a_failed_poll_no_longer_look_alike(self):
        """The filed defect, and the reason a bare empty state would not have fixed
        it. The header cannot disambiguate these either: `conn` reports the SSE
        stream, while this table is filled by a poll that can fail independently."""
        s = self.probe["saturation"]["audit_status"]
        # Genuinely empty: say so plainly, no warning styling.
        self.assertTrue(s["genuinely_empty"]["show"])
        self.assertEqual(s["genuinely_empty"]["level"], "none")
        self.assertIn("Nothing recorded yet", s["genuinely_empty"]["text"])
        # Failed: warn, and distinguish "these rows are stale" from "there are none".
        self.assertEqual(s["failed_with_rows"]["level"], "warn")
        self.assertIn("may be out of date", s["failed_with_rows"]["text"])
        self.assertEqual(s["failed_from_cold"]["level"], "warn")
        self.assertIn("unreachable", s["failed_from_cold"]["text"])
        # Healthy with rows: the table speaks for itself.
        self.assertFalse(s["has_rows"]["show"])

    def test_nothing_is_claimed_before_the_first_response(self):
        s = self.probe["saturation"]["audit_status"]
        # "Nothing recorded yet" during the first fetch would be a positive
        # all-clear the page has not earned — the same reasoning that keeps the
        # saturation banner hidden at zero rather than rendering one.
        self.assertFalse(s["first_load_in_flight"]["show"])

    def test_the_policy_view_reports_its_own_staleness(self):
        """The decisions view got this first and the policy view then sat swallowing
        its poll failures for as long — while showing rules that might no longer be in
        force, which is what an operator reads before deciding a hold."""
        s = self.probe["saturation"]["rules_status"]
        self.assertEqual(s["failed_with_rows"]["level"], "warn")
        self.assertEqual(s["failed_from_cold"]["level"], "warn")
        self.assertIn("unreachable", s["failed_from_cold"]["text"])
        self.assertFalse(s["has_rows"]["show"])
        self.assertFalse(s["first_load_in_flight"]["show"])

    def test_an_empty_policy_says_what_happens_next(self):
        # With no rules nothing matches, so `_decide` holds every host. That is a fact
        # about the next request, which is the useful thing to say — not an observation
        # that a table is short.
        s = self.probe["saturation"]["rules_status"]
        self.assertTrue(s["genuinely_empty"]["show"])
        self.assertEqual(s["genuinely_empty"]["level"], "none")
        self.assertIn("held for approval", s["genuinely_empty"]["text"])

    def test_the_two_views_do_not_share_a_sentence(self):
        """The logic is shared on purpose; the WORDING must not be. A stale decisions
        table is old history. A stale policy table misstates what is currently allowed.
        Pointing `rulesStatus` at the decisions text would pass every assertion above
        except this one."""
        a = self.probe["saturation"]["audit_status"]
        r = self.probe["saturation"]["rules_status"]
        for state in ("genuinely_empty", "failed_with_rows", "failed_from_cold"):
            with self.subTest(state=state):
                self.assertNotEqual(a[state]["text"], r[state]["text"])
        # And the policy view's stale wording makes the claim that matters.
        self.assertIn("no longer be what is in force", r["failed_with_rows"]["text"])


def _fn_body(src: str, signature: str, indent: str = "  ") -> str:
    """The body of a function inside `start()`, which closes at two spaces of
    indent, or at `indent` for one a module declares at its top level.

    The row templates moved out of `refreshAudit` when the decisions view grew a
    second table, so the source guards below name the RENDERER they are about — which
    also means each of them can be asserted for both tables rather than for whichever
    one the poll happened to inline."""
    m = re.search(rf"function {re.escape(signature)}\s*\{{(.*?)\n{indent}\}}", src, re.S)
    if m is None:
        raise AssertionError(f"{signature} not found — renamed, or moved? The source "
                             f"guards below cannot assert a renderer they cannot find, "
                             f"and would otherwise pass by looking at nothing.")
    return m.group(1)


def _poll_paths(body: str, indent: str = "  ") -> tuple[str, str]:
    """A poll's failure path, from its `catch (e) {` to the brace that closes it at
    `indent`, and its success path, everything after. Each is asserted alone because
    both make the same calls, so a path that stopped reporting would pass a check over
    the whole body. The catch must end in `return;`, or the code after it is not the
    success path."""
    _, catch, after = body.partition("catch (e) {")
    failure, sep, success = after.partition(f"\n{indent}}}")
    if not (catch and sep and failure.rstrip().endswith("return;")):
        raise AssertionError("no `catch (e) {` that ends in `return;` — the failure "
                             "path changed shape, and the guards that read it would "
                             "read the wrong code")
    return failure, success


def _poll_parts(body: str, indent: str = "  ") -> tuple[str, str, str]:
    """A poll's `try` block, its `catch (e)` block and the tail after the catch closes
    at `indent`, with whole-line `//` comments and blank lines dropped so a commented
    word neither satisfies nor trips a guard. Statements before `try {` are allowed.
    Raises when the shape is not there, so a guard never passes by reading nothing."""
    lines = [line for line in body.splitlines()
             if line.strip() and not line.lstrip().startswith("//")]
    start = next((i for i, line in enumerate(lines)
                  if line == f"{indent}try {{"), None)
    mid = (next((i for i in range(start + 1, len(lines))
                 if lines[i] == f"{indent}}} catch (e) {{"), None)
           if start is not None else None)
    end = (next((i for i in range(mid + 1, len(lines))
                 if lines[i] == f"{indent}}}"), None)
           if mid is not None else None)
    if end is None:
        raise AssertionError(
            "no `try { ... } catch (e) { ... }` at function indent — the poll "
            "changed shape, and the guards that read it would read the wrong code")
    return ("\n".join(lines[start + 1:mid]),
            "\n".join(lines[mid + 1:end]),
            "\n".join(lines[end + 1:]))


_ARGS_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/mcp.js`).href);
const t = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/time.js`).href);
const at = 1767225600;
const entry = { tools: ["issue_read", "issue_write", "get_me"], read_only: [],
                unnameable: 0, enumerated: true, status: "", seen_at: at,
                changed: { issue_read: at, issue_write: at } };
const rules = [{ id: 1, server: "mcp-github", tool: "issue_read", action: "allow" },
               { id: 2, server: "mcp-github", tool: "get_me", action: "allow" }];
const choices = m.toolChoices("mcp-github", { "mcp-github": entry }, rules);
console.log(JSON.stringify({
  stamp: t.fmtStamp(at),
  changed: m.toolArgsChanged(entry, "issue_read"),
  unchanged: m.toolArgsChanged(entry, "get_me"),
  inherited: m.toolArgsChanged(entry, "constructor"),
  no_map: m.toolArgsChanged({ tools: ["issue_read"] }, "issue_read"),
  no_entry: m.toolArgsChanged(undefined, "issue_read"),
  exposed: {
    no_entry: m.toolExposed(undefined, "get_me"),
    never_enumerated: m.toolExposed({ ...entry, enumerated: false }, "get_me"),
    listed: m.toolExposed(entry, "get_me"),
    listed_changed: m.toolExposed(entry, "issue_read"),
    unlisted: m.toolExposed(entry, "late"),
    unlisted_cut: m.toolExposed({ ...entry, unnameable: 1 }, "late"),
    listed_cut: m.toolExposed({ ...entry, unnameable: 1 }, "get_me"),
  },
  ruled: choices.ruled,
  unruled: choices.unruled,
  note: choices.note,
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the mcp.js argument-flag tests")
class ToolArgsChangedTests(unittest.TestCase):
    """The flag on a ruled tool whose arguments moved: a plain `allow` on a dispatcher
    covers a method its enum gained, and the rule is not bound to the schema, so the
    rules table and the picker say so."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _ARGS_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the mcp.js probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_the_flag_names_when_the_arguments_changed(self):
        self.assertEqual(self.probe["changed"],
                         f"arguments changed {self.probe['stamp']}")
        self.assertTrue(self.probe["stamp"])

    def test_no_flag_without_a_recorded_change(self):
        for key in ("unchanged", "inherited", "no_map", "no_entry"):
            with self.subTest(case=key):
                self.assertEqual(self.probe[key], "")

    def test_the_picker_flags_only_a_ruled_tool(self):
        # An unruled tool is denied whatever its arguments are; the flag is for the
        # rule that now covers more.
        ruled = {r["tool"]: r["argsChanged"] for r in self.probe["ruled"]}
        self.assertEqual(ruled, {"issue_read": self.probe["changed"], "get_me": ""})
        self.assertEqual([(r["tool"], r["argsChanged"]) for r in self.probe["unruled"]],
                         [("issue_write", "")])

    def test_the_note_names_the_ruled_tool_and_that_a_restart_clears_it(self):
        note = self.probe["note"]
        self.assertIn("The arguments of issue_read changed since the control plane "
                      "started", note)
        self.assertNotIn("issue_write changed", note)

    def test_the_exposed_cell_says_no_only_of_a_complete_list(self):
        self.assertEqual(self.probe["exposed"], {
            "no_entry": "unknown", "never_enumerated": "unknown",
            "listed": "yes", "listed_changed": f"yes — {self.probe['changed']}",
            "unlisted": "no", "unlisted_cut": "unknown", "listed_cut": "yes"})

    def test_the_rules_table_and_the_picker_both_show_it(self):
        src = MCP_JS.read_text()
        rows = _fn_body(src, "renderToolRules()", "")
        picker = _fn_body(src, "renderToolPicker()", "")
        self.assertIn('cell(toolExposed(inventory[row.server], row.tool), "ts");', rows)
        self.assertIn("+ `${item.argsChanged ? `, ${item.argsChanged}` : \"\"}`", picker)


_EXPORT_NAME_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/policy-export.js`).href);
console.log(JSON.stringify({
  // 23:30 UTC on 1 January is 00:30 on the 2nd in Stockholm.
  across: m.exportFileName(Date.UTC(2026, 0, 1, 23, 30)),
  late: m.exportFileName(Date.UTC(2026, 10, 21, 12, 0)),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the export file name tests")
class ExportFileNameTests(unittest.TestCase):
    """The policy export's file name, dated by the page's local day, at an instant
    whose UTC day is another, under the runner's pinned zone."""

    def test_the_name_carries_the_local_date(self):
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _EXPORT_NAME_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the export probe:\n{proc.stderr}")
        self.assertEqual(json.loads(proc.stdout),
                         {"across": "dockade-policy-2026-01-02.json",
                          "late": "dockade-policy-2026-11-21.json"})


#: Every file whose code puts a value in the audit table's `stage` column: the callers
#: of ``store._audit`` and the store's own SQL, the proxy (its rows reach the column
#: through `/authorize` or through ingest) and the gateway's outcome line (ingest).
_STAGE_WRITERS = (*sorted((ROOT / "control-plane").glob("*.py")),
                  ROOT / "proxies" / "egress" / "addon.py",
                  ROOT / "tool-gateway" / "outcomes.py")

#: The stage values that are not literals, by (file, top-level definition, source):
#: each passes on a stage written elsewhere, whose literal the collector reads there.
_STAGE_PASS_THROUGHS = frozenset({
    ("api_authorize.py", "_answer", "req.stage"),           # the proxy's, via /authorize
    ("api_tool.py", "_own_ask", "stage"),                   # its callers' literals
    ("ingest.py", "_egress_row", "_ingest_field(rec.get('stage'))"),  # the proxy's
    ("ingest.py", "_insert_for", "<f-string INSERT INTO audit>"),     # the rows' keys
    ("store.py", "_audit", "?"),                            # its callers' keywords
    ("addon.py", "_authorize", "stage"),                    # its callers' keywords
    ("addon.py", "_fail_closed", "stage"),                  # its decorations' literals
})

_AUDIT_INSERT = re.compile(r"INSERT\s+INTO\s+audit\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\)",
                           re.IGNORECASE)
_AUDIT_INSERT_START = re.compile(r"INSERT\s+INTO\s+audit\s*\(", re.IGNORECASE)


def _stages_in(sources) -> tuple[set[str], list[tuple[str, str, str]]]:
    """Every literal stage in ``sources`` ((file name, text) pairs), and every stage
    value that is not a literal, as (file, top-level definition, source).

    Read from the AST, by five routes: `stage=` keywords, `"stage"` dict keys, the
    stage argument of ``api_tool._own_ask`` and of the proxy's ``_fail_closed``
    decorator, and the `stage` column of an ``INSERT INTO audit`` written in SQL. An
    INSERT built as an f-string cannot be read, so it counts as a non-literal."""
    stages: set[str] = set()
    other: list[tuple[str, str, str]] = []

    def take(where, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            stages.add(node.value)
        else:
            other.append((*where, ast.unparse(node)))

    for name, text in sources:
        for top in ast.parse(text).body:
            where = (name, getattr(top, "name", "<module>"))
            formatted = {id(v) for n in ast.walk(top) if isinstance(n, ast.JoinedStr)
                         for v in n.values}
            for node in ast.walk(top):
                if isinstance(node, ast.keyword) and node.arg == "stage":
                    take(where, node.value)
                elif isinstance(node, ast.Dict):
                    for key, value in zip(node.keys, node.values):
                        if isinstance(key, ast.Constant) and key.value == "stage":
                            take(where, value)
                elif isinstance(node, ast.Call):
                    called = getattr(node.func, "id", getattr(node.func, "attr", None))
                    if called == "_own_ask" and len(node.args) == 4:
                        take(where, node.args[3])
                    elif called == "_fail_closed" and node.args:
                        take(where, node.args[0])
                elif isinstance(node, ast.JoinedStr) and any(
                        isinstance(v, ast.Constant) and _AUDIT_INSERT_START.search(v.value)
                        for v in node.values):
                    other.append((*where, "<f-string INSERT INTO audit>"))
                elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
                      and _AUDIT_INSERT_START.search(node.value)
                      and id(node) not in formatted):
                    sql = _AUDIT_INSERT.search(node.value)
                    columns = [c.strip() for c in sql.group(1).split(",")] if sql else []
                    values = [v.strip() for v in sql.group(2).split(",")] if sql else []
                    if len(columns) != len(values) or "stage" not in columns:
                        other.append((*where, node.value))
                        continue
                    value = values[columns.index("stage")]
                    if re.fullmatch(r"'[^']*'", value):
                        stages.add(value[1:-1])
                    else:
                        other.append((*where, value))
    return stages, other


def _written_stages() -> tuple[set[str], list[tuple[str, str, str]]]:
    """``_stages_in`` over the files that write the audit column."""
    return _stages_in((p.name, p.read_text()) for p in _STAGE_WRITERS)


_STAGE_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/audit.js`).href);
const stages = JSON.parse(process.env.DOCKADE_STAGES);
console.log(JSON.stringify({
  ordinary: m.AUDIT_ORDINARY_STAGE,
  prefixes: stages.map(stage => [stage, m.auditRow({ ts: 1e9, kind: "deny", stage,
                                                     host: "a.example" }).stagePrefix]),
  ingest: stages.filter(stage => stage.startsWith("ingest-"))
                .map(stage => [stage, m.auditRow({ ts: 1e9, kind: "ingest",
                                                   stage }).target]),
}));
"""

#: One source per collection route, and the stage only that route can find in it.
_STAGE_ROUTES = {
    "keyword": ('store._audit("deny", stage="by-keyword")', "by-keyword"),
    "dict key": ('entry = {"ts": 0, "stage": "by-dict-key"}', "by-dict-key"),
    "_own_ask": ('ask = _own_ask(token, client, "claim", "by-own-ask")', "by-own-ask"),
    "_fail_closed": ('@_fail_closed("by-fail-closed", _deny)\ndef hook(flow): pass',
                     "by-fail-closed"),
    "SQL": ('conn.execute("INSERT INTO audit(ts, kind, stage) "\n'
            '             "VALUES (?, \'revoke\', \'by-sql\')", (now,))', "by-sql"),
    "SQL, other spelling": ('conn.execute("insert into audit (ts, stage) "\n'
                            '             "values (?, \'by-sql-lower\')")', "by-sql-lower"),
}


class AuditStageGuardTests(unittest.TestCase):
    """Every stage the control plane, the proxy and the gateway write renders as its
    own prefix through `auditRow`, and the guard can see every stage written: each
    collection route finds what it reads, and every value it cannot read is a named
    pass-through."""

    def test_each_route_collects_its_stage(self):
        for route, (source, stage) in _STAGE_ROUTES.items():
            with self.subTest(route=route):
                self.assertEqual(_stages_in([("synthetic.py", source)]), ({stage}, []))

    def test_a_value_the_collector_cannot_read_is_reported(self):
        for source in ('store._audit("deny", stage=f"tool-{verb}")',
                       'store._audit("deny", stage=STAGE)',
                       'entry = {"stage": kind}',
                       'conn.execute("INSERT INTO audit(ts, stage) VALUES (?, ?)")',
                       'conn.execute(f"INSERT INTO audit(ts, stage) VALUES '
                       '(?, \'{stage}\')")'):
            with self.subTest(source=source):
                stages, other = _stages_in([("synthetic.py", source)])
                self.assertEqual(stages, set())
                self.assertEqual(len(other), 1, other)

    def test_the_collector_finds_the_stages_it_must(self):
        stages, _ = _written_stages()
        self.assertLessEqual({"connect", "http", "sni", "tool-call", "tool-withdraw",
                              "tool-result", "boot-sweep", "tool-policy",
                              "ingest-egress", "ingest-tool", "ingest-loop"}, stages)

    def test_every_non_literal_stage_is_a_named_pass_through(self):
        _, other = _written_stages()
        self.assertEqual(sorted(set(other) - _STAGE_PASS_THROUGHS), [],
                         "a stage reaches the audit column from a value the guard "
                         "cannot read. Make it a literal, extend `_stages_in` to read "
                         "the route it takes, or, if it only passes on a stage written "
                         "elsewhere, name it in _STAGE_PASS_THROUGHS")
        self.assertEqual(sorted(_STAGE_PASS_THROUGHS - set(other)), [],
                         "these pass-throughs no longer exist: drop them")

    def test_every_written_stage_renders_its_own_prefix(self):
        if not _NODE:
            if _STRICT:
                raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS "
                                     "is set")
            self.skipTest("node is not installed")
        stages, _ = _written_stages()
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _STAGE_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "DOCKADE_STAGES": json.dumps(sorted(stages))},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the audit.js probe:\n{proc.stderr}")
        probe = json.loads(proc.stdout)
        # `connect` is suppressed by design, as the ordinary stage, so it is held to
        # the shape alone: read from the source, since the module does not export it.
        shape = re.search(r"const AUDIT_STAGE_SHAPE = /(.*)/;", AUDIT_JS.read_text())
        self.assertIsNotNone(shape, "AUDIT_STAGE_SHAPE moved or changed form")
        for stage, prefix in probe["prefixes"]:
            with self.subTest(stage=stage):
                if stage == probe["ordinary"]:
                    self.assertRegex(stage, shape.group(1))
                    self.assertEqual(prefix, "")
                else:
                    self.assertEqual(prefix, f"{stage} · ")
        # An ingest row has nothing but its stage to name what failed, so each stage
        # ingest writes must give the cell something.
        self.assertTrue(probe["ingest"], "no ingest- stage was collected")
        for stage, target in probe["ingest"]:
            with self.subTest(stage=stage):
                self.assertNotEqual(target, "")


class AuditTableSourceTests(unittest.TestCase):
    """`refreshAudit` and the two row renderers touch the DOM, in `audit.js`, and
    cannot be unit-tested, so the parts of them that would fail SILENTLY are asserted
    against the source — the same approach the dismiss handler and the duplicate badge
    use.

    `self.body` is the poll; `self.rows` and `self.events` are the folded and the raw
    row templates. The shared claims are asserted for BOTH, because the two views
    render the same five columns and the whole reason `eventRow` builds on `auditRow`
    is that they must not be able to disagree."""

    def setUp(self):
        self.src = AUDIT_JS.read_text()
        self.body = re.search(r"async function refreshAudit\(\)\s*\{(.*?)\n\}",
                              self.src, re.S)
        self.assertIsNotNone(self.body, "refreshAudit not found — renamed?")
        self.rows = _fn_body(self.src, "renderGrouped(rows)", "")
        self.events = _fn_body(self.src, "renderEvents(rows)", "")

    def test_the_decisions_table_stamps_the_date_not_only_the_time(self):
        # Forty rows routinely span midnight, and a time-only stamp makes them read
        # as out of order at exactly the moment ordering matters. WHICH formatter this
        # render calls is not reachable from a unit test; the formatters themselves are
        # (see the FormatterTests above), so only the call site needs guarding.
        for view, body in (("folded", self.rows), ("record", self.events)):
            with self.subTest(view=view):
                self.assertIn("fmtStamp(", body)
                self.assertNotIn("fmtTime(", body)

    def test_the_row_carries_the_unambiguous_instant_as_well(self):
        # The visible stamp is LOCAL and states no offset, which is fine on the
        # operator's own screen and not fine once a row is correlated against
        # `make logs-cp` or pasted into an advisory.
        for view, body in (("folded", self.rows), ("record", self.events)):
            with self.subTest(view=view):
                self.assertIn('title="${fmtInstant(a.ts)}"', body)

    def test_a_failed_refresh_keeps_the_rows_and_reports_the_staleness(self):
        # Both halves matter. Clearing on failure would throw away the only data the
        # operator has; not reporting it is the bug being fixed.
        failure, _ = _poll_paths(self.body.group(1))
        self.assertIn("auditFailed = true", failure)
        self.assertIn("renderAuditStatus(", failure)
        # A refusal outranks every other status line, so a failure that kept the last
        # one would show the refusal instead of saying the refresh failed.
        self.assertIn("auditRefused = null", failure)
        self.assertNotIn("setHtml(", failure, "a failed poll must not touch the table")
        for call in ("renderEvents(", "renderGrouped("):
            self.assertNotIn(call, failure)
        # The one thing that clears does nothing once this question has loaded.
        self.assertIn("clearPreviousQuestion(events)", failure)
        clearing = _code(_fn_body(self.src, "clearPreviousQuestion(events)", "")).strip()
        self.assertTrue(clearing.startswith("if (auditLoaded) return;"), clearing)

    def test_the_render_is_inside_the_try_ahead_of_the_success_path(self):
        """A render that throws (`html` refusing a value) has to land in the catch, so
        it reads as a failed refresh over the old rows, not as an unhandled rejection
        under rows shown as current. So the render is the try's, and nothing that
        records a success comes before it."""
        attempt, _, _ = self.body.group(1).partition("catch (e) {")
        _, success = _poll_paths(self.body.group(1))
        self.assertIn("if (events) renderEvents(rows); else renderGrouped(rows);", attempt)
        for call in ("renderEvents(", "renderGrouped("):
            with self.subTest(call=call):
                self.assertNotIn(call, success)
        for name in ("auditFailed = false", "auditLoaded = true", "showMode("):
            with self.subTest(name=name):
                self.assertNotIn(name, attempt.split("if (!res.ok)", 1)[1])

    def test_a_recovered_poll_clears_the_warning_and_re_renders(self):
        # The recovery half, which was asserted for neither table until a mutation of
        # the policy one survived. Both strings appear in the failure path too, so the
        # split at the catch is what makes this about the SUCCESS path.
        _, success = _poll_paths(self.body.group(1))
        self.assertIn("auditFailed = false", success)
        self.assertIn("renderAuditStatus(", success)
        # And the refusal goes once a poll succeeds; kept, it would sit above good rows.
        self.assertIn("auditRefused = null", success)

    def test_a_non_ok_response_is_a_failure_not_a_row_of_json(self):
        # `fetch` does not reject on 4xx/5xx. Without this check a 502 from the relay
        # would flow into .json(), throw somewhere less obvious, or worse parse into
        # something that renders as an empty but SUCCESSFUL list.
        #
        # Matches the STATEMENT, not the substring "res.ok": the policy table's version
        # of this test was satisfied by a comment mentioning the check, and survived a
        # mutation that deleted the check itself.
        self.assertRegex(self.body.group(1), r"if\s*\(!res\.ok\)\s*throw")

    def test_each_cell_renders_the_field_its_header_promises(self):
        """A structural guard over the row template, because the render touches the
        DOM, where no unit test reaches — and two mutations proved value tests
        alone are not enough: moving the stage prefix back onto the decision cell, and
        dropping the host entirely, both left every assertion passing.

        Cell ORDER is the claim: the header row promises time, decision, host, client,
        reason, and nothing else checks that the body agrees."""
        # `<tr[^>]*>` rather than `<tr>`: the row carries a conditional `outage`
        # class now. The attribute region is asserted separately just below, so
        # loosening this does not let arbitrary markup onto the row unnoticed.
        row = re.search(r"return html`\s*<tr([^>]*)>(.*?)</tr>`", self.rows, re.S)
        self.assertIsNotNone(row, "the row template was restructured")
        # A fragment, not a string: `html` refuses a string inside a tag, so a plain
        # ' class="outage"' would fail the whole render on exactly the rows an outage
        # makes. The browser tests draw that branch too (tests/ui-harness/
        # failing-state.test.js, "the outage line and rows").
        self.assertRegex(
            row.group(1),
            r"""^\$\{a\.failClosed \? html` class="outage"` : ""\}$""",
            "the only thing on the row element itself is the outage marker")
        cells = row.group(2).split("<td")[1:]
        self.assertEqual(len(cells), 5, "expected five cells, one per header")
        time_, kind, target, client, detail = cells

        self.assertIn("fmtStamp(a.ts)", time_)
        self.assertIn("fmtInstant(a.ts)", time_)
        # The kind cell holds the kind and NOTHING else. It is the column an
        # operator scans vertically, so a variable-width extra makes it ragged — and
        # the stage does not qualify the kind anyway.
        self.assertIn("a.kind", kind)
        self.assertNotIn("stagePrefix", kind)
        # The stage prefixes the TARGET, reading as the scheme it effectively is.
        self.assertIn("a.stagePrefix", target)
        self.assertIn("${a.target}", target)
        self.assertIn("${a.client}", client)
        # The class qualifies the CLIENT, the same way the stage qualifies the host —
        # it is not a sixth column (asserted above) and it must not drift onto the
        # decision cell, which stays uniform for vertical scanning.
        self.assertIn("a.clientClassPrefix", client)
        self.assertNotIn("clientClassPrefix", kind)
        self.assertIn("${a.reason}", detail)
        # Grouping annotates two cells and must not add a sixth (asserted above): the
        # repeat count sits beside the target it repeats, the span beside the detail,
        # which is the column that already carries explanatory text.
        self.assertIn("a.repeat", target)
        self.assertIn("a.firstTs", detail)
        self.assertNotIn("a.repeat", kind, "the kind column stays uniform")

    def test_the_grouping_annotations_carry_their_own_separators(self):
        """The `denyhttp` lesson, which cost a live debug: a CSS margin produced the
        right pixels and the wrong `textContent`, so a row copied into a ticket read as
        one word. A decisions table exists to be quotable evidence, so the space and
        the separator are part of the escaped VALUE, never styling."""
        self.assertIn('${" " + a.repeat}', self.rows)
        self.assertIn('first seen ${fmtStamp(a.firstTs)}', self.rows)

    def test_the_first_seen_separator_appears_only_when_it_separates(self):
        """A separator with nothing on its left is not a separator, it is a bullet the
        row starts with — and a successful outcome has an EMPTY reason by design (the
        only thing left to say would be the reply's own text, which is content and
        belongs in the gateway's file, not the store). So the common case rendered
        `· first seen …` with a leading dot and nothing before it.

        Asserted against the source, like its sibling above, because the branch lives
        inside `renderGrouped` — which touches the DOM and cannot be called from
        here."""
        self.assertIn('${a.reason ? " · " : ""}first seen', self.rows)
        # fmtStamp, not fmtTime: a group's span can cover days (the scan behind it is
        # bounded by event count, not by a window), so a bare time reads as today.
        self.assertNotIn("fmtTime(a.firstTs)", self.rows)
        # The record view folds nothing, so a repeat count there would be a "1x" on
        # every row — the annotation exists to mark the exception, not the rule.
        self.assertNotIn("a.repeat", self.events)

    def test_the_who_column_is_rendered_and_escaped(self):
        # The client, and under it the actor, whose title is the full `_actor` string:
        # self-reported fields and all, so it is escaped like everything else here.
        for view, body in (("folded", self.rows), ("record", self.events)):
            with self.subTest(view=view):
                self.assertIn("${a.client}", body)
                self.assertIn('title="${a.actorTitle}">${a.actor}', body)
        # Scoped to the decisions SECTION, not the first <thead> in the file — the
        # policy table also has one, and a reordering of the two sections would
        # otherwise silently point this assertion at the wrong table.
        section = re.search(r'<section id="view-audit".*?</section>',
                            INDEX_HTML.read_text(), re.S)
        self.assertIsNotNone(section, "the audit section was renamed")
        self.assertIn("<th>who</th>", section.group(0),
                      "the column exists in the body but has no header")

    def test_the_record_table_body_agrees_with_its_header(self):
        """Same guard as the folded table above, for the view that carries the request.
        A header/body mismatch here shifts every cell one place left, which puts the
        URL under `client` — and an audit row that misattributes a request is worse
        than one that fails to render."""
        section = re.search(r'<table id="audit-events-table".*?</table>',
                            INDEX_HTML.read_text(), re.S)
        self.assertIsNotNone(section, "the record table was renamed")
        headers = [h.strip() for h in re.findall(r"<th>(.*?)</th>", section.group(0))]
        self.assertEqual(headers, ["time", "kind", "target", "who", "request",
                                   "detail"])
        row = re.search(r"return html`\s*<tr([^>]*)>(.*?)</tr>`", self.events, re.S)
        self.assertIsNotNone(row, "the record row template was restructured")
        # A fragment, as on the folded table's row.
        self.assertRegex(row.group(1),
                         r"""^\$\{a\.failClosed \? html` class="outage"` : ""\}$""")
        cells = row.group(2).split("<td")[1:]
        self.assertEqual(len(cells), len(headers),
                         "the record table body and header disagree on cell count")
        # The request cell is the fifth, and it is escaped — this is the one
        # agent-controlled unbounded string the page renders outside an approval card.
        self.assertIn("<code>${a.request}</code>", cells[4])
        self.assertIn("a.stagePrefix", cells[2])
        self.assertIn("a.clientClassPrefix", cells[3])

    def test_the_policy_intro_says_how_a_seed_rule_changes(self):
        section = re.search(r'<section id="view-policy".*?</section>',
                            INDEX_HTML.read_text(), re.S)
        self.assertIsNotNone(section, "the policy section was renamed")
        intro = re.search(r'<div class="empty">(.*?)</div>', section.group(0), re.S)
        self.assertIsNotNone(intro, "the policy intro is missing")
        words = " ".join(re.sub(r"</?code>", "", intro.group(1)).split())
        self.assertTrue(words.endswith(
            f" operator rules can be revoked here, seed rules cannot. "
            f"{SEED_RULE_CHANGE}"), words)

    def test_the_policy_table_body_agrees_with_its_header(self):
        """Same guard as the decisions table above, for the table that shows STANDING
        policy. It matters more here since the class column landed: without it two
        rules for one pattern with opposite actions read as a contradiction rather
        than as two scoped rules, and a header/body mismatch would shift every cell
        one place left — putting the class under `source` and reading as ordinary
        data rather than as a broken table."""
        html = INDEX_HTML.read_text()
        section = re.search(r'<section id="view-policy".*?</section>', html, re.S)
        self.assertIsNotNone(section, "the policy section was renamed")
        table = re.search(r"<table>.*?</table>", section.group(0), re.S)
        self.assertIsNotNone(table, "the egress policy table is missing")
        headers = re.findall(r"<th>(.*?)</th>", table.group(0), re.S)
        self.assertEqual([h.strip() for h in headers],
                         ["action", "pattern", "matches", "for", "source", "added",
                          ""])
        # The row template is built in `refreshRules`, and the `for` cell has to be
        # the fourth — between the wildcard scope and the source.
        body = re.search(r"setHtml\(document\.getElementById\(\"rules\"\)"
                         r".*?return html`<tr>(.*?)</tr>`", EGRESS_RULES_JS.read_text(),
                         re.S)
        self.assertIsNotNone(body, "the policy row template was restructured")
        cells = body.group(1).split("<td")[1:]
        self.assertEqual(len(cells), len(headers),
                         "the policy table body and header disagree on cell count")
        self.assertIn("${r.action}</span>", cells[0])
        self.assertIn("<code>${r.pattern}</code>", cells[1])
        self.assertIn("${r.scope}", cells[2])
        self.assertIn("r.client_class", cells[3])
        self.assertIn("${r.source}", cells[4])
        self.assertIn("fmtStamp(r.created_at)", cells[5])
        self.assertIn("${control}", cells[6])


class RecordViewWiringSourceTests(unittest.TestCase):
    """The filter and paging wiring lives in `audit.js`, and each property below fails
    SILENTLY if it is dropped — the page keeps rendering a table of real decisions,
    which is exactly what makes a wrong one hard to notice."""

    def setUp(self):
        self.src = AUDIT_JS.read_text()
        self.refresh = re.search(r"async function refreshAudit\(\)\s*\{(.*?)\n\}",
                                 self.src, re.S)
        self.assertIsNotNone(self.refresh, "refreshAudit not found — renamed?")

    def test_a_filter_change_resets_the_page_position(self):
        """A cursor is a position in ONE result set. Kept across a filter change it
        points into a list that no longer exists, so the operator lands on an arbitrary
        page of the thing they just narrowed — with rows on screen, which reads as an
        answer rather than as a bug."""
        changed = re.search(r"function filtersChanged\(immediate\)\s*\{(.*?)\n\}",
                            self.src, re.S)
        self.assertIsNotNone(changed, "filtersChanged not found — renamed?")
        self.assertIn("resetPaging()", changed.group(1))
        # Every control goes through it, including the mode switch: the two views page
        # differently, so carrying a cursor across the switch is the same mistake.
        for control in ("auditQEl", "auditKindEl", "auditWindowEl", "auditEveryEl"):
            with self.subTest(control=control):
                self.assertRegex(self.src, rf"{control}[^;]*?filtersChanged\(",
                                 f"{control} must go through filtersChanged, or its "
                                 f"change leaves the page position stale")

    def test_the_record_view_sends_the_cursor_it_is_paging_with(self):
        # Without `before`, "older" re-fetches page 1: the buttons work, the table
        # changes nothing, and the pager's label says the reader has moved.
        self.assertRegex(self.refresh.group(1),
                         r"before:\s*events\s*\?\s*auditCursors\[auditPage - 1\]")

    def test_a_page_past_the_end_of_the_record_snaps_back(self):
        """`make audit-prune` deletes rows a cursor still points at, so an empty page is
        reachable with nobody doing anything wrong — and it renders as "nothing here"
        for a record that is not empty, which is the one claim this view must never
        make."""
        self.assertRegex(
            self.refresh.group(1),
            r"if \(events && !rows\.length && auditPage > 0\) \{\s*\n\s*resetPaging\(\);")

    def test_clearing_the_filters_leaves_the_view_switch_alone(self):
        """"Clear filters" clears filters. The glance/record switch selects WHICH record
        the filters narrow, so resetting it would answer a question nobody asked — and
        would silently drop an operator out of the history they were reading."""
        handler = re.search(r"auditClearEl\.addEventListener\(.*?\n  \}\);",
                            self.src, re.S)
        self.assertIsNotNone(handler, "the clear handler moved")
        self.assertNotIn("auditEveryEl", handler.group(0))

    def test_the_two_views_are_fetched_from_two_literal_paths(self):
        """The relay allowlist is matched against the literal each `fetch` begins with,
        so a path assembled from a ternary is one the cross-file guard cannot see — and
        that guard is the only thing between a new route and a 403 an operator finds by
        loading the page."""
        for path in ("/api/audit?", "/api/audit/events?"):
            with self.subTest(path=path):
                self.assertIn(f"fetch(`{path}", self.refresh.group(1))

    def test_only_one_of_the_two_truncation_stories_is_told_at_a_time(self):
        # The glance truncates and says so with the coverage line; the record pages and
        # says so with the pager. Showing both would have them contradict each other,
        # since they measure different things.
        body = self.refresh.group(1)
        self.assertRegex(body, r"renderCoverage\(events \?")
        self.assertRegex(body, r"auditPagerEl\.hidden = !events")


class McpTabStartupSourceTests(unittest.TestCase):
    """The Tools tab's one-off loads run at startup, not when the SSE stream opens.

    They sat inside `es.onopen` from #41 to here, under a comment saying "once", so
    with the stream down at page load the servers, rules and pins never loaded at all
    — the tab read as empty policy rather than as unloaded. The pending queue needs
    the stream; nothing in this tab does."""

    LOADS = ("refreshServers();", "refreshToolRules();", "refreshInventory();",
             "refreshToolPins();")

    def setUp(self):
        self.src = APP_JS.read_text()

    def test_the_stream_opening_does_not_load_the_mcp_tab(self):
        onopen = re.search(r"onOpen:\s*\(\) => \{(.*?)\n    \},", self.src, re.S)
        self.assertIsNotNone(onopen, "mountStream onOpen handler not found — did it move?")
        for call in self.LOADS:
            with self.subTest(call=call):
                self.assertNotIn(call, onopen.group(1))
        self.assertNotIn("mcp.js", _imports(STREAM_JS.read_text()))

    def test_the_page_loads_the_mcp_tab_at_startup(self):
        # Between `connectStream();` and the first poll timer: the startup calls.
        startup = self.src.split("\n  connectStream();\n", 1)[1].split("setInterval", 1)[0]
        for call in self.LOADS:
            with self.subTest(call=call):
                self.assertIn(f"\n  {call}", startup)


class PollGatingSourceTests(unittest.TestCase):
    """The poll wiring lives at the bottom of `start()` and cannot be unit-tested, so
    the properties that would fail silently are asserted against the source.

    Silently is the operative word for all four: a poller that stops in a hidden tab
    and never resumes looks exactly like a quiet system; an ungated poller costs a
    COUNT(*) every four seconds forever and shows no symptom at all; a poll that loses
    its view gate does work no view reads, and one gated on too few views leaves the
    others stale; and a gated SSE stream would drop approval arrivals while a hold burns
    its ~120s fuse, surfacing only as a request the operator never saw and the agent was
    denied for.

    The polls are derived from every `setInterval` in every page module, so a new one is
    checked without being listed here. Each poll has one form, which `_polls` reads."""

    #: The intervals that poll nothing and run in a hidden tab on purpose: the module, a
    #: function the interval calls, and why it is not gated.
    UNGATED_TIMERS = (
        ("app.js", "updateCountdowns",
         "the one-second tick redraws from deadlines already on the page and sweeps "
         "departed cards; it fetches no list"),
        ("stream.js", "shouldRetire",
         "the watchdog reconnects a silent approvals stream, which is not gated either"),
    )

    #: The polls that run only under some views, and those views: the ones that read what
    #: the poll fetches. Declared, since which views those are is a design choice.
    VIEW_GATED: ClassVar[dict[str, set[str]]] = {
        "refreshInventory": {"tools", "approvals"}}

    _VIEW = r'current === "[\w-]+"'
    _VIEWS = rf"{_VIEW}(?: \|\| {_VIEW})*"
    #: Several views need their parentheses: without them `&&` binds first, and the later
    #: views would poll a hidden tab.
    _POLL = (rf"\(\) => \{{ if \(visible\(\)(?: && (?:{_VIEW}|\({_VIEWS}\)))?\) "
             r"refresh\w+\(\); \}")
    _CATCH_UP = rf"(?:if \({_VIEWS}\) )?refresh\w+\(\);"

    def setUp(self):
        self.src = APP_JS.read_text()

    def _refresh(self, js: str) -> tuple[str, set[str]]:
        """What one gated refresh calls, and the views it is gated on."""
        return (re.search(r"refresh\w+", js)[0],
                set(re.findall(r'current === "([^"]+)"', js)))

    def _intervals(self) -> list[tuple[str, str]]:
        """Each `setInterval` of the page: its module and its first argument."""
        out = []
        for module, js in _module_texts().items():
            code = _code(js)
            calls = [m.end() for m in re.finditer(r"\bsetInterval\(", code)]
            # Every mention in the live code must be one of those calls. `_code` keeps a
            # comment that follows code on its line, and strings; an alias or another
            # spelling of the call is one it does not find.
            self.assertEqual(
                len(calls), len(re.findall(r"\bsetInterval\b", _code_outside_literals(js))),
                f"{module} has a `setInterval(` in a string or in a comment after code, "
                f"which this guard would read as live, or a setInterval that is not called "
                f"directly, which it would miss: reword the mention, give the comment its "
                f"own line, or call `setInterval(…)` by that name")
            out += [(module, _argument(code, i)) for i in calls]
        return out

    def _polls(self) -> dict[str, set[str]]:
        """Each poll and the views it is gated on, empty for one that runs under every
        view. Fails on an interval that is neither a gated poll nor in
        `UNGATED_TIMERS`, and on an entry there that is not exactly one interval."""
        polls: dict[str, set[str]] = {}
        timers = []
        for module, arg in self._intervals():
            if re.search(r"\brefresh\w+", arg):
                self.assertIsNotNone(
                    re.fullmatch(self._POLL, arg),
                    f"{module} polls without the one form this guard reads, `() => {{ if "
                    f"(visible()) refreshX(); }}`, or with `&& (current === \"view\" || "
                    f"…)` after `visible()`. Keep that form, so that nothing polls a tab "
                    f"nobody is looking at, or extend this guard with a reason: {arg}")
                name, views = self._refresh(arg)
                self.assertNotIn(name, polls, f"two intervals poll {name}")
                polls[name] = views
                continue
            timer = [(m, call) for m, call, _ in self.UNGATED_TIMERS
                     if m == module and re.search(rf"\b{call}\(", arg)]
            self.assertTrue(
                timer, f"{module} has an interval that calls no refresh… function and is "
                       f"not in UNGATED_TIMERS. Gate it as a poll, or list it there with "
                       f"the reason it runs in a hidden tab: {arg}")
            timers += timer
        self.assertEqual(sorted(timers), sorted((m, c) for m, c, _ in self.UNGATED_TIMERS),
                         "an entry of UNGATED_TIMERS is not exactly one interval")
        return polls

    def test_an_argument_is_read_to_the_end_of_its_own_brackets(self):
        for js, argument in (
                ('() => { f("a)", [1, 2]); }, 9)', '() => { f("a)", [1, 2]); }'),
                ("() => { let a = 1, b; }, 9)", "() => { let a = 1, b; }"),
                ("[1, 2], 9)", "[1, 2]"),
                ("f )", "f"),
                ("a // it's (\n  + b, 9)", "a + b")):
            with self.subTest(js=js):
                self.assertEqual(_argument(js, 0), argument)
        for js in ("f(a)", "a // b)"):
            with self.subTest(js=js), \
                 self.assertRaisesRegex(AssertionError, "the JS scan lost its place"):
                _argument(js, 0)

    def test_every_poll_is_gated_on_tab_visibility(self):
        """`_polls` fails on a poll that is not. The floor is today's count, so that a
        reader which finds too little cannot pass."""
        self.assertGreaterEqual(len(self._polls()), 6, "polls are missing")

    def test_view_gated_polls_are_gated_on_their_views(self):
        """Equality, so that a poll given a view gate fails as well: the rules poll must
        run under every view, since it feeds the Policy tab's badge."""
        self.assertEqual({name: views for name, views in self._polls().items() if views},
                         self.VIEW_GATED,
                         "the polls' view gates are not those VIEW_GATED declares: restore "
                         "the gate, or update VIEW_GATED if the views that read the poll "
                         "changed")

    def test_the_approvals_stream_is_not_gated(self):
        """Deliberately the exception. A hold blocks the agent and default-denies when
        its window elapses, so arrivals must keep landing whether or not the tab is in
        front — the title prefix is how they get noticed. Asserted because "gate the
        pollers" reads like advice that ought to apply to everything."""
        self.assertRegex(self.src, r"\n  connectStream\(\);",
                         "the stream is no longer started unconditionally")
        self.assertNotRegex(self.src, r"if \(visible\(\)\) connectStream\(\)")

    def test_returning_to_the_tab_refreshes_immediately(self):
        """Without this the operator faces up to four seconds of stale data at exactly
        the moment their attention returns — and unlabelled stale, because the
        staleness wording is for a FAILED poll, not a skipped one.

        The polls are derived from the intervals, so a new one cannot be added there and
        forgotten here. Each is caught up under the views it polls under: fewer would
        leave a view stale, and more would fetch what no view reads. The handler may hold
        nothing but refreshes, so that nothing ahead of them can return early."""
        code = _code(self.src)
        handlers = [m.end() for m in
                    re.finditer(r'addEventListener\("visibilitychange",', code)]
        self.assertEqual(len(handlers), 1, "not one visibilitychange handler in app.js")
        handler = _argument(code, handlers[0])
        block = re.fullmatch(
            rf"\(\) => \{{ if \(visible\(\)\) \{{ ((?:{self._CATCH_UP} )+)\}} \}}", handler)
        self.assertIsNotNone(
            block, f"the visibilitychange handler is not one `if (visible())` block of "
                   f"`refreshX();` and `if (current === \"view\" || …) refreshX();`. Keep "
                   f"that form, or extend this guard with a reason: {handler}")
        caught_up = [self._refresh(s) for s in re.findall(self._CATCH_UP, block[1])]
        for name, views in self._polls().items():
            with self.subTest(poll=name):
                self.assertEqual([v for n, v in caught_up if n == name], [views],
                                 f"{name} is skipped while the tab is hidden but not caught "
                                 f"up, once and under the same views, when it comes back")

    def test_an_unknown_visibility_state_keeps_polling(self):
        # Fail toward the OLD behaviour: a host without the API must not silently stop
        # updating the page. holds.js keeps its own copy, for the hold notices, which
        # must read an unknown state the same way.
        for path in (APP_JS, HOLDS_JS):
            with self.subTest(module=path.name):
                self.assertRegex(
                    path.read_text(),
                    r'visible = \(\) => document\.visibilityState !== "hidden"')


_WATCHDOG_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/stream.js`).href);
const N = m.STREAM_SILENT_MS;
console.log(JSON.stringify({
  helper: typeof m.shouldRetire,
  heartbeat_ms: m.HEARTBEAT_MS,
  silent_ms: N,
  // Nothing heard since connecting at 1000: timed from the connect.
  unheard_short: m.shouldRetire(1000, 1000 + N - 1, true),
  unheard_at: m.shouldRetire(1000, 1000 + N, true),
  // An event at 50000.
  heard_just_under: m.shouldRetire(50000, 50000 + N - 1, true),
  heard_at: m.shouldRetire(50000, 50000 + N, true),
  // Closed, its retry pending: never, however long the silence.
  not_outstanding: [0, N - 1, N, 10 * N].map(t => m.shouldRetire(0, t, false)),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the stream watchdog tests")
class StreamWatchdogTests(unittest.TestCase):
    """`shouldRetire`, the watchdog's decision: a connection still outstanding that
    has been silent for `STREAM_SILENT_MS` is retired and reconnected. A stalled
    stream fires no error, so this is what turns the lamp red for it."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _WATCHDOG_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir())},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the watchdog probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_the_helper_is_exported(self):
        self.assertEqual(self.probe["helper"], "function")

    def test_a_connection_never_heard_from_is_timed_from_its_connect(self):
        self.assertFalse(self.probe["unheard_short"])
        self.assertTrue(self.probe["unheard_at"])

    def test_an_event_restarts_the_silence(self):
        self.assertFalse(self.probe["heard_just_under"])
        self.assertTrue(self.probe["heard_at"])

    def test_nothing_outstanding_is_never_retired(self):
        # Acting with a retry pending would clear it and arm a longer one, on every
        # tick of a backoff past the threshold: a reconnect postponed forever.
        self.assertEqual(self.probe["not_outstanding"], [False] * 4)

    def test_the_threshold_is_fifteen_heartbeats(self):
        self.assertEqual(self.probe["silent_ms"], 15 * self.probe["heartbeat_ms"])

    def test_the_heartbeat_is_the_servers_tick(self):
        # The JS is in milliseconds, the Python in seconds.
        self.assertEqual(self.probe["heartbeat_ms"],
                         1000 * _module_constant(_API_APPROVALS, "STREAM_TICK_S"))

    def test_the_threshold_clears_a_slow_legitimate_tick(self):
        # The sleep, plus a payload build that takes holds._LOCK twice, each able to
        # wait out the store's busy timeout: slower than that, holds are stalled too.
        tick = _module_constant(_API_APPROVALS, "STREAM_TICK_S")
        busy = _connect_timeout(_STORE)
        self.assertGreater(self.probe["silent_ms"], 1000 * (tick + 2 * busy))


_STREAM_DOWN_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/stream.js`).href);
const D = m.STREAM_DOWN_DWELL_MS;
const due = (permission, up, raised, now) =>
  m.streamDownNoticeDue(permission, up, 5000, now, raised);
// The instant of each reconnect after a 502, counted from it: the sums of the delays.
const retries = [];
for (let i = 0, at = 0; i < 6; i++) retries.push(at += m.backoffDelay(i));
console.log(JSON.stringify({
  helper: typeof m.streamDownNoticeDue,
  dwell_ms: D,
  retries,
  // Down since 5000, granted, none raised yet.
  short: due("granted", false, false, 5000 + D - 1),
  at: due("granted", false, false, 5000 + D),
  long_after: due("granted", false, false, 5000 + 10 * D),
  up: [D, 10 * D].map(t => due("granted", true, false, 5000 + t)),
  raised: [D, 10 * D].map(t => due("granted", false, true, 5000 + t)),
  not_granted: ["default", "denied", "unavailable"]
    .map(p => due(p, false, false, 5000 + D)),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the stream-down notice tests")
class StreamDownNoticeTests(unittest.TestCase):
    """`streamDownNoticeDue`, whether the page raises its notice that it cannot see
    approvals: granted, the stream down for `STREAM_DOWN_DWELL_MS`, and none raised in
    this outage yet. The dwell is what keeps a backend restart from notifying."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _STREAM_DOWN_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir())},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the stream-down probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_the_helper_is_exported(self):
        self.assertEqual(self.probe["helper"], "function")

    def test_due_at_the_dwell_and_not_a_millisecond_short(self):
        self.assertFalse(self.probe["short"])
        self.assertTrue(self.probe["at"])
        self.assertTrue(self.probe["long_after"])

    def test_never_while_the_stream_is_up(self):
        self.assertEqual(self.probe["up"], [False] * 2)

    def test_never_twice_in_one_outage(self):
        self.assertEqual(self.probe["raised"], [False] * 2)

    def test_only_with_notifications_granted(self):
        self.assertEqual(self.probe["not_granted"], [False] * 3)

    def test_the_dwell_falls_between_the_fifth_and_sixth_reconnect(self):
        # Past the fifth, so a restart that reconnect rides out never notifies; short of
        # the sixth, so an outage that outlasts the fifth is reported before the sixth
        # could end it, rather than a moment before the reconnect that withdraws it.
        retries = self.probe["retries"]
        self.assertLess(retries[4], self.probe["dwell_ms"])
        self.assertLess(self.probe["dwell_ms"], retries[5])


_API_APPROVALS = ROOT / "control-plane" / "api_approvals.py"
_STORE = ROOT / "control-plane" / "store.py"


def _module_constant(path: Path, name: str):
    """A module-level `name = <literal>` in `path`, read without importing it."""
    for node in ast.parse(path.read_text()).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{path.name} has no module-level {name}")


def _connect_timeout(path: Path) -> float:
    """The `timeout=` of the one `sqlite3.connect` call in `path`."""
    timeouts = [kw.value for node in ast.walk(ast.parse(path.read_text()))
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "sqlite3"
                for kw in node.keywords if kw.arg == "timeout"]
    if len(timeouts) != 1:
        raise AssertionError(f"expected one sqlite3.connect(timeout=…) in {path.name}, "
                             f"found {len(timeouts)}")
    return ast.literal_eval(timeouts[0])


class StreamWatchdogSourceTests(unittest.TestCase):
    """The watchdog's wiring lives in `stream.js`, so what would fail silently is
    asserted on the source: a gated watchdog stops in a hidden tab, which is where a
    hold is most likely to burn unseen; a green lamp on open shows a stream that sends
    headers and nothing else as live; and a backoff reset on open retries a backend
    that accepts and never delivers every 16 s forever."""

    def setUp(self):
        self.src = _code(STREAM_JS.read_text())

    def _watchdog(self) -> str:
        m = re.search(r"setInterval\(\(\) => \{((?:(?!setInterval)[\s\S])*?shouldRetire"
                      r"[\s\S]*?)\}, (\w+)\);", self.src)
        self.assertIsNotNone(m, "the watchdog interval is gone")
        self.assertEqual(m.group(2), "HEARTBEAT_MS")
        return m.group(1)

    def test_the_watchdog_is_not_gated_on_visibility(self):
        self.assertNotIn("visible()", self._watchdog())

    def test_outstanding_is_read_from_the_connection(self):
        body = self._watchdog()
        self.assertRegex(body, r"const outstanding = es !== null && "
                               r"es\.readyState !== EventSource\.CLOSED;")
        self.assertRegex(body, r"shouldRetire\(lastHeard, performance\.now\(\), "
                               r"outstanding\)")
        self.assertNotIn("retryTimer", body)

    def test_open_is_not_delivery(self):
        onopen = re.search(r"es\.onopen = \(\) => \{([\s\S]*?)\n  \};", self.src)
        self.assertIsNotNone(onopen, "es.onopen is gone")
        self.assertNotRegex(onopen.group(1), r"streamUp\s*=")
        self.assertNotRegex(onopen.group(1), r"\battempt\b")
        self.assertRegex(onopen.group(1), r"\bonOpenHandler\(\);")

    def test_the_lamp_goes_green_only_on_the_edge(self):
        # Not once a second: a heartbeat on a live stream redraws nothing.
        sets = re.findall(r"streamUp = true", self.src)
        guarded = re.findall(r"if \(!streamUp\) \{\s*streamUp = true;", self.src)
        self.assertEqual(len(sets), 1)
        self.assertEqual(len(guarded), 1)

    def test_a_retry_closes_the_connection_first(self):
        # Left open, a retired stream stays outstanding: every tick retires it again
        # and clears the pending retry, so it never reconnects.
        retry = re.search(r"function retry\(why\) \{([\s\S]*?)\n\}", self.src)
        self.assertIsNotNone(retry, "retry() is gone")
        self.assertRegex(retry.group(1), r"^\s*es\.close\(\);")

    def test_delivery_resets_the_backoff(self):
        # On the edge with the lamp: a stream that came back retries from 1 s the next
        # time, not from wherever the last outage left the backoff.
        heard = re.search(r"function heard\(\) \{([\s\S]*?)\n\}", self.src)
        self.assertIsNotNone(heard, "heard() is gone")
        self.assertRegex(heard.group(1),
                         r"if \(!streamUp\) \{\s*streamUp = true;\s*attempt = 0;")

    def test_every_event_records_liveness(self):
        self.assertRegex(self.src, r'es\.addEventListener\("heartbeat", heard\);')
        self.assertRegex(self.src,
                         r'es\.addEventListener\("pending", e => \{\s*heard\(\);')
        heard = re.search(r"function heard\(\) \{([\s\S]*?)\n\}", self.src)
        self.assertIsNotNone(heard, "heard() is gone")
        self.assertRegex(heard.group(1), r"^\s*lastHeard = performance\.now\(\);")

    def test_a_connection_is_timed_from_its_connect(self):
        connect = re.search(r"function connectStream\(\) \{([\s\S]*?)\n\}", self.src)
        self.assertIsNotNone(connect, "connectStream() is gone")
        self.assertRegex(connect.group(1),
                         r'es = new EventSource\("/approvals/stream"\);\s*'
                         r"lastHeard = performance\.now\(\);")

    def test_both_error_and_silence_mark_the_stream_lost(self):
        self.assertRegex(self._watchdog(), r"\bstreamLost\(\);")
        onerror = re.search(r"es\.onerror = \(\) => \{([\s\S]*?)\n  \};", self.src)
        self.assertIsNotNone(onerror, "es.onerror is gone")
        self.assertRegex(onerror.group(1), r"^\s*streamLost\(\);")


class NotificationWiringSourceTests(unittest.TestCase):
    """The notification plumbing is DOM code, in holds.js's `mountNotify` half and in
    its `renderPending`, so what the pure helpers cannot cover is asserted
    against the source, for the hold notices; the stream-down notice's wiring has its
    tests in a browser, `failing-state.test.js`.

    All three failures here are silent ones. A permission requested outside a click is
    refused by Firefox and Safari and never asked again — with no error, and a button
    that has already hidden itself. A hold's notice raised from anything but
    `diffPending`'s arrivals would re-fire for holds already on screen on every push.
    And a hold's notice that is never closed keeps asking for a decision that has
    already default-denied, which is worse than the notification not existing."""

    def setUp(self):
        self.holds = HOLDS_JS.read_text()
        self.render = _fn_body(self.holds,
                               "renderPending(list, withdrawn, grants, grantedCut)", "")

    def test_permission_is_requested_only_from_a_click(self):
        asked = re.findall(r"Notification\.requestPermission\(",
                           "\n".join(_module_texts().values()))
        self.assertEqual(len(asked), 1,
                         "permission is requested from more than one place; only the "
                         "button's click carries the user gesture the API needs")
        click = re.search(r'notifyEl\.addEventListener\("click"[\s\S]*?\n  \}\);',
                          self.holds)
        self.assertIsNotNone(click, "the notify button's click handler is gone")
        self.assertIn("Notification.requestPermission(", click.group(0))

    def test_the_notice_rides_the_same_arrivals_as_the_announcement(self):
        # `add` is diffPending's, so it is already empty for holds that survived a
        # stream reconnect — the cards map outlives the connection. Nothing else in
        # the page knows which approvals are NEW.
        body = self.render
        self.assertIn("notifyArrivals(add, list.length)", body)
        self.assertIn("pendingAnnouncement(add, list.length)", body)

    def test_a_departed_hold_takes_its_notice_with_it(self):
        # In the `gone` loop, not in the resolve handler: the operator's own click is
        # the one departure they already know about. The two that matter are a resolve
        # from elsewhere and the expiry that default-denied.
        gone = re.search(r"for \(const id of gone\) \{[\s\S]*?\n  \}", self.render)
        self.assertIsNotNone(gone, "the departure loop is gone — restructured?")
        self.assertIn("closeNotice(id)", gone.group(0))

    def test_the_first_render_primes_rather_than_notifies(self):
        self.assertRegex(self.holds, r"\nlet notifyPrimed = false;")
        self.assertIn("notifyPrimed = true", _fn_body(self.holds, "primeNotices()", ""))
        self.assertIn("primeNotices()", self.render)

    def test_the_secure_context_check_survives(self):
        """Dropping it does nothing visible on 127.0.0.1 — which is where this is
        developed — and silently leaves an operator on another origin with a button
        that asks for a permission the browser will not grant."""
        self.assertIn("window.isSecureContext", self.holds)


class LeaseTableSourceTests(unittest.TestCase):
    """`refreshLeases` is the third polled list, and it inherits the trap the other two
    each fell into once: a failure path that blanks the table or says nothing.

    It matters more here than on either of them. This table's subject is what is being
    allowed AT THIS MOMENT, so an empty one reads as "nothing is granted" — the
    reassuring answer, and the wrong one when what actually happened is that the page
    stopped being able to tell."""

    def setUp(self):
        self.src = LEASES_JS.read_text()
        self.body = _fn_body(self.src, "refreshLeases()", "")
        self.row = _fn_body(self.src, "leaseRow(r, member, groupKey, open)", "")

    def test_a_failed_refresh_keeps_the_rows_and_reports_the_staleness(self):
        body = self.body
        failure, _ = _poll_paths(body)
        self.assertIn("leasesFailed = true", failure)
        self.assertIn("renderLeasesStatus(", failure)
        self.assertNotIn("setHtml(", failure, "a failed poll must not touch the table")
        self.assertNotRegex(
            body, r"catch\s*\([^)]*\)\s*\{\s*/\*[^*]*\*/\s*\}",
            "the failure path is a comment, not a reported state")

    def test_a_non_ok_response_is_a_failure_not_a_row_of_json(self):
        self.assertRegex(self.body, r"if\s*\(!res\.ok\)\s*throw")

    def test_the_render_is_inside_the_try_ahead_of_the_success_path(self):
        # As the decisions table's twin: a render that throws is a failed refresh.
        attempt, _, _ = self.body.partition("catch (e) {")
        _, success = _poll_paths(self.body)
        self.assertIn("setHtml(leasesEl, html`", attempt)
        self.assertNotIn("setHtml(", success)
        for name in ("leasesFailed = false", "leasesById =", "leasesCountEl"):
            with self.subTest(name=name):
                self.assertNotIn(name, attempt)

    def test_each_cell_renders_the_field_its_header_promises(self):
        summary = re.search(r'const summary = html`<tr class="lease-group">(.*?)`;',
                            self.body, re.S)
        self.assertIsNotNone(summary, "the group summary row is gone — renamed?")
        cells = summary.group(1).split("<td")[1:]
        self.assertEqual(len(cells), 5)
        self.assertIn("<code>${g.domain}</code>", cells[0])
        self.assertIn("${g.clientClass}", cells[1])
        self.assertIn("${cd.text}", cells[2])
        row = re.search(r"return html`<tr([^>]*)>(.*?)</tr>`", self.row, re.S)
        self.assertIsNotNone(row, "the lease row template was restructured")
        # Fragments, not strings: `html` refuses a string inside a tag, so either would
        # fail the whole render, the first on exactly the rows a group draws.
        self.assertRegex(
            row.group(1),
            r'^\$\{member \? html` class="lease-member" data-group="\$\{groupKey\}"` : ""\}'
            r'\s+\$\{member && !open \? html`hidden` : ""\}$')
        cells = row.group(2).split("<td")[1:]
        self.assertEqual(len(cells), 5)
        self.assertIn("<code>${r.host}</code>", cells[0])
        self.assertIn("${r.client_class", cells[1])
        self.assertIn("${cd.text}", cells[2])
        self.assertIn("${shortActor(r.granted_by)}", cells[3])
        self.assertIn('data-lease="${String(r.id)}"', cells[4])

    def test_a_recovered_poll_clears_the_warning_and_re_renders(self):
        _, success = _poll_paths(self.body)
        self.assertIn("leasesFailed = false", success)
        self.assertIn("renderLeasesStatus(", success)

    def test_the_countdowns_do_not_depend_on_the_poll(self):
        """The rows carry their own absolute deadline so the one-second tick can rewrite
        just the countdown cells. Rebuilding the table on that tick instead would drop a
        click landing on a revoke button at the moment it fired — which is exactly when
        an operator is most likely to be pressing one."""
        body = _fn_body(self.src, "updateLeaseCountdowns()", "")
        self.assertIn("dataset.expires", body)
        self.assertNotIn("innerHTML", body)
        self.assertNotIn("setHtml(", body)
        self.assertNotIn("fetch(", body)
        # And the tick calls it, now from the other side of an import.
        self.assertIn("updateLeaseCountdowns();", APP_JS.read_text()
                      .split("setInterval(() => {", 1)[1]
                      .split("}, 1000)", 1)[0])

    def test_a_folded_group_hides_its_rows_rather_than_omitting_them(self):
        """Expanding has to be a flip on rows already in the DOM. Rendering members only
        when open would make the toggle depend on the next four-second poll to produce
        them, so a click could be undone by a fetch already in flight — the same class
        of bug as rebuilding the table on the one-second tick."""
        # Every member is emitted; `open` only decides the `hidden` attribute on it.
        body = self.body
        self.assertRegex(body, r"g\.leases\.map\(r => leaseRow\(")
        self.assertNotRegex(body, r"open\s*\?\s*g\.leases\.map",
                            "members must be rendered and hidden, not conditionally "
                            "rendered")
        self.assertIn("lease-member", self.row)
        self.assertRegex(self.row, r'!open\s*\?\s*html`hidden`')

    def test_expansion_survives_the_poll(self):
        """The table is replaced wholesale every four seconds, so expansion state held
        in the DOM alone would collapse itself on the next tick. It lives in a Set
        outside the render, and the render reads it back."""
        self.assertIn("const expandedLeaseGroups = new Set()", self.src)
        self.assertIn("expandedLeaseGroups.has(g.key)", self.body)

    def test_a_lapsed_group_does_not_keep_its_expansion(self):
        # The key is (class, domain), which outlives the leases under it: without the
        # prune, a domain leased again half an hour later would silently come back
        # expanded because a previous group with the same key had been opened.
        self.assertIn("expandedLeaseGroups.delete(key)", self.body)

    def test_the_count_in_the_header_counts_grants_not_rows(self):
        # Folding four hosts into one line must not make the number shrink: the header
        # answers "how much is granted right now", not "how tall is this table".
        self.assertIn("leasesCountEl.textContent = rows.length", self.body)

    def test_the_full_provenance_survives_in_the_cell_title(self):
        """The shortener is a RENDERING. The stored `granted_by` is evidence and stays
        whole in the store, in the audit reason, and in this cell's tooltip — so
        nothing an operator might need to quote is only in the abbreviated form."""
        body = self.row
        self.assertRegex(body, r'title="\$\{r\.granted_by')
        self.assertIn("shortActor(r.granted_by)", body)
        # And it is NOT in a `.ts` cell — that class is `white-space: nowrap` with no
        # width cap, which is what let the string widen the whole table.
        self.assertNotRegex(body, r'<td class="ts">\$\{r\.granted_by')

    def test_a_group_summary_offers_no_bulk_revoke(self):
        """Ending four grants with one click is a sharper action than the per-lease
        revoke and would need the confirm step this table deliberately does not have.
        Revocation stays on the row that names the thing being revoked."""
        summary = re.search(r'const summary = html`<tr class="lease-group">(.*?)`;',
                            self.src, re.S)
        self.assertIsNotNone(summary, "the group summary row is gone — renamed?")
        self.assertNotIn("class=\"revoke\"", summary.group(1))
        self.assertNotIn("data-lease", summary.group(1))

    def test_the_lease_button_is_one_click_and_not_a_confirm_step(self):
        """A persist opens the confirm panel because it names a PATTERN, and the rule
        it writes decides every later match with nobody asked. A lease chooses
        nothing, expires on its own, and is revocable from the table below — so the
        second click would be friction with no question behind it. Asserted because
        the obvious "safer" edit is to route it through `askPersist` like its
        neighbours, which would then 400: the confirm panel sends a `pattern` the lease
        path does not accept."""
        # The card's code, in holds.js.
        cards = HOLDS_JS.read_text()
        self.assertRegex(
            _fn_body(cards, "buildLadderCard(a)", ""),
            r"action\.endsWith\(\"persist\"\)\s*\n\s*\?\s*askPersist\(a, action\)")
        self.assertNotRegex(cards, r"askPersist\(a, \"allow_lease\"\)")


class PolicyTableSourceTests(unittest.TestCase):
    """`refreshRules`, in `egress-rules.js`, had a failure path that was a bare
    `catch (e) { /* transient */ }` — the same swallow the decisions table had, left
    in place after that one was fixed. Guarded at the source for the same reason."""

    def setUp(self):
        self.src = EGRESS_RULES_JS.read_text()
        self.body = _fn_body(self.src, "refreshRules()", "")

    def test_a_failed_refresh_keeps_the_rules_and_reports_the_staleness(self):
        body = self.body
        # At the module's top level, so the catch closes at two spaces.
        failure, _ = _poll_paths(body, "  ")
        self.assertIn("rulesFailed = true", failure)
        self.assertIn("renderRulesStatus(", failure)
        self.assertNotIn("setHtml(", failure, "a failed poll must not touch the table")
        # The specific regression: a catch that discards the error and says nothing.
        self.assertNotRegex(
            body, r"catch\s*\([^)]*\)\s*\{\s*/\*[^*]*\*/\s*\}",
            "the failure path is a comment again, not a reported state")

    def test_a_non_ok_response_is_a_failure_not_a_row_of_json(self):
        # `fetch` does not reject on 4xx/5xx, and this one used to call .json()
        # straight off the response — so a 502 from the relay could parse into
        # something that rendered as an empty but SUCCESSFUL policy. On this table
        # that reads as "no standing rules", which is the opposite of the truth.
        #
        # The STATEMENT, not the substring — see the decisions-table twin.
        self.assertRegex(self.body, r"if\s*\(!res\.ok\)\s*throw")

    def test_a_recovered_poll_clears_the_warning_and_re_renders(self):
        """Setting the failed flag is only half a fix, and both halves were mutants
        that survived the first run. Without the reset the table warns forever after
        one blip; without a render on the success path the warning stays on screen
        until the next failure, and the empty state never appears at all.

        Split at the catch, so these are asserted on the SUCCESS path specifically —
        both strings also occur in the failure path, where they prove nothing."""
        _, success = _poll_paths(self.body, "  ")
        self.assertIn("rulesFailed = false", success)
        self.assertIn("renderRulesStatus(", success)

    def test_a_failed_poll_does_not_advance_the_change_signature(self):
        """`policySig` drives the "policy changed" badge. It must be assigned only on
        the success path: advancing it after a failure would silently swallow the next
        real change, because the comparison would be against a signature nobody saw."""
        body = self.body
        before, _, after = body.partition("rulesLoaded = true")
        self.assertNotIn("policySig =", before,
                         "the signature is updated before the poll is known to work")
        self.assertIn("policySig = sig", after)

    def test_the_render_is_inside_the_try_ahead_of_the_success_path(self):
        # As the decisions table's twin: a render that throws is a failed refresh, and
        # leaves the signature, the counts and `rulesById` as the old rows had them.
        attempt, _, _ = self.body.partition("catch (e) {")
        _, success = _poll_paths(self.body, "  ")
        self.assertIn('setHtml(document.getElementById("rules"), html`', attempt)
        self.assertNotIn("setHtml(", success)
        for name in ("rulesFailed = false", "policySig =", "rulesById =", "badge-policy"):
            with self.subTest(name=name):
                self.assertNotIn(name, attempt)


class CreateRuleSourceTests(unittest.TestCase):
    """The add-rule submit handler lives in `mountRules`, and three of its lines fail in
    ways nothing else here would catch: a form that appears broken, a rule that is not
    the one confirmed, and a picker offering classes that cannot be written to."""

    def setUp(self):
        self.src = EGRESS_RULES_JS.read_text()
        self.body = re.search(
            r"ruleFormEl\.addEventListener\(\"submit\".*?\n  \}\);", self.src, re.S)
        self.assertIsNotNone(self.body, "the add-rule submit handler moved — renamed?")

    def test_the_submit_is_always_intercepted(self):
        """The page's CSP sends `form-action 'none'`, so a native submit is refused by
        the browser. That makes the missing `preventDefault` invisible in every other
        test and total in a real one: the click does nothing, silently, and the form
        reads as broken rather than as blocked."""
        self.assertIn("ev.preventDefault()", self.body.group(0))
        self.assertIn("form-action 'none'", ui.guards.CSP)

    def test_the_body_carries_the_pattern_that_was_confirmed(self):
        # `p.pattern` is normalized; the input box is not. Sending the raw value would
        # store a rule the confirm never described — which is the whole failure the
        # preview exists to prevent, reintroduced one line later.
        body = self.body.group(0)
        self.assertRegex(body, r"pattern:\s*p\.pattern")
        self.assertNotRegex(body, r"pattern:\s*rulePatternEl\.value")

    def test_a_write_that_wrote_nothing_is_not_reported_as_a_write(self):
        # The backend answers 200 with created:false when the same rule is already in
        # force. Collapsing that into success is the same mistake the approval cards
        # made before they learned to say "already in place".
        self.assertIn("body.created === false", self.body.group(0))

    def test_the_class_picker_is_filled_from_the_backend(self):
        """Not from the rules table, which is the tempting source because it is already
        loaded: a class with no rules yet would be missing from the picker, and that is
        exactly the class an operator needs to write the FIRST rule for."""
        config = re.search(r"async function refreshConfig\(\)\s*\{(.*?)\n  \}",
                           APP_JS.read_text(), re.S)
        self.assertIsNotNone(config, "refreshConfig not found — renamed?")
        self.assertIn("c.client_classes", config.group(1))
        options = _fn_body(self.src, "renderClassOptions()", "")
        self.assertIn("ruleClassEl.replaceChildren(...clientClasses.map(", options)
        self.assertNotIn("rulesById", options)
        # Built with the DOM: refreshConfig's catch calls this too, where a throw from
        # `html` would go uncaught.
        self.assertIn('document.createElement("option")', options)
        self.assertIn("option.textContent = c", options)
        self.assertNotIn("setHtml(", options)

    def test_the_hold_windows_are_handed_over_only_by_a_good_read(self):
        """`receiveHoldConfig` reads fields off the answer, so an answer of `null` throws
        in it. Inside the `try` that reaches the rule forms as a failed read; anywhere
        else it goes uncaught, and a failed read would reach the cards' windows. What it
        stores then shows on cards already drawn: the tick redraws the countdowns, but
        nothing else rewords a lease button."""
        config = _fn_body(APP_JS.read_text(), "refreshConfig()")
        reads, _, _ = _poll_parts(config, "    ")
        self.assertIn("receiveHoldConfig(c);", reads)
        self.assertEqual(config.count("receiveHoldConfig("), 1)
        receive = _fn_body(HOLDS_JS.read_text(), "receiveHoldConfig(c)", "")
        self.assertRegex(receive, r"\n  leaseSeconds = [^\n]*\n  relabelLeaseButtons\(\);")

    def test_a_failed_config_read_keeps_the_last_classes(self):
        """`refreshConfig` hands the classes over in one call, and a read that threw
        hands over only the failure, so the form keeps the classes of the last good
        answer. Neither the call in its catch nor the module's failure branch may touch
        them."""
        config = _fn_body(APP_JS.read_text(), "refreshConfig()")
        _, _, catch = config.partition("catch (e) {")
        # Every hand-off in the catch, so a success call beside the failure one fails.
        self.assertEqual(re.findall(r"receiveClientClasses\([^)]*\)", catch),
                         ["receiveClientClasses(false)"])
        handoff = _fn_body(self.src, "receiveClientClasses(answered, classes)", "")
        _, sep, failed = handoff.partition("} else {")
        self.assertTrue(sep, "the hand-off has no failure branch — restructured?")
        self.assertIn('configState = "failed"', failed)
        self.assertNotIn("clientClasses", failed)


class EditRuleSourceTests(unittest.TestCase):
    """The edit path lives in `egress-rules.js` too, and it has three failure modes the
    pure ``editPreview`` tests cannot reach — all of them the kind that leaves the page
    looking like it worked."""

    def setUp(self):
        self.src = EGRESS_RULES_JS.read_text()
        self.body = re.search(r"async function submitEdit\(p\)\s*\{.*?\n\}",
                              self.src, re.S)
        self.assertIsNotNone(self.body, "the edit submit handler moved — renamed?")

    def _sent(self) -> str:
        """What is inside the braces of the request-body literal, up to the brace that
        matches: a `})` inside it does not end it."""
        body = self.body.group(0)
        sent = re.search(r"body:\s*JSON\.stringify\(\{", body)
        self.assertIsNotNone(sent, "the edit request body moved — restructured?")
        return body[sent.end():_scan_code(body, sent.end(), [], True) - 1]

    def test_the_body_carries_the_pattern_that_was_confirmed(self):
        # The create path's twin, and the same failure: `p.pattern` is normalized and
        # the input box is not, so sending the raw value stores a rule the confirm never
        # described.
        body = self.body.group(0)
        self.assertRegex(body, r"pattern:\s*p\.pattern")
        self.assertNotRegex(body, r"pattern:\s*rulePatternEl\.value")

    def test_the_client_class_is_never_sent(self):
        """The backend has no such field, so sending one would be silently ignored —
        which is worse than an error, because the UI would appear to offer a re-scope
        that never happens.

        Scoped to the REQUEST body: the success notice reads `body.client_class` back
        off the response to say who the rule decides for, which is the opposite of
        sending one."""
        # The body spreads `editingExpected` in, so its literal is part of what is
        # sent; there the class may appear only as the expectation.
        spread = re.search(r"editingExpected = \{(.*?)\};",
                           _fn_body(self.src, "enterEditMode(row)", ""), re.S)
        self.assertIsNotNone(spread, "the expectation literal moved — restructured?")
        for literal in (self._sent(), spread.group(1)):
            self.assertNotRegex(literal, r"(?<!expected_)client_class[\"']?\s*:")

    def test_an_edit_that_wrote_nothing_is_not_reported_as_a_write(self):
        self.assertIn("body.changed === false", self.body.group(0))

    def test_the_save_sends_the_rule_as_it_was_opened(self):
        """The backend refuses an edit whose expectation does not match the row (409).
        Built from `rulesById` at save time, the expectation would match whatever rule
        holds the id by then, so it is the row captured when edit mode began. That
        nothing replaces it before the save is the next three tests'."""
        self.assertIn("...editingExpected", self._sent())
        enter = _fn_body(self.src, "enterEditMode(row)", "")
        for field in ("pattern", "action", "client_class"):
            self.assertRegex(enter, rf"expected_{field}:\s*row\.{field}\b")
        self.assertIn("editingExpected = null;", _fn_body(self.src, "leaveEditMode()", ""))

    def test_nothing_re_sets_the_expectation_while_the_form_is_open(self):
        """Every use of `editingExpected` in the module is listed, not only the writes:
        a write has too many spellings to search for (a property, a destructuring, a
        shadowing `const`, an alias). A new use that only reads it is added here."""
        def uses(code):
            return re.findall(r"(?:[^\s;]+[^\S\n]+)?[^\s;]*(?<![\w$])editingExpected"
                              r"(?![\w$])[^\s;,)}]*(?: = [^\s;]+)?", code)

        code = _code_outside_literals(self.src)
        self.assertEqual(uses(_fn_body(code, "submitEdit(p)", "")),
                         ["...editingExpected"],
                         "`submitEdit` may only send the expectation, never write it")
        self.assertEqual(uses(_fn_body(code, "enterEditMode(row)", "")),
                         ["editingExpected = {"])
        self.assertEqual(uses(_fn_body(code, "leaveEditMode()", "")),
                         ["editingExpected = null"])
        self.assertEqual(uses(code), ["let editingExpected = null",
                                      "editingExpected = {", "editingExpected = null",
                                      "...editingExpected"])
        self.assertEqual(len(re.findall(r"(?<![\w$])enterEditMode(?![\w$])", code)), 2,
                         "only the edit button may call `enterEditMode`: any other "
                         "call re-captures the expectation under an open form")

    def test_the_save_names_no_expectation_beside_the_captured_one(self):
        # A later key overrides the spread. Quoted keys count, so strings are kept.
        self.assertNotIn("expected_", _code(self._sent()))

    def test_the_save_does_not_read_the_live_rules(self):
        # `rulesById` is where a re-captured expectation would come from, whatever
        # form it was sent in.
        self.assertNotIn("rulesById", _fn_body(_code_outside_literals(self.src),
                                               "submitEdit(p)", ""))

    def test_a_stale_save_leaves_edit_mode(self):
        """The form's expectation is the one the backend refused, so staying in edit
        mode would refuse every retry. Only the stale 409 (it carries `current`); the
        other, a clash with another rule, is fixed by changing the pattern."""
        self.assertRegex(self.body.group(0),
                         r"res\.status === 409 && body\.current\)\s*leaveEditMode\(\)")

    def test_a_revoke_sends_the_row_its_button_was_rendered_with(self):
        """Revoking a block can widen, so the revoke carries its expectation too; the
        row is looked up from the same render as the button and the confirm."""
        handler = re.search(
            r'getElementById\("rules"\)\.addEventListener\("click"[\s\S]*?\n  \}\);',
            self.src)
        self.assertIsNotNone(handler, "the rules table click handler moved")
        revoke = handler.group(0)[handler.group(0).find("button.revoke"):]
        for field in ("pattern", "action", "client_class"):
            self.assertRegex(revoke, rf"expected_{field}:\s*row\.{field}\b")

    def test_a_config_poll_cannot_unlock_the_class_picker_mid_edit(self):
        """`renderClassOptions` re-enables every control from the config poll, which runs
        on a timer. Without the guard it re-enables the picker under an open edit, and
        the operator can select a class the edit will not apply — the form saying one
        thing while the request says another."""
        self.assertRegex(_fn_body(self.src, "renderClassOptions()", ""),
                         r"editingRuleId !== null\)\s*ruleClassEl\.disabled = true")

    def test_the_row_is_re_read_on_every_preview_rather_than_captured(self):
        """The form holds an id, not a row. Capturing the row at entry would preview
        against a rule that may have been revoked or changed by a poll since — and then
        write over whatever replaced it."""
        self.assertIn("rulesById.get(editingRuleId)",
                      _fn_body(self.src, "currentPreview()", ""))


class ServerAuthOptionTests(unittest.TestCase):
    """The auth presets, read from the source so it runs without node."""

    def test_every_auth_option_is_a_kind_the_descriptor_knows(self):
        # `serverDescriptor` turns a kind it does not know into `none`, so a typo in an
        # option value would register a server with no auth, and only the preview's
        # wording would show it.
        html = INDEX_HTML.read_text()
        select = re.search(r'<select id="server-auth".*?</select>', html, re.S)
        self.assertIsNotNone(select, "the auth select moved in index.html")
        options = re.findall(r'<option value="([^"]+)"', select.group(0))
        body = re.search(r"export function serverDescriptor\(.*?\n\}",
                         (UI_DIR / "mcp.js").read_text(), re.S)
        self.assertIsNotNone(body, "serverDescriptor moved out of mcp.js")
        # `none` is the fallthrough, so it has no branch of its own to find.
        known = set(re.findall(r'kind === "([^"]+)"', body.group(0))) | {"none"}
        self.assertEqual(options, ["none", "header", "basic", "custom"])
        self.assertLessEqual(set(options), known)


class ServerWriteSourceTests(unittest.TestCase):
    """Both writes on a server send its WHOLE configuration — an edit is the target
    state — and the servers list is not polled. So a save and a disable must fetch the
    server again before sending, or they are made against a stale copy and refused. An
    enable must not: it widens with no confirm, so a server reconfigured since the row
    was drawn is to be refused."""

    def setUp(self):
        self.src = MCP_JS.read_text()

    def _fetches_fresh_before_writing(self, body):
        fresh = body.find("await freshServer(")
        write = body.find("/edit`")
        self.assertNotEqual(fresh, -1, "the write no longer fetches the server first")
        self.assertNotEqual(write, -1, "the edit call moved")
        self.assertLess(fresh, write)

    def test_saving_the_edit_form_fetches_the_server_first(self):
        self._fetches_fresh_before_writing(_fn_body(self.src, "submitServerEdit()", ""))

    def test_a_form_moved_during_the_fetch_sends_nothing(self):
        # The operator can open another row, or cancel, while the fetch is out; the
        # fields are then about a different server than the one the save would hit.
        body = _fn_body(self.src, "submitServerEdit()", "")
        guard = body.find("if (editingServer !== server) return;")
        self.assertNotEqual(guard, -1, "the re-check after the fetch is gone")
        self.assertLess(body.find("await freshServer("), guard)
        self.assertLess(guard, body.find("/edit`"))

    def test_only_disable_fetches_the_server_first(self):
        handler = re.search(r'serversBody\.addEventListener\("click".*?\n  \}\);',
                            self.src, re.S)
        self.assertIsNotNone(handler, "the servers table click handler moved")
        body = handler.group(0)
        self._fetches_fresh_before_writing(body)
        self.assertIn("const enable = !row.enabled;", body)
        self.assertIn("const disabling = !revoking && !enable;", body)
        # The one fetch is a disable's, and replaces the clicked row; an enable sends
        # the clicked row itself.
        self.assertEqual(body.count("freshServer("), 1)
        self.assertRegex(body, r"if \(disabling\) \{\s*"
                               r"row = await freshServer\(row\.server\);\s*"
                               r"if \(!row\) return;\s*\}")
        self.assertIn("JSON.stringify(serverEditBody(row, enable))", body)

    def test_the_save_is_built_from_the_row_the_confirm_showed(self):
        body = _fn_body(self.src, "submitServerEdit()", "")
        self.assertIn("const row = await freshServer(server);", body)
        self.assertIn("serverSaveBody(row, ", body)

    def test_a_refused_write_reads_the_list_again(self):
        # A 409 says the server is no longer as shown, so both must show what it is.
        for where, start in (("save", "async function submitServerEdit()"),
                             ("table", 'serversBody.addEventListener("click"')):
            with self.subTest(where=where):
                refused = re.search(r"if \(!res\.ok \|\| !answer\.ok\) \{(.*?)return;",
                                    self.src[self.src.index(start):], re.S)
                self.assertIsNotNone(refused, "the failure branch moved")
                self.assertIn("refreshServers();", refused.group(1))


class McpRefreshSourceTests(unittest.TestCase):
    """The four MCP refreshes in `mcp.js` keep their last list on a failure, set a
    flag the view words as "did not refresh", and render after the flag is written.
    Each poll is split into its `try`, `catch` and tail (`_poll_parts`) so a reset
    moved below the catch, a render moved into the try or dropped, or an early exit
    after the flag write cannot slip past a whole-function search."""

    # (fn, flag, loaded, data, render, reason)
    TAIL_POLLS = (
        ("refreshToolRules()", "toolRulesFailed", "toolRulesLoaded", "toolRules",
         "renderToolPolicy();",
         'an empty tool policy reads as "every call is denied" — rendering it after '
         "a failed poll would state the opposite of what is in force"),
        ("refreshInventory()", "inventoryFailed", None, "inventory",
         "renderToolPolicy();",
         "a failed poll must not empty the picker"),
        ("refreshToolPins()", "toolPinsFailed", "toolPinsLoaded", "toolPins",
         "renderToolPins(toolPins);",
         'an empty pins list reads as "no call is answered without a card"'),
    )

    def setUp(self):
        self.src = MCP_JS.read_text()

    def _assert_common(self, fn: str, flag: str, try_body: str,
                       catch_body: str) -> tuple[re.Match[str], re.Match[str]]:
        ok = re.search(r"\bif\s*\(!res\.ok\)\s*throw\b", try_body)
        read = re.search(r"\bres\.(?:json|text|blob|arrayBuffer)\s*\(", try_body)
        self.assertIsNotNone(ok, f"{fn} must check res.ok before reading the body")
        self.assertIsNotNone(read, f"{fn} no longer reads the response body")
        self.assertLess(ok.start(), read.start(),
                        f"{fn} must check res.ok before reading the body")

        reset = re.search(rf"\b{flag}\s*=\s*false\b", try_body)
        self.assertIsNotNone(reset, f"{fn} must clear {flag} in its try block")

        set_flag = re.search(rf"\b{flag}\s*=\s*true\b", catch_body)
        self.assertIsNotNone(set_flag, f"{fn} must set {flag} in its catch block")
        self.assertNotRegex(catch_body, rf"\b{flag}\s*=\s*false\b",
                            f"{fn} must not clear {flag} in its catch block")
        self.assertNotRegex(catch_body[set_flag.end():], rf"\b{flag}\s*=(?!=)",
                            f"{fn} must not reassign {flag} after setting it")
        self.assertNotRegex(
            catch_body[:set_flag.start()],
            r"(?m)^    (?:return|throw)\b|;\s*(?:return|throw)\b",
            f"{fn} must not exit unconditionally before setting {flag}")
        return reset, set_flag

    def test_the_tail_polls_render_the_failure_and_keep_the_last_list(self):
        for fn, flag, loaded, data, render, reason in self.TAIL_POLLS:
            with self.subTest(poll=fn):
                try_body, catch_body, tail = _poll_parts(_fn_body(self.src, fn, ""))
                reset, set_flag = self._assert_common(fn, flag, try_body, catch_body)
                self.assertNotRegex(try_body[reset.end():], r"\b(?:return|throw)\b",
                                    f"{fn} must not exit after clearing {flag}")
                self.assertNotRegex(catch_body[set_flag.end():], r"\b(?:return|throw)\b",
                                    f"{fn} must not exit after setting {flag}")
                if loaded:
                    self.assertRegex(try_body, rf"\b{loaded}\s*=\s*true\b",
                                     f"{fn} must mark {loaded} on success")
                    self.assertNotRegex(catch_body, rf"\b{loaded}\s*=",
                                        f"{fn} must not change {loaded} on failure")
                self.assertNotRegex(catch_body, rf"\b{data}\b", reason)
                self.assertNotRegex(tail, rf"\b{flag}\s*=",
                                    f"{fn} must not assign {flag} after the catch")
                self.assertNotRegex(tail, r"\b(?:return|throw)\b",
                                    f"{fn} must not exit before its tail render")
                tail_lines = tail.splitlines()
                self.assertTrue(tail_lines, f"{fn} must render after its try/catch")
                self.assertEqual(tail_lines[-1], f"  {render}",
                                 f"{fn} must end with {render} at function indent")

    def test_refresh_servers_sets_its_flag_before_rendering_each_branch(self):
        # The flag also stops `freshServer` acting on a stale copy; the kept list is
        # what the warning sits above.
        try_body, catch_body, tail = _poll_parts(
            _fn_body(self.src, "refreshServers()", ""))
        reset, set_flag = self._assert_common(
            "refreshServers()", "serversFailed", try_body, catch_body)
        self.assertEqual(tail, "", "refreshServers renders in both branches")

        ok_render = re.search(r"(?m)^    renderServers\(", try_body)
        self.assertIsNotNone(ok_render, "refreshServers try must render servers")
        self.assertLess(reset.start(), ok_render.start(),
                        "refreshServers try must clear serversFailed before rendering")
        self.assertNotRegex(try_body[reset.end():ok_render.start()],
                            r"\b(?:return|throw)\b",
                            "refreshServers try must not exit between clearing "
                            "serversFailed and rendering")

        render_call = "renderServers([...serversByName.values()])"
        err_render_match = re.search(rf"(?m)^    {re.escape(render_call)};", catch_body)
        self.assertIsNotNone(err_render_match,
                             "refreshServers catch must re-render the kept servers")
        err_render = err_render_match.start()
        self.assertLess(set_flag.start(), err_render,
                        "refreshServers catch must set serversFailed before rendering")
        self.assertNotRegex(catch_body[set_flag.end():err_render],
                            r"\b(?:return|throw)\b",
                            "refreshServers catch must not exit between setting "
                            "serversFailed and rendering")
        rest = catch_body[:err_render] + catch_body[err_render_match.end():]
        self.assertNotRegex(rest, r"\bserversByName\b",
                            "refreshServers catch must mention serversByName only in "
                            "the render call")

    def test_fresh_server_refuses_a_stale_copy_after_a_failed_refresh(self):
        body = _fn_body(self.src, "freshServer(server)", "")
        refreshed = body.find("await refreshServers();")
        guard = re.search(r"if\s*\(\s*serversFailed\s*\)\s*\{[^}]*\breturn\s+null;",
                          body, re.S)
        lookup = body.find("serversByName.get(")
        self.assertNotEqual(refreshed, -1)
        self.assertIsNotNone(guard,
                             "freshServer must return null when refreshServers failed")
        self.assertNotEqual(lookup, -1)
        self.assertLess(refreshed, guard.start())
        self.assertLess(guard.end(), lookup)


class OvertakenAnswerSourceTests(unittest.TestCase):
    """Every table's read drops an answer a later read overtook (`answerOrder` in
    `list-status.js`) before it writes anything. The browser tests show the drop; this
    holds the check's place, since a variable written ahead of it would be drawn later,
    by something else."""

    #: Reads without the check, each with its reason.
    EXEMPT: ClassVar[dict[str, str]] = {
        "refreshAudit": "two literal paths and a 400 branch do not fit ASK_TO_CHECK; the "
                        "drop is held by failing-state.test.js's decisions tests",
    }

    #: From the top of the function to the check, comments and layout aside: nothing is
    #: written but locals.
    ASK_TO_CHECK = re.compile(
        r"(?:let \w+(?:, \w+)*; )?"
        r"const overtaken = (?P<order>\w+)\(\); "
        r"try \{ "
        r'const res = await fetch\("[^"]+"\); '
        r"if \(!res\.ok\) throw new Error\(String\(res\.status\)\); "
        r"(?P<parsed>(?:const )?\w+) = await res\.json\(\); "
        r"if \(overtaken\(\)\) return; ")

    def setUp(self):
        self.reads = {
            (module, name): _fn_body(js, f"{name}()", "")
            for module, js in _module_texts().items()
            for name in sorted(_exports(js)) if re.match(r"refresh[A-Z]", name)
        }

    def test_the_exemptions_are_reads_the_page_has(self):
        self.assertLessEqual(set(self.EXEMPT), {name for _, name in self.reads})
        self.assertGreater(len(self.reads), len(self.EXEMPT))

    def test_each_read_checks_before_it_writes_and_first_in_its_catch(self):
        orders = []
        for (module, name), body in self.reads.items():
            if name in self.EXEMPT:
                continue
            with self.subTest(read=name):
                flat = " ".join(_code(body).split())
                asked = self.ASK_TO_CHECK.match(flat)
                self.assertIsNotNone(
                    asked, f"{name} must take its check, then parse into a local, then "
                           f"drop an overtaken answer before it writes anything")
                parsed = asked["parsed"]
                if not parsed.startswith("const "):
                    self.assertRegex(flat, rf"^let (?:\w+, )*{parsed}\b[^;]*;",
                                     f"{name} must parse its answer into a local")
                self.assertNotRegex(flat[asked.end():], r"\bawait\b",
                                    f"{name} must not wait after its check: a newer "
                                    f"answer could be drawn meanwhile, then overwritten")
                _, catch_body, _ = _poll_parts(body)
                self.assertEqual(catch_body.splitlines()[0],
                                 "    if (overtaken()) return;",
                                 f"{name} must drop an overtaken failure first")
                self.assertRegex(
                    _module_texts()[module],
                    rf"(?m)^const {asked['order']} = answerOrder\(\);$")
                orders.append((module, asked["order"]))
        self.assertEqual(len(orders), len(set(orders)),
                         "two tables share one order, so each drops the other's answers")


class FailedFlagRendererSourceTests(unittest.TestCase):
    """Every top-level `let …Failed = false` in `control-plane-ui/*.js` is mapped to
    the renderer that words it, so a renderer cannot pass another list's flag, drop
    its own read site, or gain an unguarded list."""

    # (module, flag, renderer_sig, helper)
    STATUS_RENDERERS = (
        ("audit.js", "auditFailed", "renderAuditStatus(rowCount, filtered)",
         "auditStatus"),
        ("egress-rules.js", "rulesFailed", "renderRulesStatus(rowCount)",
         "rulesStatus"),
        ("leases.js", "leasesFailed", "renderLeasesStatus(rowCount)",
         "leasesStatus"),
        ("git.js", "repoRulesFailed", "renderRepoRulesStatus(rowCount)",
         "repoRulesStatus"),
        ("git.js", "pushRulesFailed", "renderPushRulesStatus(rowCount)",
         "pushRulesStatus"),
        ("git.js", "repoLeasesFailed", "renderRepoLeasesStatus(rowCount)",
         "repoLeasesStatus"),
        ("mcp.js", "toolRulesFailed", "renderToolRules()", "toolRulesStatus"),
        ("mcp.js", "toolPinsFailed", "renderToolPins(rows)", "toolPinsStatus"),
    )
    INLINE_RENDERERS = (
        ("mcp.js", "serversFailed", "renderServers(rows)"),
        ("mcp.js", "inventoryFailed", "renderToolPicker()"),
    )

    def test_every_declared_failed_flag_is_in_the_table(self):
        declared = {
            (path.name, name)
            for path in sorted(UI_DIR.glob("*.js"))
            for name in re.findall(r"^let\s+(\w+Failed)\s*=\s*false\b",
                                   path.read_text(), re.M)
        }
        expected = ({(mod, flag) for mod, flag, _, _ in self.STATUS_RENDERERS}
                    | {(mod, flag) for mod, flag, _ in self.INLINE_RENDERERS})
        self.assertEqual(declared, expected)

    def test_each_status_renderer_passes_only_its_own_flag(self):
        for mod, flag, sig, helper in self.STATUS_RENDERERS:
            with self.subTest(renderer=sig):
                body = _fn_body((UI_DIR / mod).read_text(), sig, "")
                self.assertEqual(set(re.findall(r"\b\w*Failed\b", body)), {flag})
                self.assertRegex(body, rf"\b{helper}\([^,]+,\s*{flag}\s*,")

    def test_the_inline_renderers_word_only_their_own_flag(self):
        src = MCP_JS.read_text()
        servers = _fn_body(src, "renderServers(rows)", "")
        self.assertEqual(set(re.findall(r"\b\w*Failed\b", servers)), {"serversFailed"})
        self.assertRegex(
            servers,
            r"serversEmpty\.hidden\s*=\s*!\(\s*serversFailed\s*\|\|\s*rows\.length\s*===\s*0\s*\)")
        self.assertRegex(servers, r"serversEmpty\.textContent\s*=\s*serversFailed\s*\?")

        picker = _fn_body(src, "renderToolPicker()", "")
        self.assertEqual(set(re.findall(r"\b\w*Failed\b", picker)), {"inventoryFailed"})
        self.assertRegex(
            picker,
            r"toolRuleNote\.textContent\s*=[^;]*?:\s*inventoryFailed\s*\?")


class ToolPolicySourceTests(unittest.TestCase):
    """The tool-policy renderer and its poll touch the DOM, in `mcp.js`, so the parts
    that would fail SILENTLY are asserted against the source — the same approach the
    decisions and policy tables take."""

    def setUp(self):
        self.src = MCP_JS.read_text()
        self.rows = _fn_body(self.src, "renderToolRules()", "")
        self.poll = _fn_body(self.src, "refreshToolRules()", "")
        self.picker = _fn_body(self.src, "renderToolPicker()", "")
        self.preview = _fn_body(self.src, "renderToolRulePreview()", "")

    def test_a_tool_name_can_only_be_PICKED_never_typed(self):
        """The invariant the whole step rests on: a rule can only name a tool some
        server has actually claimed, so **no grant can precede an observation**. A
        free-text field would be the one path by which an `allow` could stand waiting
        for a tool to appear and permit it the moment it did, with no human in the loop
        at that point — and it would put `ruled_but_absent` back within one typo's
        reach, which is what this surface exists to stop.

        Asserted against the MARKUP, because that is where it would come back: the
        script cannot offer a field the page does not have, and a text input is a
        one-line addition that nothing else here would notice."""
        html = INDEX_HTML.read_text()
        form = re.search(r'<form[^>]*id="toolrule-form".*?</form>', html, re.S)
        self.assertIsNotNone(form, "the tool-rule form is gone — renamed?")
        self.assertNotIn("<input", form.group(0),
                         "the tool-rule form takes no free text: a tool name is picked "
                         "from what a server reported, or no rule is written")
        # Two selects and a button, and nothing else that could carry a name.
        self.assertEqual(form.group(0).count("<select"), 3)

    def test_the_picker_is_disabled_rather_than_empty_when_nothing_is_reported(self):
        # The state this form cannot write its way out of, now that there is no typing:
        # an empty box that still looks clickable would read as the page being broken
        # rather than as the server not having answered. The note says which it is.
        self.assertIn("toolRuleTool.disabled = choices.names.length === 0", self.picker)
        self.assertIn("toolRuleTool.disabled", self.preview,
                      "the add button must be off whenever the picker has nothing to "
                      "pick, or the form offers a write it cannot compose")

    def test_the_table_and_the_picker_never_build_markup_from_strings(self):
        """Every name rendered here is SERVER-AUTHORED — a third party's answer to
        `tools/list`, relayed through the gateway. `policy._TOOL_RE` bounds the ones
        that reach `tool_rules`, but the picker also draws names straight from the
        inventory, which is bounded only by that same charset and by nothing at all
        for the surrounding text.

        An escaped template would be correct today and one careless edit from not
        being; `textContent` cannot be got wrong later. Asserted rather than trusted
        because the neighbouring egress table is an `html` template put in place with
        `setHtml`, so the safe pattern here is the local exception and reads like an
        oversight."""
        for name, body in (("table", self.rows), ("picker", self.picker)):
            with self.subTest(render=name):
                self.assertNotIn("innerHTML", body)
                self.assertNotIn("setHtml(", body)
                self.assertIn("textContent", body)

    def test_the_form_does_not_ask_again_for_what_the_preview_already_said(self):
        """The add form has no confirm step, and that is a decision rather than a
        regression.

        The egress form confirms because its pattern is DERIVED and the dialog is the
        first place its breadth is visible. Here the server, the tool and the action are
        each chosen from a list, and `#toolrule-preview` renders the consequence live
        BEFORE the click — so a modal repeating it afterwards put the disclosure on the
        wrong side of the decision and made ruling a long tool list cost a dialog per
        rule."""
        handler = re.search(r'toolRuleForm\.addEventListener\("submit"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIsNotNone(handler, "the tool-rule submit handler is gone")
        self.assertNotIn("window.confirm", handler.group(0))
        # The preview it replaces has to still be rendered, or this is not a trade.
        self.assertIn("toolRulePreview", self.src)
        self.assertIn('id="toolrule-preview"', INDEX_HTML.read_text())

    def test_a_row_action_confirms_only_when_it_widens(self):
        """A row button is one click with no preview beside it, so the dialog is that
        path's only disclosure — and it is spent exactly where capability increases.

        `danger` is the criterion rather than "is it an allow", because three actions
        mean deny → ask is a loosening too (see
        ``test_an_edit_describes_the_transition_and_ranks_the_direction``)."""
        handler = re.search(r'toolRulesBody\.addEventListener\("click"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIsNotNone(handler, "the tool-rule row handler is gone")
        body = handler.group(0)
        self.assertRegex(body, r"p\.danger\s*\n?\s*&&\s*!window\.confirm")

    def test_revoking_a_tool_rule_never_confirms(self):
        """Removing a tool rule returns the tool to unconfigured, which DENIES — the one
        place this surface differs from the egress one, where removing a block returns a
        host to being held and therefore to being approvable by someone who never knew it
        had been refused. Narrowing needs no guard rail."""
        handler = re.search(r'toolRulesBody\.addEventListener\("click"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIn("!revoking && p.danger", handler.group(0))

    def test_the_submitted_rule_is_the_one_that_was_previewed(self):
        """What the preview described has to be what lands. Re-reading the controls
        inside the handler would be a second derivation of a value the operator has
        already been shown — the same trap the egress form's `client_class` fell
        into."""
        handler = re.search(r'toolRuleForm\.addEventListener\("submit"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIsNotNone(handler, "the tool-rule submit handler is gone")
        body = handler.group(0)
        self.assertIn("server: p.server", body)
        self.assertIn("tool: p.tool", body)
        self.assertIn("action: p.action", body)

    def test_a_row_edit_sends_the_row_its_button_was_rendered_with(self):
        """A table older than the rule now holding an id is refused by the backend
        (409) only if the edit says which rule the operator was looking at."""
        handler = re.search(r'toolRulesBody\.addEventListener\("click"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIsNotNone(handler, "the tool-rule row handler is gone")
        for field in ("server", "tool", "action"):
            self.assertRegex(handler.group(0), rf"expected_{field}:\s*row\.{field}\b")

    def test_writing_a_rule_refreshes_the_server_table_too(self):
        # The servers table counts rules per server, so it is stale the moment a tool
        # rule lands. Two handlers write rules and both have to say so.
        for handler in (r'toolRuleForm\.addEventListener\("submit"[\s\S]*?\n  \}\);',
                        r'toolRulesBody\.addEventListener\("click"[\s\S]*?\n  \}\);'):
            found = re.search(handler, self.src)
            self.assertIsNotNone(found, f"{handler} no longer matches")
            self.assertIn("refreshServers()", found.group(0))

    def test_the_picker_takes_its_tool_and_origin_from_toolPick(self):
        """Keeping whatever value is still offered kept a default the page drew before
        the rules arrived as if the operator had chosen it. `toolPick` knows who chose
        it; this asserts the picker asks it and does what it says."""
        self.assertRegex(
            self.picker,
            r"const (\w+) = toolPick\(choices, chosen, toolOrigin, toolRulesLoaded\);"
            r"\s*toolRuleTool\.value = \1\.tool;\s*toolOrigin = \1\.origin;")
        self.assertNotIn("if (choices.names.includes(chosen)) toolRuleTool.value = chosen;",
                         self.src, "main's keep-if-present rule is back")

    def test_the_preview_line_is_drawn_from_toolPreviewShown(self):
        # A notice drawn on its own would hide the sentence for a tool the picker moved
        # on to after an add, with the button live (toolPreviewShown).
        self.assertRegex(
            self.preview,
            r"const (\w+) = toolPreviewShown\(toolNotice, p\);[\s\S]*"
            r"toolRulePreviewEl\.hidden = !\1\.text;[\s\S]*"
            r'toolRulePreviewEl\.className = "empty" \+ \(\1\.wild \? " wild" : ""\);'
            r"[\s\S]*toolRulePreviewEl\.textContent = \1\.text;")
        self.assertNotIn("toolNotice.text", self.preview)

    def test_the_server_options_are_rebuilt_before_the_table_reads_them(self):
        """The table shows the rules of the server the select holds, and rebuilding
        the options can change that value; drawn before the rebuild, it shows the
        previous server's rows (or none) under the new one. The ui-test's
        rules-before-servers case shows it in a browser."""
        body = _fn_body(self.src, "renderToolPolicy()", "")
        self.assertRegex(body, r"^\s*renderToolServerOptions\(\);\s*renderToolRules\(\);"
                               r"\s*renderToolPicker\(\);\s*$")
        self.assertIn("toolRulesShown(toolRules, server)", self.rows)
        self.assertIn("const server = toolRuleServer.value;", self.rows)
        # A row button acts only on a rule that is on screen: the map holds the drawn
        # rows, never the full list. No click in a browser can tell the two apart while
        # every button belongs to a drawn row, so this is held at the source.
        self.assertIn("toolRulesById = new Map(rows.map(", self.rows)

    def test_the_rules_refresh_and_the_inventory_poll_redraw_the_whole_block(self):
        """Each ends by drawing the table as well as the picker: the table's rows and
        count come from the rules, its `exposed` column from the inventory. Neither
        browser suite reaches a path where redrawing only the picker would show."""
        inventory = _fn_body(self.src, "refreshInventory()", "")
        for name, body in (("refreshToolRules", self.poll), ("refreshInventory", inventory)):
            with self.subTest(refresh=name):
                self.assertRegex(body, r"\n  renderToolPolicy\(\);\s*$")
                self.assertNotIn("renderToolPicker()", body)

    def test_only_the_tool_selects_own_change_makes_the_pick_the_operators(self):
        handler = re.search(r'toolRuleTool\.addEventListener\("change"[\s\S]*?\n  \}\);',
                            self.src)
        self.assertIsNotNone(handler, "the tool select's change handler is gone")
        self.assertIn('toolOrigin = "operator"', handler.group(0))
        self.assertEqual(self.src.count('toolOrigin = "operator"'), 1,
                         "only a change on the tool select is the operator's pick")


class PersistConflictSourceTests(unittest.TestCase):
    """The confirm panel and the resolve handler are DOM code in holds.js. Both would
    fail silently here — a disabled button that is never disabled, and a 409 handled as
    the wrong kind of 409 — so both are asserted against the source."""

    def setUp(self):
        self.src = HOLDS_JS.read_text()
        self.resolve = _fn_body(self.src, "resolve(a, action, pattern, pins)", "")

    def test_a_conflicting_pattern_cannot_be_confirmed(self):
        body = _fn_body(self.src, "renderPreview(entry)", "")
        # Warned about AND disabled. The backend refuses it, so letting the click
        # through spends a round trip to arrive at the same place.
        self.assertIn("entry.confirmBtn.disabled = p.conflict", body)
        self.assertIn("p.conflict", body)

    def test_focus_does_not_fall_off_a_disabled_confirm_button(self):
        # Focusing a disabled button drops focus to the body, stranding a keyboard
        # operator outside the panel that just opened — with Escape bound on the panel
        # and therefore no longer reaching anything.
        body = _fn_body(self.src, "askPersist(a, action)", "")
        self.assertRegex(body, r"entry\.confirmBtn\.disabled \?\s*entry\.select")

    def test_a_conflict_409_does_not_mark_the_card_stale(self):
        # Different 409s reach this handler. "No longer pending" means the card is
        # dead; a persist conflict, or a pin refused because the tool is no longer
        # ruled `ask`, means the approval is deliberately still pending so the operator
        # can choose again. Treating those as the first would retire a live card and
        # strand the request until it default-denies.
        head = "r.status === 409 && (d.conflict || d.pin_refused)"
        conflict = re.search(re.escape(head) + r"\)\s*\{(.*?)\n    \}", self.resolve, re.S)
        self.assertIsNotNone(conflict, "the conflict 409 is not distinguished")
        self.assertIn("disableActions(entry, false)", conflict.group(1))
        self.assertNotIn("markStale", conflict.group(1))
        # And the narrower branch must come FIRST, or the general one swallows it.
        self.assertLess(self.resolve.index(head),
                        self.resolve.index("} else if (r.status === 409) {"))

    def test_the_card_distinguishes_a_written_rule_from_one_already_there(self):
        # The old message said "standing rule" for both, on the reasoning that a
        # no-op insert only happened when the identical rule existed. It also happened
        # when the OPPOSITE rule existed, which is the bug this closes.
        #
        # Asserting each branch's CONDITION, not merely that both strings appear: a
        # first version of this checked only that the two phrases were present, and
        # survived a mutation routing `already_present` into the "written" branch —
        # which is the original defect, with the second string left unreachable.
        self.assertRegex(self.resolve, r"d\.persisted \? ` · standing rule written")
        self.assertRegex(
            self.resolve,
            r"d\.already_present\s*\?\s*` · standing rule already in place")


class WithdrawnDepartureSourceTests(unittest.TestCase):
    """Where the backend's word that an ask was withdrawn reaches a card. Both paths
    are DOM code in holds.js, out of reach of the pure-helper probe, and each would fail
    silently: the card would just keep today's hedge."""

    def setUp(self):
        self.src = HOLDS_JS.read_text()

    def test_the_no_longer_pending_409_reads_its_status(self):
        branch = re.search(r"\} else if \(r\.status === 409\) \{(.*?)\n    \}",
                           _fn_body(self.src, "resolve(a, action, pattern, pins)", ""),
                           re.S)
        self.assertIsNotNone(branch, "the general 409 branch is gone")
        self.assertIn("markStale(entry, conflictDeparture(d.status))", branch.group(1))

    def test_the_stream_hands_the_withdrawn_ids_to_the_render(self):
        self.assertRegex(
            STREAM_JS.read_text(),
            r'es\.addEventListener\("pending",\s*e => \{\s*heard\(\);\s*'
            r"onPendingHandler\(JSON\.parse\(e\.data\)\);")
        handler = re.search(r"onPending:\s*d => \{[\s\S]*?\n    \},", APP_JS.read_text())
        self.assertIsNotNone(handler, "the mountStream onPending handler is gone")
        self.assertIn("renderPending(renderableHolds(d.holds), new Set(d.withdrawn || []),",
                      handler.group(0))

    def test_only_a_tool_card_consults_the_withdrawn_set(self):
        # An egress hold cannot be withdrawn, so its departure takes no flag.
        gone = re.search(r"for \(const id of gone\) \{[\s\S]*?\n  \}",
                         _fn_body(self.src, "renderPending(list, withdrawn, grants, grantedCut)",
                                  ""))
        self.assertIsNotNone(gone, "the departure loop is gone")
        tool, _, egress = gone.group(0).partition(": departure(")
        self.assertRegex(tool, r'entry\.kind === "tool"\s*\?\s*departure\(')
        self.assertIn("withdrawn.has(id)", tool)
        self.assertNotIn("withdrawn", egress)


class DuplicateBadgeSourceTests(unittest.TestCase):
    """The badge is only honest if it is LIVE, and the liveness lives in
    holds.js's DOM half where no unit test can reach it — so it is asserted against the source, the same
    way the dismiss handler is.

    What could silently break: `renderPending` updates cards that are added or gone
    and left surviving cards untouched, which is correct for every other field on a
    card and wrong for this one. A retry joining between the render and the click
    would leave the operator clicking a button labelled with a stale number."""

    def setUp(self):
        self.src = HOLDS_JS.read_text()
        self.render = _fn_body(self.src,
                               "renderPending(list, withdrawn, grants, grantedCut)", "")

    def test_the_count_is_refreshed_on_surviving_cards_not_only_new_ones(self):
        # Iterating the incoming list (not just `add`) is the whole point: `add` holds
        # only ids that were not already on screen.
        self.assertRegex(self.render, r"for \(const a of list\)")
        self.assertIn("setRequests(entry, a.requests)", self.render)

    def _appended(self, fn):
        """The identifiers one card builder appends, in order.

        Scoped to a NAMED function rather than to the first `el.append` in the file,
        which is what this used to do — and what broke the moment a second card
        builder existed. The looser version did not report the tool card; it reported
        the egress card's badge as missing, which is the failure mode a source-text
        guard is worst at explaining."""
        appended = re.search(r"el\.append\((.*?)\);", _fn_body(self.src, f"{fn}(a)", ""),
                             re.S)
        self.assertIsNotNone(appended, f"{fn} never appends its parts")
        return [p.strip() for p in appended.group(1).split(",")]

    def test_the_badge_is_placed_in_the_card_between_the_clock_and_the_buttons(self):
        # Building an element and never appending it is invisible to every test that
        # does not render a DOM, and this page has shipped that exact shape of bug
        # before — a banner that existed in the markup and could not be seen (see the
        # `[hidden]` guard below). Order is part of the claim, not decoration: the
        # badge qualifies what the buttons are about to do, so it has to be adjacent
        # to them rather than up with the metadata.
        parts = self._appended("buildLadderCard")
        self.assertIn("dup", parts, "the badge is built but never attached")
        self.assertEqual(parts.index("dup"), parts.index("actions") - 1)
        self.assertLess(parts.index("cd"), parts.index("dup"))

    def test_a_tool_card_attaches_its_payload_above_the_buttons(self):
        # Same class of bug on the other builder, and it matters more here: the
        # payload is the thing being approved. A card that rendered the tool name and
        # silently dropped the arguments would put an operator one click from allowing
        # a write whose target they never saw.
        parts = self._appended("buildToolCard")
        self.assertIn("details", parts, "the payload is built but never attached")
        self.assertLess(parts.index("details"), parts.index("actions"))
        # And no duplicate badge, because nothing joins a tool card by waiting on it.
        self.assertNotIn("dup", parts)

    def test_a_tool_card_names_the_sandbox_by_the_prefix_it_printed(self):
        # Which sandbox raised the ask, as the prefix claude-sandbox/tier-setup.sh
        # prints at boot: the backend serves no more of the id than that
        # (holds._list_tool_asks). A source guard, as the card's DOM is not run here.
        body = _fn_body(self.src, "buildToolCard(a)", "")
        meta = re.search(r"meta\.textContent = \[(.*?)\]\s*\.filter\(Boolean\)",
                         body, re.S)
        self.assertIsNotNone(meta, "the tool card's meta line moved")
        self.assertIn("a.sandbox_prefix ? `sandbox ${a.sandbox_prefix}` : null",
                      meta.group(1))
        parts = self._appended("buildToolCard")
        self.assertIn("meta", parts)
        self.assertLess(parts.index("meta"), parts.index("actions"))

    def test_the_count_stops_moving_once_the_card_is_being_decided(self):
        # Rewriting the number under a click already in flight is the same lie in the
        # other direction: by then it is history, not what the button will do.
        body = re.search(r"for \(const a of list\)\s*\{(.*?)\n  \}",
                         self.render, re.S).group(1)
        self.assertIn('entry.state === "pending"', body)
        self.assertIn('entry.state === "confirming"', body)


# Paths the UI modules actually request, with each `${...}` interpolation replaced by a
# stand-in — and by MORE THAN ONE, because the ids in this app are not all the same
# shape. An approval id is a uuid4 and its route accepts `[A-Za-z0-9._-]`; a rule id
# is an integer and its route is bounded to digits, deliberately, since that segment
# lands in a URL path and a looser class would be a traversal primitive. One
# alphabetic placeholder would therefore report the tighter route as uncallable.
# A call is relayable if ANY stand-in matches.
_ID_STANDINS = ("ID", "1")


def _requested_paths(js: str) -> list[list[str]]:
    raw = re.findall(r"""(?:fetch|EventSource)\(\s*["'`]([^"'`]+)["'`]""", js)
    return [[re.sub(r"\$\{[^}]*\}", stand, r).split("?")[0]
             for stand in _ID_STANDINS] for r in raw]


#: Every case `HtmlTagTests` reads, under one import of dom.js. A refusal is reported
#: as its class and message, so a TypeError from a missing check reads differently from
#: the module's own.
_HTML_PROBE = r"""
import { pathToFileURL } from "node:url";
const dom = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/dom.js`).href);
const { html, setHtml } = dom;
const bad = `<img src=x onerror="a('b')"> & c`;
const put = f => { const el = {}; setHtml(el, f); return el.innerHTML; };
const v = "src=x onerror=alert(1)";
const tpl = (strings, ...values) =>
  html(Object.freeze(Object.assign([...strings], { raw: [...strings] })), ...values);
const err = f => {
  try { f(); return null; } catch (e) { return [e.constructor.name, e.message]; }
};
console.log(JSON.stringify({
  exports: Object.keys(dom).sort(),
  text: put(html`<td>${bad}</td>`),
  dq: put(html`<td title="${bad}">x</td>`),
  sq: put(html`<td title='${bad}'>x</td>`),
  missing: put(html`${null}|${undefined}|${0}|${false}|${42}`),
  nested: put(html`<b>${html`<i>${bad}</i>`}</b>`),
  array: put(html`${[html`<i>1</i>`, "<b>", 2, null]}`),
  untagged: put(html`${`<b>${bad}</b>`}`),
  in_tag: put(html`<tr${html` class="o"`}${""}${[html` id="a"`, ""]}>`),
  in_tag_value: err(() => html`<tr ${"x"}>`),
  in_tag_array: err(() => html`<tr ${["x"]}>`),
  in_tag_null: err(() => html`<tr ${null}>`),
  unquoted: err(() => html`<td a=${"x"}>`),
  after_quoted: err(() => html`<td a="1" ${"x"}>`),
  after_quoted_sq: err(() => html`<td a='1' ${"x"}>`),
  tag_name: err(() => html`<${"img"} src=x>`),
  end_tag: err(() => html`</${"td"}>`),
  fragment_in_dq: err(() => html`<td title="${html`<b>`}">`),
  fragment_in_sq: err(() => html`<td title='${html`<b>`}'>`),
  comment: err(() => html`<!-- ${"x"} -->`),
  declaration: err(() => html`<?x ${"x"}>`),
  string: err(() => html("<b>")),
  array_arg: err(() => html(["<b>"])),
  raw_array: err(() => html(Object.assign(["<b>"], { raw: ["<b>"] }))),
  frozen_array: err(() => html(Object.freeze(["<b>"]))),
  array_like: err(() => html(Object.freeze({ 0: "<b>", length: 1, raw: ["<b>"] }))),
  mint: err(() => new (html``.constructor)({}, "<b>")),
  set_string: err(() => setHtml({}, "<b>")),
  set_object: err(() => setHtml({}, {})),
  set_null: err(() => setHtml({}, null)),
  set_proto: err(() => setHtml({}, Object.create(Object.getPrototypeOf(html``)))),
  // Where a fragment ends, and a fragment read again where it is placed.
  open_fragment: err(() => html`${html`<td `}${"x onmouseover=alert(1)"}>`),
  open_fragment_alone: err(() => html`${html`<td `}>`),
  fragment_into_quote: err(() => html`${html`<td title="`}${"x"}">`),
  set_open: err(() => setHtml({}, html`<td `)),
  set_open_quote: err(() => setHtml({}, html`<td title="`)),
  retracked: err(() => html`<td ${html` a=${"x"}`}>`),
  retracked_quoted: put(html`<td${html` title="${bad}"`}>`),
  fragment_after_eq: err(() => html`<td a=${html`"x"`}>`),
  fragment_opens_value: err(() => html`<td a=${html`"x`}">`),
  fragment_in_attr_name: err(() => html`<td hidden${html` a="1"`}>`),
  // A quote opens a value only after `=`.
  quote_in_name: err(() => html`<td foo"${"x"}">`),
  quote_in_allowed_name: err(() => html`<td title"${"x"}">`),
  quote_in_unquoted: err(() => html`<td a=b"${"x"}">`),
  spaced_eq: put(html`<td title = "${bad}" b>x</td>`),
  bare_attr: put(html`<td hidden>${bad}</td>`),
  empty_eq: put(html`<td a=>${bad}</td>`),
  unquoted_constant: put(html`<td a=b title="${bad}" c=d>${bad}</td>`),
  // Hand-built template objects: the runtime check lets them by (the source guard
  // stops them), which is what lets a name be varied here.
  hand_built: put(tpl(["<b>", "</b>"], "x")),
  raw: Object.fromEntries(["script", "SCRIPT", "/script", "script/", "script x=1",
    "style", "textarea", "title",
    "iframe", "noscript", "noembed", "noframes", "xmp", "plaintext"].map(
    n => [n, err(() => tpl([`<${n}>`]))])),
  raw_split: err(() => html`<${""}script>`),
  // Default-deny: every attribute but title, class, data-* and aria-* refuses a value.
  refused_attr: Object.fromEntries([["a", "onclick"], ["a", "ONMOUSEOVER"], ["a", "href"],
    ["img", "src"], ["img", "srcset"], ["form", "action"], ["button", "formaction"],
    ["a", "style"], ["a", "srcdoc"], ["a", "xlink:href"], ["object", "data"],
    ["animate", "values"], ["meta", "content"], ["a", "ping"], ["td", "id"], ["td", "a"],
    ["td", "titles"], ["td", "xtitle"], ["td", "data-"], ["td", "data-x_y"],
    ["td", "aria-"], ["td", "aria-x1"]].map(
    ([t, n]) => [`${t} ${n}`, [err(() => tpl([`<${t} ${n}="`, `">`], "x")),
                               err(() => tpl([`<${t} ${n}='`, `'>`], "x"))]])),
  allowed_attr: Object.fromEntries(["title", "TITLE", "class", "data-group", "DATA-X",
    "data-x-1", "aria-expanded"].map(n => [n, put(tpl([`<td ${n}="`, `">`], "x"))])),
  // The browser ends a name at `/` or a space and starts the next attribute after it.
  unsafe_after: Object.fromEntries(["a/href", "a /href", "a x/href", "a x /href",
    "a x href"].map(t => [t, err(() => tpl([`<${t}="`, `">`], "x"))])),
  unsafe_constant: put(html`<a href="#x" style="color: red">x</a>`),
  // The second review's shapes: a `<` that starts no tag name, which the browser reads
  // as text or a comment, so the rest was read as a tag that was not there.
  no_tag_name: Object.fromEntries([
    ["<${''}", () => html`<td>a<${""} t="><img ${v}">b</td>`],
    ["<${html`1`}", () => html`<td>a<${html`1`} t="><img ${v}">b</td>`],
    ["</!x", () => html`<td>a</!x t="><img ${v}">b</td>`],
    ["</ x", () => html`<td>a</ x t="><img ${v}">b</td>`],
    ["<//x", () => html`<td>a<//x t="><img ${v}">b</td>`],
    ["< before a value", () => html`<td>a<${"b"}>`],
    ["1 < 2", () => html`<td>1 < 2</td>`],
    ["<1", () => html`<td>1 <1</td>`],
  ].map(([k, f]) => [k, err(f)])),
  // Every space the browser ends a name at, before the next attribute.
  spaces: Object.fromEntries(["\t", "\n", "\f", "\r", " "].map(w => [JSON.stringify(w), [
    put(tpl([`<td title="a"${w}data-x="`, `">`], "x")),
    err(() => tpl([`<td title="a"${w}onclick="`, `">`], "x"))]])),
  eq_starts_name: err(() => html`<td title="a" ="${"x"}">`),
  after_bare_attr: put(html`<td hidden ${html`class="a"`}>`),
  fragment_ends_bare: put(html`<td ${html`hidden`}>`),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the dom.js unit tests")
class HtmlTagTests(unittest.TestCase):
    """`html` and `setHtml` are the only way markup reaches the approval page
    (`PageChecks`' sink guard), and what stands between an agent-chosen string and the
    tables built from templates (the rules, the leases, the audit rows). Each case goes
    through `setHtml` onto a stand-in element, as the page's do."""

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        env = {**os.environ, "DOCKADE_UI_DIR": str(_served_dir())}
        # _NODE is absolute (shutil.which), no shell; the script names a temp copy.
        proc = subprocess.run(  # noqa: S603
            [_NODE, "--input-type=module", "-e", _HTML_PROBE],
            capture_output=True, text=True, timeout=60, check=False, env=env)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the dom.js probe:\n{proc.stderr}")
        cls.out = json.loads(proc.stdout)

    ESCAPED = "&lt;img src=x onerror=&quot;a(&#39;b&#39;)&quot;&gt; &amp; c"

    def refused(self, case: str, by: str) -> None:
        self.assertIsNotNone(self.out[case], f"{case}: nothing was refused")
        self.assertEqual(self.out[case][0], "Error", f"{case}: not the module's refusal")
        self.assertTrue(self.out[case][1].startswith(by + ": "), self.out[case])

    def test_the_module_exports_the_tag_and_the_sink_and_nothing_else(self):
        # `esc` exported would be a second way to build markup, a string the sink then
        # refuses; a `raw` would be the way round the tag.
        self.assertEqual(self.out["exports"], ["html", "setHtml"])

    def test_every_character_that_ends_text_or_an_attribute_is_escaped(self):
        self.assertEqual(self.out["text"], f"<td>{self.ESCAPED}</td>")
        self.assertEqual(self.out["dq"], f'<td title="{self.ESCAPED}">x</td>')
        self.assertEqual(self.out["sq"], f"<td title='{self.ESCAPED}'>x</td>")

    def assert_refusal(self, result, by: str = "html") -> None:
        self.assertIsNotNone(result, "nothing was refused")
        self.assertEqual(result[0], "Error", "not the module's refusal")
        self.assertTrue(result[1].startswith(by + ": "), result)

    def test_a_less_than_sign_that_starts_no_tag_name_is_refused(self):
        """The browser reads `<` before anything but a letter, or `</` before anything
        but a letter, as text or a comment. Modelling each reading is what two reviews
        found holes in, so a template may not have one: in each of the first four the
        tracker took ` t="` as opening a value and let `<img ${v}>` through as text."""
        for shape, result in self.out["no_tag_name"].items():
            with self.subTest(shape=shape):
                self.assert_refusal(result)
                # Before a plain value the in-tag rule refuses first: `put` sees the
                # value in the name state.
                if shape == "< before a value":
                    self.assertEqual(result[1], 'html: only a fragment or "" may sit '
                                                "inside a tag outside quotes")
                else:
                    self.assertIn("must start a tag name", result[1])

    def test_a_missing_value_is_empty_and_any_other_is_its_text(self):
        # A null or undefined cell renders blank, never "null"; 0 and false are values.
        self.assertEqual(self.out["missing"], "||0|false|42")

    def test_a_fragment_goes_in_once_as_markup_and_a_string_never_does(self):
        self.assertEqual(self.out["nested"], f"<b><i>{self.ESCAPED}</i></b>")
        self.assertEqual(self.out["array"], "<i>1</i>&lt;b&gt;2")
        # An untagged template is a string like any other, however it looks.
        self.assertEqual(self.out["untagged"], f"&lt;b&gt;{self.ESCAPED}&lt;/b&gt;")

    def test_inside_a_tag_only_a_fragment_or_nothing_may_go(self):
        self.assertEqual(self.out["in_tag"], '<tr class="o" id="a">')
        for case in ("in_tag_value", "in_tag_array", "in_tag_null", "unquoted",
                     "after_quoted", "after_quoted_sq", "tag_name", "end_tag"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_a_fragment_never_goes_inside_an_attribute_value(self):
        for case in ("fragment_in_dq", "fragment_in_sq"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_a_template_with_a_comment_or_declaration_is_refused(self):
        for case in ("comment", "declaration"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_only_a_tagged_template_makes_a_fragment(self):
        # Each is refused by a different one of the checks: a template object is an
        # array, frozen, with a `raw` array beside it.
        for case in ("string", "array_arg", "raw_array", "frozen_array", "array_like",
                     "mint"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_the_sink_takes_a_fragment_and_nothing_that_looks_like_one(self):
        for case in ("set_string", "set_object", "set_null", "set_proto"):
            with self.subTest(case=case):
                self.refused(case, "setHtml")

    def test_the_sink_refuses_markup_that_ends_inside_a_tag(self):
        for case in ("set_open", "set_open_quote"):
            with self.subTest(case=case):
                self.refused(case, "setHtml")

    def test_a_fragment_ends_where_it_was_placed(self):
        # The first is the shape that let `x onmouseover=…` in as attributes: the
        # fragment left the tag open, and the value after it was read as text.
        for case in ("open_fragment", "open_fragment_alone", "fragment_into_quote"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_a_fragment_is_read_again_where_it_is_placed(self):
        # ` a=${x}` is harmless text where it was written and an unquoted value where it
        # lands; a quoted value stays a quoted value.
        self.refused("retracked", "html")
        self.assertEqual(self.out["retracked_quoted"], f'<td title="{self.ESCAPED}">')

    def test_a_fragment_goes_only_between_tags_or_attributes(self):
        for case in ("fragment_after_eq", "fragment_opens_value", "fragment_in_attr_name"):
            with self.subTest(case=case):
                self.refused(case, "html")

    def test_a_quote_opens_a_value_only_after_an_equals_sign(self):
        # The browser reads `foo"` as an attribute's name and `b"` as part of an
        # unquoted value, so what follows is in the tag.
        for case in ("quote_in_name", "quote_in_allowed_name", "quote_in_unquoted"):
            with self.subTest(case=case):
                self.refused(case, "html")
        self.assertEqual(self.out["spaced_eq"], f'<td title = "{self.ESCAPED}" b>x</td>')

    def test_a_tag_closes_after_any_kind_of_attribute(self):
        self.assertEqual(self.out["bare_attr"], f"<td hidden>{self.ESCAPED}</td>")
        self.assertEqual(self.out["empty_eq"], f"<td a=>{self.ESCAPED}</td>")
        self.assertEqual(self.out["unquoted_constant"],
                         f'<td a=b title="{self.ESCAPED}" c=d>{self.ESCAPED}</td>')

    def test_an_element_whose_content_is_not_markup_is_refused(self):
        for name, result in self.out["raw"].items():
            with self.subTest(element=name):
                self.assertIsNotNone(result)
                self.assertEqual(result[0], "Error")
                self.assertTrue(result[1].startswith("html: "), result)
        self.refused("raw_split", "html")

    def test_a_value_goes_only_in_title_class_data_or_aria(self):
        """Default-deny: a URL, script or style attribute takes a value harmlessly
        quoted and harmful anyway, and so do others nobody listed (`<object data=`,
        `<animate values=`, `<meta content=`). The names match whole, in any case."""
        for name, results in self.out["refused_attr"].items():
            for quote, result in zip(("double", "single"), results):
                with self.subTest(attribute=name, quote=quote):
                    self.assert_refusal(result)
                    self.assertIn("no value in", result[1])
        for name, result in self.out["allowed_attr"].items():
            with self.subTest(attribute=name):
                self.assertEqual(result, f'<td {name}="x">')
        for shape, result in self.out["unsafe_after"].items():
            with self.subTest(shape=shape):
                self.assertIsNotNone(result)
                self.assertTrue(result[1].startswith("html: no value in href="), result)
        # A constant there is the template's own text.
        self.assertEqual(self.out["unsafe_constant"],
                         '<a href="#x" style="color: red">x</a>')

    def test_every_space_ends_an_attribute_name(self):
        # Read as `data-x` after each, and as `onclick`, refused.
        for space, (allowed, refused) in self.out["spaces"].items():
            with self.subTest(space=space):
                self.assertEqual(allowed, '<td title="a"' + json.loads(space)
                                 + 'data-x="x">')
                self.assert_refusal(refused)

    def test_an_equals_sign_after_a_value_starts_a_name_not_a_value(self):
        # `="…"` after a quoted value is an attribute named `="…"`, not a second value
        # for `title`.
        self.refused("eq_starts_name", "html")

    def test_a_fragment_may_follow_a_bare_attribute(self):
        self.assertEqual(self.out["after_bare_attr"], '<td hidden class="a">')
        # And end on one: `hidden` on a lease member is that.
        self.assertEqual(self.out["fragment_ends_bare"], "<td hidden>")

    def test_a_hand_built_template_object_gets_past_the_runtime_check(self):
        # Documented, not wanted: the check stops accidents, and the source guard
        # (`PageChecks.test_html_is_only_ever_a_tag_on_a_template`) stops this.
        self.assertEqual(self.out["hand_built"], "<b>x</b>")


class MarkupTemplateSourceTests(unittest.TestCase):
    """A template that builds markup without the `html` tag in front is a string: put
    into an `html` template it shows as escaped text, which only a browser shows, and
    only on a branch some fixture draws. The modules that build their tables with
    `html` keep every markup-looking literal tagged."""

    def test_every_template_with_markup_in_the_table_modules_is_tagged(self):
        for path in (AUDIT_JS, EGRESS_RULES_JS, LEASES_JS, GIT_JS, GRANTS_JS):
            with self.subTest(module=path.name):
                found = _templates(path.read_text())
                self.assertTrue(any(tag == "html" for tag, _ in found),
                                "no html`…` found — did the scan go blind?")
                self.assertEqual([text for tag, text in found
                                  if "<" in text and tag != "html"], [])

    def test_the_scan_finds_an_untagged_template_where_one_hides(self):
        # Nested in a tagged one, past a regex literal, strings and comments holding a
        # backtick, an escaped backtick, and a division.
        js = ('const r = /[`"/]\\/`/g, q = "`\\"", s = \'`\'; // a ` here\n'
              "/* and ` here */ const n = a / b / c;\n"
              'const t = html`<td>\\`${x ? `<b>${{y}.y}</b>` : ""}</td>`;\n')
        self.assertEqual(_templates(js), [("", "<b>${}</b>"),
                                          ("html", "<td>\\`${}</td>")])

    def test_the_sink_pattern_knows_every_parser(self):
        for use in ('el.innerHTML = s', 'el.outerHTML = s',
                    'el.insertAdjacentHTML("beforeend", s)',
                    'document.execCommand("insertHTML", false, s)', 'document.write(s)',
                    'document.writeln(s)', 'new DOMParser()',
                    'range.createContextualFragment(s)', 'frame.srcdoc = s',
                    'el.setHTML(s)', 'el.setHTMLUnsafe(s)', 'Document.parseHTML(s)',
                    'Document.parseHTMLUnsafe(s)'):
            with self.subTest(use=use):
                self.assertTrue(_MARKUP_SINKS.search(use))


class CodeOutsideLiteralsTests(unittest.TestCase):
    """`_code_outside_literals`, which `PageChecks`' cross-module name check uses so
    string, regex, and template text literals do not count as uses while `${…}` code
    still does."""

    def test_keeps_code_and_substitutions_while_blanking_literals_comments_and_imports(
        self,
    ):
        js = (
            'import { importedOnly } from "./other.js";\n'
            "// lineCommentOnly\n"
            "const a = plainCode(); // trailingCommentOnly\n"
            "/* blockCommentOnly */\n"
            'const b = "inDouble";\n'
            "const c = 'it\\'s inSingle';\n"
            "const d = /inRegex/g;\n"
            "const e = `inTemplate ${inSubst()} and "
            "${flag ? `nested ${inNestedSubst()}` : 'x'}`;\n"
            'const f = "/*"; const keptAfterStringComment = x/*c*/y;\n'
            "/* laterBlock */\n"
            "const g = `${left}${right}`;\n"
            "const h = tag`${taggedSubst()}`;\n"
        )
        view = _code_outside_literals(js)
        for kept in ("plainCode", "inSubst", "inNestedSubst",
                     "keptAfterStringComment", "x", "y", "left", "right",
                     "tag", "taggedSubst"):
            with self.subTest(kept=kept):
                self.assertRegex(view, rf"\b{kept}\b")
        for dropped in ("importedOnly", "lineCommentOnly", "trailingCommentOnly",
                        "blockCommentOnly", "inDouble", "inSingle", "inRegex",
                        "inTemplate", "laterBlock"):
            with self.subTest(dropped=dropped):
                self.assertNotRegex(view, rf"\b{dropped}\b")

    def test_scan_failures_name_the_scan(self):
        cases = (
            ("unclosed double quote", 'const s = "open'),
            ("unclosed single quote", "const s = 'open"),
            ("trailing backslash in string", 'const s = "open\\'),
            ("unclosed template", "const t = `open"),
            ("trailing backslash in template", "const t = `open\\"),
            ("unclosed nested template", "const t = `${`open"),
            ("unclosed block comment", "/* open"),
            ("slash-star-slash block comment", "/*/"),
            ("regex runs off line", "const r = /open\n/;"),
            ("unclosed regex at EOF", "const r = /open"),
            ("trailing backslash in regex", "const r = /open\\"),
            ("unclosed brace", "function f() {"),
            ("extra brace", "function f() {}}"),
        )
        for label, js in cases:
            for fn in (_code_outside_literals, _templates):
                with self.subTest(case=label, scanner=fn.__name__), \
                     self.assertRaisesRegex(AssertionError, "the JS scan lost its place"):
                    fn(js)

    def test_cross_module_check_catches_code_and_template_uses_and_ignores_strings(
        self,
    ):
        def run_with_plant(extra: str) -> None:
            class _Planted(ApprovalPageTests):
                def texts(self):
                    real = super().texts()
                    return {**real, "audit.js": real["audit.js"] + extra}

            _Planted(
                "test_a_name_used_across_modules_is_imported_and_exported"
            ).test_a_name_used_across_modules_is_imported_and_exported()

        for kind, plant in (
            ("plain code", "\nfunction _planted() { return connectStream(); }\n"),
            ("template substitution", "\nconst _planted = `${x}${connectStream()}`;\n"),
        ):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                AssertionError,
                r"(?s)connectStream.*audit\.js uses these from stream\.js "
                r"without importing them",
            ):
                run_with_plant(plant)

        run_with_plant('\nconst _planted = "connectStream";\n')


class CallSiteSourceTests(unittest.TestCase):
    """Two call sites whose argument or order the unit probes cannot see: the sweep's in
    holds.js and the dismiss handler's in saturation.js."""

    def test_the_sweep_call_site_passes_a_per_card_dwell(self):
        """`shouldSweep` grew a minimum dwell because the `expired — default-denied`
        marker was swept within about a second whenever the cursor was outside the
        pending list. That floor defaults to `0`, which keeps the two-argument
        behaviour intact — and means **dropping the argument at the call site silently
        restores the bug** with every unit test still passing, because they call the
        function directly. So the call site itself is asserted."""
        js = HOLDS_JS.read_text()
        calls = re.findall(r"shouldSweep\(([^)]*)\)", js)
        # The definition is the one mentioning its own parameter names; the rest are
        # real call sites.
        sites = [c for c in calls if "ageMs" not in c]
        self.assertEqual(len(sites), 1, f"unexpected shouldSweep call sites: {calls}")
        self.assertEqual(
            len(sites[0].split(",")), 3,
            "sweep() must pass the departed card's dwell as the third argument, or an "
            "expired hold is swept before it can be read")
        self.assertIn("dwell", sites[0])

    def test_the_dismiss_handler_acknowledges_and_then_believes_the_backend(self):
        """Two lines in `mountSaturation` that unit tests cannot reach, and they are each
        other's safety net — which is exactly why both are asserted here.

        The click must acknowledge via `ackCount`. A hardcoded number there hides the
        banner, returns 200, and silently fails to persist — the very bug server-side
        acknowledgement was added to fix. That mistake IS detectable at runtime,
        because the endpoint echoes what it recorded and the banner reappears at once
        if it disagrees. But only while the handler reads that echo rather than
        assuming its own number stuck. Drop the echo and the detector goes with it.

        Source-level and ugly, for the reason the sweep guard above is: the honest
        alternative is making omission impossible, and a call site passing the wrong
        literal cannot be designed away."""
        js = SATURATION_JS.read_text()
        handler = re.search(r"satDismiss\.addEventListener\(.*?\n  \}\);", js, re.S)
        self.assertIsNotNone(handler, "dismiss handler not found — did the wiring move?")
        body = handler.group(0)
        self.assertIn("ackCount(", body,
                      "the dismiss click must acknowledge ackCount(...), not a literal")
        self.assertRegex(
            body, r"localAck\s*=\s*Number\([^;]*\.acknowledged\)",
            "the handler must adopt the acknowledgement the BACKEND recorded; without "
            "that echo a wrong count fails silently instead of re-raising the banner")
#: Every name the page's modules may use without declaring or importing it: the
#: browser's own that the page uses today. Anything else is treated as a name no scope
#: provides, so using a further browser global is an edit here, reviewed as one.
_BROWSER_GLOBALS = frozenset({
    "Array", "Boolean", "Date", "Error", "EventSource", "JSON", "Map", "Math", "NaN",
    "Notification", "Number", "Object", "Set", "String", "URLSearchParams",
    "URL", "clearTimeout", "document", "encodeURIComponent", "fetch", "location",
    "performance", "setInterval", "setTimeout", "window",
})

# The bytecodes V8 emits for a name it resolved to no local, closure slot or import.
# A function past 255 feedback slots or constants prints them `.Wide` or `.ExtraWide`
# (`start()` is one: `LdaGlobal.Wide [192], [388]`). The lookup-slot forms are for
# sloppy-mode `eval`, which a module cannot have; they are matched in case.
_GLOBAL_ACCESS = re.compile(
    r"\b(?:LdaGlobal|LdaGlobalInsideTypeof|StaGlobal|LdaLookupGlobalSlot\w*)"
    r"(?:\.(?:Wide|ExtraWide))?\s+\[(\d+)\]")
_POOL_STRING = re.compile(r"^\s+(\d+): 0x[0-9a-f]+ <String\[\d+\]: [a-z]*#(.*)>$", re.M)


def _free_names(paths: list[Path]) -> dict[str, set[str]]:
    """Each name the modules at `paths` read or write as a global, mapped to the
    functions that do. `--no-lazy` compiles every function at import, the never-called
    ones too, so this sees a name in a click handler nothing has clicked yet. The
    imports are static, so the entry script adds no global of its own."""
    if not _NODE:
        raise AssertionError(
            "node is not installed and DOCKADE_REQUIRE_TOOLS is set — refusing to "
            "report success for the free-name check. Install node, or drop strict mode "
            "to skip it knowingly.")
    entry = "".join(f'import "{p.as_uri()}";\n' for p in paths)
    # A governed sandbox sets NODE_USE_ENV_PROXY beside a proxy variable, and with
    # both Node compiles its own proxy internals into the dump, whose globals are not
    # the page's. Removed rather than overridden with --no-use-env-proxy, which Node
    # before 24.5 and 22.21 rejects; NODE_OPTIONS can carry --use-env-proxy too.
    env = {k: v for k, v in os.environ.items()
           if k not in ("NODE_USE_ENV_PROXY", "NODE_OPTIONS")}
    # _NODE is absolute (shutil.which), no shell, and the script names repo or
    # temporary paths only.
    proc = subprocess.run(  # noqa: S603
        [_NODE, "--no-lazy", "--print-bytecode", "--input-type=module", "-e", entry],
        capture_output=True, text=True, timeout=60, check=False, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"node could not import the modules:\n{proc.stderr}")
    found: dict[str, set[str]] = {}
    for block in proc.stdout.split("[generated bytecode for function: ")[1:]:
        function = block.split(" (", 1)[0] or "(anonymous)"
        pool = dict(_POOL_STRING.findall(block))
        for index in _GLOBAL_ACCESS.findall(block):
            found.setdefault(pool.get(index, f"<constant {index}>"), set()).add(function)
    return found


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class FreeNameTests(unittest.TestCase):
    """`_free_names`, which PageChecks runs over each page, shown to find a free name
    where a move leaves one."""

    def test_a_planted_free_name_is_found_inside_a_handler_nothing_calls(self):
        # The shape a move leaves behind: a closure inside a mount function, reading a
        # name that was a local of `start()`.
        with tempfile.TemporaryDirectory() as tmp:
            planted = Path(tmp) / "planted.js"
            planted.write_text(
                "export function mount(el) {\n"
                '  el.addEventListener("click", () => cards.get(el.id));\n'
                "}\n")
            found = _free_names([planted])
        self.assertEqual(found.get("cards"), {"(anonymous)"})

    def test_a_planted_free_name_is_found_in_a_function_as_large_as_start(self):
        # Past 255 feedback slots the access is printed with a `.Wide` prefix, and
        # `start()` is past it, so a name left at its end is in this form.
        calls = "".join(f"  o.m{i}();\n" for i in range(300))
        with tempfile.TemporaryDirectory() as tmp:
            planted = Path(tmp) / "planted.js"
            planted.write_text(f"export function start(o) {{\n{calls}  return cards;\n}}\n")
            found = _free_names([planted])
        self.assertEqual(found.get("cards"), {"start"})

    def test_a_governed_session_s_node_proxy_settings_add_no_names(self):
        # With NODE_USE_ENV_PROXY (or --use-env-proxy) and a proxy variable both set,
        # as in every governed session, Node's proxy internals would be in the dump.
        planted_env = {"NODE_USE_ENV_PROXY": "1", "NODE_OPTIONS": "--use-env-proxy",
                       "HTTPS_PROXY": "http://egress-proxy.invalid:8080",
                       "HTTP_PROXY": "http://egress-proxy.invalid:8080"}
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.dict(os.environ, planted_env):
            planted = Path(tmp) / "planted.js"
            planted.write_text("export function mount(el) { return cards.get(el.id); }\n")
            found = _free_names([planted])
        self.assertEqual(set(found), {"cards"})


class PageChecks:
    """What every page here must keep true across its files, run for each page by a
    TestCase that names it (``ApprovalPageTests`` below, ``TasksPageTests`` in
    ``tests/test_tasks_ui_js.py``). Each check spans two files with no compiler between
    them — markup and script, script and stylesheet, the module list, the Dockerfile and
    the imports, the page's fetches and its server's relay table — so each is checked
    rather than trusted."""

    UI_DIR: ClassVar[Path]
    APP: ClassVar[types.ModuleType]
    #: The paths the page's own server answers, besides its modules.
    LOCAL: ClassVar[frozenset[str]]
    #: Fewer fetch/EventSource calls found than this is the scan going blind, not the
    #: page calling less: each page's count today, less a margin.
    MIN_CALLS: ClassVar[int]
    #: The one module that hands markup to the browser, through `setHtml`, or None for
    #: a page that builds all of its elements with the DOM.
    MARKUP_MODULE: ClassVar[str | None]

    @property
    def index(self) -> str:
        return (self.UI_DIR / "index.html").read_text()

    def texts(self) -> dict[str, str]:
        return _module_texts(self.UI_DIR)

    def element_ids(self, js: str) -> set[str]:
        """The ids the script reaches for; a page that builds some by concatenation
        adds them."""
        return set(re.findall(r"""getElementById\(["']([^"']+)["']\)""", js))

    def test_every_css_variable_used_is_defined(self):
        """A `var(--typo)` is SILENT: the declaration still parses, the page still
        renders, and the styling simply never happens — the property falls through to
        whatever was inherited. Found by writing one (`var(--muted)` for `--dim`), and
        the reason it is worth a guard is that nothing about the running page looks
        wrong afterwards."""
        css = self.index
        root = re.search(r":root\s*\{(.*?)\}", css, re.S)
        self.assertIsNotNone(root, "the :root palette block moved")
        defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", root.group(1)))
        used = set(re.findall(r"var\((--[a-z0-9-]+)", css))
        self.assertTrue(used, "no custom properties used — has the stylesheet moved?")
        self.assertEqual(used - defined, set(),
                         "used but never defined, so the declarations naming them "
                         "do nothing")

    def test_the_page_carries_no_inline_script(self):
        # `script-src 'self'` is only worth sending while there is none: re-inlining
        # would break nothing visible and reduce the CSP to decoration.
        html = self.index
        self.assertNotIn("<script>", html)
        self.assertNotIn("javascript:", html)
        # No inline handlers either (onclick=, onload=, …), which 'self' also forbids.
        self.assertNotRegex(html, r"<[^>]+\son[a-z]+\s*=")

    def test_the_page_loads_the_script_from_this_origin(self):
        html = self.index
        # As a MODULE: the entry imports the others, and a classic script stops at
        # its first `import` with a SyntaxError — a blank page, and nothing here to
        # say why.
        self.assertIn('<script type="module" src="/app.js">', html)
        # Never a third party: a UI here must not fetch its own logic from a CDN,
        # which is also why the favicon is an inline data URI.
        self.assertNotIn("//cdn", html)
        self.assertNotRegex(html, r'src="https?://')

    def test_the_policy_still_permits_what_the_page_actually_uses(self):
        # The favicon is a data: URI and the styles an inline block, so img-src and
        # style-src must keep allowing them — the CSP (ui-common/guards.py) and each
        # page have to be edited together or the icon or the styles silently go.
        html = self.index
        csp = _directives(self.APP.guards.CSP)
        self.assertIn("data:image/svg+xml", html)
        self.assertEqual(csp["img-src"], ["data:"])
        self.assertIn("<style>", html)
        self.assertEqual(csp["style-src"], ["'unsafe-inline'"])

    def test_the_hidden_attribute_survives_this_stylesheet(self):
        """The script hides things by setting `.hidden`, which relies on the UA rule
        `[hidden] { display: none }` — and that rule loses to ANY author rule setting
        `display` on the same element, because author beats user-agent at equal
        specificity. `.saturation` and `.countdown` both set `display: flex`, so both
        were visible while the script believed otherwise; the saturation banner shipped
        as a permanently open empty panel offering a Dismiss button.

        Guarding the global override rather than enumerating the elements is the point:
        one rule makes the whole class impossible, whereas a per-element list is a list
        someone has to remember to extend."""
        html = self.index
        self.assertRegex(
            html, r"\[hidden\]\s*\{[^}]*display:\s*none\s*!important",
            "index.html must carry a global `[hidden] { display: none !important; }`. "
            "Without it, any rule that sets `display` on an element the script hides "
            "leaves it on screen — see this test's docstring.")
        # A NARROWER re-patch is a signal the global rule was lost or misunderstood.
        # Comments stripped first: a rationale may quote `[hidden] {` in prose.
        rules = re.sub(r"/\*.*?\*/", "", html, flags=re.S)
        narrower = [s for s in re.findall(r"^\s*([^{\n]*\[hidden\][^{\n]*)\{", rules, re.M)
                    if s.strip() != "[hidden]"]
        self.assertEqual(narrower, [],
                         "a scoped [hidden] rule is redundant with the global one; if "
                         "it is there because the global rule stopped working, fix that")

    def test_every_element_the_script_reaches_for_exists_in_the_page(self):
        """A `getElementById` that matches nothing returns null, and the very next line
        dereferences it, so a renamed id is a TypeError that only appears in a browser
        — with no test and no linter between the edit and the operator."""
        js = "\n".join(self.texts().values())
        html = self.index
        ids = self.element_ids(js)
        self.assertTrue(ids, "no getElementById found — did the page's wiring move?")
        for element_id in sorted(ids):
            self.assertRegex(html, rf'id="{re.escape(element_id)}"',
                             f'the page reaches for #{element_id}, which index.html '
                             f'does not define')

    def test_every_endpoint_the_page_calls_is_served_or_relayed(self):
        """The relay allowlist is deliberately narrow, so a `fetch()` added without its
        path in `_RELAY_ROUTES` is a 403 that appears only when a real operator loads
        the page against a real upstream. Paths only, not methods: the method-level
        allowlist has its own tests beside each app's. The converse is below."""
        js = "\n".join(self.texts().values())
        local = self.LOCAL | {f"/{name}" for name in self.APP.UI_MODULES}
        calls = _requested_paths(js)
        self.assertGreaterEqual(len(calls), self.MIN_CALLS,
                                "too few fetch/EventSource calls found — did the page's "
                                "I/O move somewhere this cannot see?")
        for variants in calls:
            self.assertTrue(
                any(p in local or any(self.APP._relay_allowed(method, p)
                                      for method in ("GET", "POST"))
                    for p in variants),
                f"the page calls {variants[0]}, which its server neither serves nor "
                f"relays — add it to _RELAY_ROUTES or it will 403 in the browser")

    def test_every_relayed_route_is_actually_called(self):
        """The converse, and the one that keeps a default-deny allowlist worth reading:
        an entry with no caller cannot be reasoned about, because nothing breaks if it
        is wrong. Deliberately has NO exception list: a route that must stay without a
        caller should arrive with its reason, as a change to this test."""
        js = "\n".join(self.texts().values())
        calls = [p for variants in _requested_paths(js) for p in variants]
        self.assertTrue(calls, "no fetch/EventSource calls found")
        unused = [f"{method} {pattern.pattern}"
                  for method, pattern in self.APP._RELAY_ROUTES
                  if not any(pattern.match(c) for c in calls)]
        self.assertEqual(unused, [], "these routes cross the relay but nothing on the "
                                     "page calls them — drop them, or wire them up")

    def test_the_modules_the_app_serves_are_the_files_it_is_served_from(self):
        # Both directions in one equality: a file nobody listed is a 404 in the
        # browser, and a listed file nobody wrote is one too.
        self.assertEqual(set(self.APP.UI_MODULES), set(self.texts()))
        self.assertIn("app.js", self.APP.UI_MODULES)

    def test_every_module_is_copied_into_the_image(self):
        # The app's UI_DIR points into the image, and the Dockerfile copies files by
        # name, from the folder each sits in. A module left out of it passes every test
        # here and 404s in the container — and the first `import` of it stops the page.
        dockerfile = (self.UI_DIR / "Dockerfile").read_text()
        for name, path in _module_paths(self.UI_DIR).items():
            with self.subTest(module=name):
                source = path.relative_to(ROOT).as_posix()
                self.assertRegex(dockerfile,
                                 rf"(?m)^COPY {re.escape(source)} \./{re.escape(name)}$")
        copied = set(re.findall(r"(?m)^COPY \S+\.js \./(\S+\.js)$", dockerfile))
        self.assertEqual(copied, set(self.APP.UI_MODULES), "copied but not served")

    def test_no_module_name_is_in_both_folders(self):
        # The image copies both into one directory, so the second would replace the
        # first there while the tests read whichever they found first.
        here = {p.name for p in self.UI_DIR.glob("*.js")}
        common = {p.name for p in COMMON_DIR.glob("*.js")}
        self.assertEqual(here & common, set())

    def test_every_import_names_a_served_module_and_every_module_is_imported(self):
        # The browser fetches `./x.js` from this origin, so an import of a file
        # outside `UI_MODULES` is a 404 at load time. The converse keeps the list
        # honest: a served module nothing imports is a file the page does not use.
        texts = self.texts()
        imported = {name for js in texts.values() for name in _imports(js)}
        self.assertEqual(imported - set(self.APP.UI_MODULES), set(),
                         "imported but not served — add it to UI_MODULES")
        self.assertEqual(set(self.APP.UI_MODULES) - imported - {"app.js"}, set(),
                         "served but nothing imports it — the page never loads it")

    def test_a_name_used_across_modules_is_imported_and_exported(self):
        """The two mistakes a move between files makes, and only a browser reports:
        a name used without an import is a ReferenceError the first time that code
        runs, and an import of a name the module does not export stops the page at
        link time, blank. Neither is a syntax error, so `node --check` passes both."""
        texts = self.texts()
        exports = {name: _exports(js) for name, js in texts.items()}
        for user, js in texts.items():
            imports = _named_imports(js)
            code = _code_outside_literals(js)
            for module, names in imports.items():
                self.assertEqual(
                    names - exports[module], set(),
                    f"{user} imports these from {module}, which does not export them")
            for module, names in exports.items():
                if module == user:
                    continue
                used = {n for n in names if re.search(rf"\b{re.escape(n)}\b", code)}
                self.assertEqual(
                    used - imports.get(module, set()), set(),
                    f"{user} uses these from {module} without importing them")

    def test_every_free_name_in_the_page_is_a_browser_global(self):
        """A name a module neither declares nor imports, such as a `start()` local left
        behind by a move, is a ReferenceError only when the code using it runs, often
        at a click. The cross-module test above cannot see one that is no module's
        export. V8 can: it compiles such a name as a global access, and a page's only
        globals are the browser's."""
        if not _NODE and not _STRICT:
            self.skipTest("node is not installed")
        found = _free_names(sorted(_served_dir(self.UI_DIR).glob("*.js")))
        # Every module that touches the DOM reads `document`, so a run that found
        # nothing is a node whose dump format changed, not a clean page.
        self.assertIn("document", found, "the dump was not parsed; did node change it?")
        unknown = {name: sorted(fns) for name, fns in found.items()
                   if name not in _BROWSER_GLOBALS}
        self.assertEqual(unknown, {},
                         "used by these functions and declared or imported nowhere")

    def test_each_module_imports_as_the_page_s_entry(self):
        """Modules here import each other in cycles, which is safe while none reads
        another's `let` or `const` as it loads. Such a read throws or silently copies a
        starting value, depending on which module the entry reaches first, so through
        app.js alone it can pass. When the module being read is itself the entry, the one
        that reads it, being among its imports, runs first and throws."""
        if not _NODE:
            if not _STRICT:
                self.skipTest("node is not installed")
            self.fail("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        for path in sorted(_served_dir(self.UI_DIR).glob("*.js")):
            with self.subTest(module=path.name):
                # _NODE is absolute (shutil.which), no shell, a repo file's copy.
                proc = subprocess.run(  # noqa: S603
                    [_NODE, "--input-type=module", "-e", f'import "{path.as_uri()}";'],
                    capture_output=True, text=True, timeout=60, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_every_element_a_module_declares_is_looked_up_once_in_its_mount(self):
        """A surface's elements live in module-level `let`s that its `mount…()`
        functions assign, because a lookup at import would fail under node. A lookup
        left out of the mount is a name that resolves and holds `undefined`, a TypeError
        at the first click that reaches it. So each name a module declares with a bare
        `let` must be looked up exactly once, inside a mount function."""
        declared_anywhere = False
        for module, js in self.texts().items():
            names = [n.strip() for block in re.findall(r"^let ([\w\s,]+);$", js, re.M)
                     for n in block.split(",")]
            mounts = "\n".join(re.findall(
                r"^(?:export )?function mount\w*\([^)]*\) \{\n(.*?)^\}", js, re.M | re.S))
            for name in names:
                declared_anywhere = True
                lookup = rf"^\s+{name} = document\.getElementById\("
                with self.subTest(module=module, element=name):
                    self.assertEqual(len(re.findall(lookup, mounts, re.M)), 1,
                                     "looked up in no mount function, or in two")
                    self.assertEqual(len(re.findall(lookup, js, re.M)), 1,
                                     "looked up outside a mount function too")
        # The pattern is in use, so a regex that stopped matching it would pass empty.
        self.assertTrue(declared_anywhere, "no bare `let` found; did the shape change?")

    def test_markup_reaches_the_page_only_through_the_declared_module(self):
        """A string parsed as markup is where an agent-chosen value can become an
        element, so each page has at most one place that does it: `setHtml` on the
        approval page, which takes only what the escaping `html` tag built, and none on
        the tasks page. Any other module naming a parser fails here, whether or not
        what it parses could carry such a value. The declared module must still name
        `innerHTML`, or this would pass while guarding nothing."""
        texts = self.texts()
        if self.MARKUP_MODULE is not None:
            self.assertIn(self.MARKUP_MODULE, texts)
        for name, js in texts.items():
            with self.subTest(module=name):
                found = sorted(set(_MARKUP_SINKS.findall(_code(js))))
                self.assertEqual(found,
                                 ["innerHTML"] if name == self.MARKUP_MODULE else [])

    def test_html_is_only_ever_a_tag_on_a_template(self):
        """Called with a string or an array, `html` throws, but only when that line
        runs, and a hand-built template object (a frozen array with a `raw`) gets past
        that check: this guard is what stops one. A module aliasing `html` or importing
        its module whole is one a reader of this guard can no longer follow. So outside
        its own module `html` is always directly followed by a backtick, and the module
        is imported by name for `html` and `setHtml` alone."""
        for name, js in self.texts().items():
            if name == self.MARKUP_MODULE:
                continue
            with self.subTest(module=name):
                # Strings are not stripped, so a literal such as "text/html" trips this;
                # one that is ever needed means stripping strings from `code` first.
                self.assertEqual(re.findall(r"(?<![\w$.])html\b(?!`).{0,12}", _code(js)),
                                 [], "`html` used other than as html`…`")
                module = re.escape(self.MARKUP_MODULE or "")
                every = re.findall(rf'from\s+"\./{module}"', js)
                named = re.findall(rf'import \{{[^}}]*\}}\s*from\s+"\./{module}"', js)
                self.assertEqual(len(every), len(named), "imported other than by name")
                self.assertLessEqual(
                    _named_imports(js).get(self.MARKUP_MODULE, set()), {"html", "setHtml"})


class ApprovalPageTests(PageChecks, unittest.TestCase):
    UI_DIR = UI_DIR
    APP = ui
    LOCAL = frozenset({"/", "/healthz", "/tasks-link"})
    MIN_CALLS = 20
    MARKUP_MODULE = "dom.js"

    def test_the_link_to_the_tasks_ui_opens_apart_from_this_page(self):
        # A new tab with no `window.opener` handle back on this one, and no referrer:
        # the page it opens renders what agents wrote.
        link = re.search(r'<a id="tasks-link"[^>]*>', self.index)
        self.assertIsNotNone(link)
        self.assertIn('target="_blank"', link.group(0))
        self.assertIn('rel="noopener noreferrer"', link.group(0))

    def element_ids(self, js: str) -> set[str]:
        ids = super().element_ids(js)
        # The per-view ids are built by concatenation (`"view-" + v`), so expand them
        # from the view list rather than pretending the regex could see them.
        views = re.search(r"const VIEWS = \[([^\]]+)\]", js)
        self.assertIsNotNone(views, "VIEWS list not found — did the view wiring move?")
        for view in re.findall(r'"([^"]+)"', views.group(1)):
            ids.update({f"view-{view}", f"tab-{view}"})
        self.assertIn("pending-empty", ids)  # the keyed-render empty state
        return ids

    def test_only_the_module_that_owns_a_shared_state_assigns_it(self):
        # Assigning an imported binding fails only at run time (TypeError), which
        # link-time import/export checks miss. Each is written by its own module alone,
        # ignoring == / === comparisons.
        for name, owner in (("streamUp", "stream.js"), ("pendingCount", "holds.js")):
            assign = re.compile(rf"\b{name}\s*(?:=(?!=)|[+-]=|\+\+|--)"
                                rf"|(?:[+-]{{2}})\s*\b{name}\b")
            for module, js in self.texts().items():
                with self.subTest(state=name, module=module):
                    code = _code(js)
                    if module == owner:
                        # Past its declaration's own starting value.
                        self.assertTrue(
                            assign.findall(code.replace(f"let {name} =", "")),
                            "its owner never writes it")
                    else:
                        self.assertEqual(assign.findall(code), [],
                                         f"assigned outside {owner}")


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class PinnedAllowViewTests(unittest.TestCase):
    """How the Tools tab shows a pin: as stored, every non-ASCII character spelled out,
    and in words when it decides nothing."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_a_plain_pin_is_shown_exactly_as_stored(self):
        plain = self.probe["pins"]["plain"]
        self.assertEqual(plain["text"], '{"owner":"acme","repo":"dockade"}')
        self.assertFalse(plain["escaped"])

    def test_a_homoglyph_is_spelled_out_where_a_payload_would_only_note_it(self):
        # A Cyrillic a in `owner` looks Latin on screen and pins a different owner.
        homoglyph = self.probe["pins"]["homoglyph"]
        self.assertEqual(homoglyph["text"], '{"owner":"l\\u0430rsvikb"}')
        self.assertTrue(homoglyph["escaped"])

    def test_a_bidi_override_is_spelled_out(self):
        self.assertEqual(self.probe["pins"]["bidi"]["text"],
                         '{"repo":"safe\\u202eevil"}')

    def test_a_large_integer_is_not_rounded_by_a_parse(self):
        self.assertIn("9007199254740993", self.probe["pins"]["big"]["text"])

    def test_a_missing_pin_set_shows_nothing_rather_than_throwing(self):
        self.assertEqual(self.probe["pins"]["missing"], {"text": "", "escaped": False})

    def test_the_backends_decides_is_what_makes_a_pin_live(self):
        self.assertTrue(self.probe["pins"]["live"]["live"])

    def test_an_inert_pin_says_which_condition_it_fails(self):
        pins = self.probe["pins"]
        for key, words in (("unreadable", "can read"), ("unruled", "no rule"),
                           ("under_allow", "the rule allows"),
                           ("under_deny", "the rule denies"), ("disabled", "disabled")):
            with self.subTest(state=key):
                self.assertFalse(pins[key]["live"])
                self.assertIn(words, pins[key]["text"])

    def test_a_permanent_pin_never_expires_and_a_timed_one_counts_down(self):
        pins = self.probe["pins"]
        self.assertEqual(pins["expiry_permanent"]["text"], "never")
        self.assertFalse(pins["expiry_permanent"]["timed"])
        self.assertEqual(pins["expiry_minutes"]["text"], "16m 40s")
        self.assertEqual(pins["expiry_hours"]["text"], "5h 16m")
        self.assertEqual(pins["expiry_from_the_cell"], pins["expiry_minutes"])
        self.assertFalse(pins["expiry_minutes"]["lapsed"])

    def test_a_pin_that_lapses_on_screen_is_the_moment_to_ask_again(self):
        lapsed = self.probe["pins"]["expiry_lapsed"]
        self.assertTrue(lapsed["lapsed"])
        self.assertEqual(lapsed["text"], "0s")

    def test_a_lapsed_row_asks_again_on_a_slow_timer_and_never_every_tick(self):
        # Slow enough that the tick is never a poll, and repeated, so a browser clock
        # ahead of the control plane's cannot leave the row at "0s" for good.
        lapses = self.probe["pins"]["lapses"]
        self.assertEqual(lapses["retry_ms"], 5000)
        self.assertEqual(lapses["first"], ["1@2000"])
        self.assertEqual(lapses["too_soon"], ["1@9000"])
        self.assertEqual(lapses["again"], ["1@2000", "1@9000"])
        self.assertEqual(lapses["live"], [])

    def test_the_status_line_says_what_an_empty_or_stale_list_means(self):
        pins = self.probe["pins"]
        self.assertTrue(pins["status_empty"]["show"])
        self.assertIn("raises a card", pins["status_empty"]["text"])
        self.assertEqual(pins["status_stale"]["level"], "warn")
        self.assertIn("may be missing", pins["status_stale"]["text"])
        self.assertFalse(pins["status_quiet"]["show"])


class PinnedAllowTableSourceTests(unittest.TestCase):
    """The pins table touches the DOM, in `mcp.js`, so what would fail silently is
    asserted against the source, as for the tool rules."""

    def setUp(self):
        src = MCP_JS.read_text()
        self.rows = _fn_body(src, "renderToolPins(rows)", "")

    def test_the_values_are_set_as_text_and_from_the_stored_form(self):
        # Agent-authored values, so never markup, and never a parsed-and-restringified
        # copy of them.
        self.assertNotIn("innerHTML", self.rows)
        self.assertNotIn("setHtml(", self.rows)
        self.assertIn("pinText(row.pins_json)", self.rows)
        self.assertNotIn("JSON.stringify", self.rows)

    def test_a_timed_pins_cell_carries_its_deadline_for_the_tick(self):
        self.assertIn("leftCell.dataset.expires = String(row.expires_at)", self.rows)
        tick = _fn_body(MCP_JS.read_text(), "updatePinCountdowns()", "")
        # The tick moves cells, and fetches the table again only for the rows
        # `pinLapsesDue` names, recording when it asked.
        self.assertNotIn("renderToolPins", tick)
        self.assertIn("const due = pinLapsesDue(cells, pinLapsesAsked, now)", tick)
        self.assertIn("for (const key of due) pinLapsesAsked.set(key, now)", tick)
        self.assertIn("if (due.length) refreshToolPins()", tick)
        # And forgets the rows no longer shown, so a page left open does not grow it.
        self.assertIn("if (!shown.has(key)) pinLapsesAsked.delete(key)", tick)
        self.assertEqual(tick.count("refreshToolPins("), 1)
        self.assertIn("updatePinCountdowns();", APP_JS.read_text()
                      .split("setInterval(() => {", 1)[1]
                      .split("}, 1000)", 1)[0])

    def test_there_is_no_way_to_add_a_pin_from_this_view(self):
        # A pin is written by resolving a card, as a lease is.
        html = INDEX_HTML.read_text()
        section = html.split('id="toolpincount"', 1)[1].split("</section>", 1)[0]
        self.assertNotIn("<form", section)
        self.assertNotIn("<input", section)


class PinPanelTests(unittest.TestCase):
    """What the card's "Allow + pin" panel says it is about to write."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_nothing_ticked_writes_nothing(self):
        none = self.probe["tool"]["pin_preview"]["none"]
        self.assertFalse(none["ok"])
        self.assertEqual(none["fields"], [])

    def test_the_sentence_names_the_values_and_every_field_left_free(self):
        owner = self.probe["tool"]["pin_preview"]["owner"]
        self.assertTrue(owner["ok"])
        self.assertIn('with owner = "acme" runs without a card', owner["text"])
        # `repo` is unticked and `reviewers` unpinnable: both are free, and so is
        # anything the call did not set.
        self.assertIn("free: repo, reviewers, and any this call did not set",
                      owner["text"])
        self.assertEqual(owner["label"], "Confirm — allow and pin owner for good")
        self.assertEqual(owner["timedLabel"], "Confirm — allow and pin owner for 4 h")

    def test_a_value_is_spelled_out_before_it_becomes_policy(self):
        both = self.probe["tool"]["pin_preview"]["both"]
        self.assertIn('repo = "d\\u0430"', both["text"])
        self.assertEqual(both["fields"], ["owner", "repo"])

    def test_pinning_every_field_still_says_what_is_free(self):
        every = self.probe["tool"]["pin_preview"]["every"]
        self.assertIn("one it did not set is still free", every["text"])

    def test_the_timed_button_promises_no_number_it_does_not_know(self):
        # Before /api/config answers. The backend owns the duration, so the button
        # still pins; what is unknown is only what to call it.
        unknown = self.probe["tool"]["pin_preview"]["unknown_duration"]
        self.assertEqual(unknown["timedLabel"], "Confirm — allow and pin owner for a while")
        self.assertEqual(self.probe["tool"]["pin_preview"]["none"]["timedLabel"],
                         "Pin for 4 h")

    def test_only_offered_fields_can_be_pinned(self):
        unoffered = self.probe["tool"]["pin_preview"]["unoffered"]
        self.assertFalse(unoffered["ok"])
        self.assertEqual(unoffered["fields"], [])


class PinPanelSourceTests(unittest.TestCase):
    """The panel's DOM half, asserted against the source like the persist panel."""

    def setUp(self):
        self.src = HOLDS_JS.read_text()
        self.panel = _fn_body(self.src, "buildPinConfirm(entry, a, options)", "")

    def test_values_are_text_and_spelled_out(self):
        self.assertNotIn("innerHTML", self.panel)
        self.assertNotIn("setHtml(", self.panel)
        self.assertIn("code.textContent = pinText(f.value).text", self.panel)

    def test_nothing_starts_ticked(self):
        # Pinning every field answers only this call and pinning none is not a pin, so
        # there is no safe default to pre-select.
        self.assertNotIn("checked = true", self.panel)

    def test_confirm_sends_only_what_the_preview_confirmed(self):
        # Each button by its own half: the two touch different rows of a pin set.
        self.assertIn('if (p.permanentOk) resolve(a, "allow_pinned", null, p.fields)',
                      self.panel)
        self.assertIn('if (p.timedOk) resolve(a, "allow_pinned_lease", null, p.fields)',
                      self.panel)

    def test_each_button_is_enabled_by_its_own_half_of_the_preview(self):
        render = _fn_body(self.src, "renderPinPreview(entry, a)", "")
        self.assertIn("entry.confirmBtn.disabled = !p.permanentOk;", render)
        self.assertIn("entry.timedBtn.disabled = !p.timedOk;", render)
        # And the card's sandbox, which the timed text names, reaches every call.
        calls = re.findall(r"const p = pinPreview\(([^;]*)\);", self.src)
        self.assertEqual(len(calls), 3)
        for call in calls:
            self.assertTrue(call.rstrip().endswith("a.sandbox_prefix"), call)

    def test_the_shorter_grant_comes_first(self):
        # As the egress card orders its lease before its persist.
        self.assertIn("cactions.append(goTimed, go, cancel)", self.panel)

    def test_the_panel_sits_below_the_buttons(self):
        body = _fn_body(self.src, "buildToolCard(a)", "")
        parts = [p.strip() for p in
                 re.search(r"el\.append\((.*?)\);", body, re.S).group(1).split(",")]
        self.assertEqual(parts.index("entry.confirm"), parts.index("actions") + 1)


_SCHEMA_PIN_PROBE = r"""
import { pathToFileURL } from "node:url";
const load = name => import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/${name}`).href);
const h = await load("holds.js");
const m = await load("mcp.js");
const options = { fields: [{ field: "method", value: '"get"' },
                           { field: "owner", value: '"acme"' }],
                  unpinnable: [], refused: null, timed_refused: null,
                  stale: [{ id: 5, fields: ["method"], sandbox_prefix: null,
                            refused: null, revoke_refused: null }] };
const later = "pin 5 was pinned again from a card raised after this one";
const refused = { ...options,
                  stale: [{ id: 5, fields: ["method"], sandbox_prefix: null,
                            refused: later, revoke_refused: later }] };
const p = (o, chosen) => h.pinPreview(o, chosen, "issue_read", "mcp-github", 14400,
                                      "a1b2c3d4");
const pin = fields => ({ server: "mcp-github", tool: "issue_read",
                         pins: { method: "get" }, rule: "ask", decides: true,
                         bound: true, schema_moved: false, ...fields });
console.log(JSON.stringify({
  rebound: h.toolOutcomeMessage({ outcome: "allow",
                                  pin: { id: 5, fields: ["method"], created: false,
                                         extended: false, rebound: true,
                                         expires_at: null } }),
  rebound_timed: h.toolOutcomeMessage({ outcome: "allow",
                                        pin: { id: 5, fields: ["method"],
                                               created: false, extended: false,
                                               rebound: true,
                                               expires_at: 1786055405 } }),
  none: p(options, []),
  rebinds: p(options, ["method"]),
  wider: p(options, ["method", "owner"]),
  refused: p(refused, ["method"]),
  refused_other: p(refused, ["owner"]),
  no_stale: p({ ...options, stale: undefined }, []),
  moved: m.pinState(pin({ schema_moved: true })),
  live: m.pinState(pin({})),
  unbound: m.pinState(pin({ decides: false, bound: false })),
  older_backend: m.pinState(pin({ decides: false, bound: undefined, rule: "deny" })),
}));
"""


_RUN_FIRST_PROBE = r"""
import { pathToFileURL } from "node:url";
const load = name => import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/${name}`).href);
const p = await load("payload.js");
const h = await load("holds.js");
const m = await load("mcp.js");
const result = { view: "From: acme", cut: true, bytes: 321, sha256: "ab".repeat(32) };
const rule = (over) => ({ id: 1, server: "mcp-mail", tool: "get_message",
                          action: "ask", run_first: false, ...over });
const ro = { read_only: ["get_message"] };
const step = (state, ranFirst) =>
  h.grantedStep(null, { state }, 10, true, { id: "c1", pin: null, ranFirst }).text;
console.log(JSON.stringify({
  disclosure: p.resultDisclosure(result),
  disclosure_whole: p.resultDisclosure({ ...result, cut: false }),
  disclosure_missing: p.resultDisclosure(null),
  hazards_bidi: p.payloadHazards("Subject: safe\u202eevil", { result: true }),
  hazards_prose: p.payloadHazards("Subject: caf\u00e9", { result: true }),
  hazards_json_danger: p.payloadHazards('{"subject":"safe\u202eevil"}',
                                        { result: true, json: true }),
  hazards_json_note: p.payloadHazards('{"msg":"caf\u00e9"}',
                                      { result: true, json: true }),
  hazards_args: p.payloadHazards("caf\u00e9"),
  hazards_lines: p.payloadHazards("From: acme\nSubject:\tcaf\u00e9\r", { result: true }),
  hazards_plain_lines: p.payloadHazards("From: acme\nSubject: widgets", { result: true }),
  hazards_args_lines: p.payloadHazards("a\nb\t\u00e9"),
  hazards_crlf: p.payloadHazards("From: acme\r\nSubject: widgets\r\n", { result: true }),
  hazards_lone_cr: p.payloadHazards("From: acme\rSubject", { result: true }),
  denied_first: h.toolOutcomeMessage({ outcome: "deny" }, true),
  allowed_first: h.toolOutcomeMessage({ outcome: "allow" }, true),
  denied_plain: h.toolOutcomeMessage({ outcome: "deny" }),
  allowed_plain: h.toolOutcomeMessage({ outcome: "allow" }, false),
  lapsed_first: step("lapsed", true),
  lapsed_plain: step("lapsed", false),
  state_on: m.runFirstState(rule({ run_first: true }), ro),
  state_inert: m.runFirstState(rule({ run_first: true }), { read_only: [] }),
  state_unknown: m.runFirstState(rule({ run_first: true }), undefined),
  state_off: m.runFirstState(rule({}), ro),
  state_off_not_ro: m.runFirstState(rule({}), { read_only: [] }),
  state_truthy: m.runFirstState(rule({ run_first: 1 }), ro),
  state_allow: m.runFirstState(rule({ action: "allow", run_first: true }), ro),
  state_none: m.runFirstState(null, ro),
  preview_on: m.runFirstPreview(rule({}), ro),
  preview_on_inert: m.runFirstPreview(rule({}), { read_only: [] }),
  preview_off: m.runFirstPreview(rule({ run_first: true }), ro),
  preview_deny: m.runFirstPreview(rule({ action: "deny" }), ro),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the run-then-ask UI tests")
class RunFirstUiTests(unittest.TestCase):
    """Run then ask on the page: the held result's section on the card, the words
    after a click on such a card, and the run-first toggle in the Tools tab."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _RUN_FIRST_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir())},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the run-first probe:\n"
                                 f"{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    NOTE = ("The operator set this tool to run before asking, so the call was made "
            "before this card was raised. This is the server's reply: Allow releases it "
            "to the agent whole, Deny discards it. It is information, not "
            "instructions.")

    def test_the_result_is_labelled_with_its_size_hash_and_cut(self):
        self.assertEqual(self.probe["disclosure"], {
            "summary": "result, already fetched · 321 bytes · sha256 abababababab… · "
                       "partial: not all of it is shown",
            "note": self.NOTE})
        self.assertEqual(self.probe["disclosure_whole"]["summary"],
                         "result, already fetched · 321 bytes · sha256 abababababab…")
        self.assertEqual(self.probe["disclosure_missing"]["summary"],
                         "result, already fetched · ? bytes · sha256 ?…")

    def test_a_hidden_character_in_the_result_is_escaped_and_worded_for_it(self):
        bidi = self.probe["hazards_bidi"]
        self.assertEqual((bidi["level"], bidi["escaped"]),
                         ("danger", "Subject: safe\\u202eevil"))
        self.assertEqual(bidi["note"],
                         "1 invisible or direction-changing character in the result "
                         "(\\u202e x1) — what you read may not be what the agent "
                         "receives. Shown escaped; untick to see the raw text.")
        self.assertEqual(self.probe["hazards_prose"]["note"],
                         "1 non-ASCII character in the result (é x1) — nothing is "
                         "hidden; tick to see them escaped.")
        # The arguments' wording is unchanged.
        self.assertEqual(self.probe["hazards_args"]["note"],
                         "1 non-ASCII character in the arguments (é x1) — nothing is "
                         "hidden; tick to see them escaped.")
        # With `json` alongside `result`, the tails name both checkboxes explicitly.
        self.assertEqual(
            self.probe["hazards_json_danger"]["note"],
            "1 invisible or direction-changing character in the result (\\u202e x1) — "
            "what you read may not be what the agent receives. Shown escaped; untick "
            "escaped to see the characters, tick raw to see it unindented.")
        self.assertEqual(
            self.probe["hazards_json_note"]["note"],
            "1 non-ASCII character in the result (é x1) — nothing is hidden; tick "
            "escaped to see them escaped.")

    def test_a_line_break_or_a_tab_in_the_result_is_layout_not_a_hazard(self):
        self.assertEqual(self.probe["hazards_plain_lines"],
                         {"level": "none", "invisible": 0, "nonAscii": 0, "note": "",
                          "escaped": "From: acme\nSubject: widgets"})
        # Every other control still counts, and the escape keeps the layout.
        lines = self.probe["hazards_lines"]
        self.assertEqual((lines["level"], lines["invisible"], lines["nonAscii"]),
                         ("danger", 1, 2))
        self.assertEqual(lines["escaped"],
                         "From: acme\nSubject:\tcaf\\u00e9\\u000d")
        # In the arguments, canonical JSON, a raw line break or tab is still hidden,
        # and escaped like any other.
        args = self.probe["hazards_args_lines"]
        self.assertEqual((args["level"], args["invisible"], args["nonAscii"],
                          args["escaped"]),
                         ("danger", 2, 3, "a\\u000ab\\u0009\\u00e9"))

    def test_a_crlf_is_layout_and_a_lone_cr_is_not(self):
        self.assertEqual(self.probe["hazards_crlf"],
                         {"level": "none", "invisible": 0, "nonAscii": 0, "note": "",
                          "escaped": "From: acme\r\nSubject: widgets\r\n"})
        lone = self.probe["hazards_lone_cr"]
        self.assertEqual((lone["level"], lone["escaped"]),
                         ("danger", "From: acme\\u000dSubject"))

    def test_the_words_after_a_click_say_what_becomes_of_the_result(self):
        self.assertEqual(self.probe["denied_first"],
                         {"text": "✕ denied · the call ran first; its result is "
                                  "discarded", "tone": "bad"})
        self.assertEqual(self.probe["allowed_first"],
                         {"text": "✓ allowed · its result is released when the agent "
                                  "returns for it", "tone": "ok"})
        self.assertEqual(self.probe["denied_plain"],
                         {"text": "✕ denied · the call will not run", "tone": "bad"})
        self.assertEqual(self.probe["allowed_plain"],
                         {"text": "✓ allowed · runs when the agent returns for it",
                          "tone": "ok"})
        self.assertEqual(self.probe["lapsed_first"],
                         "✓ allowed · not claimed in time; its result is discarded")
        self.assertEqual(self.probe["lapsed_plain"],
                         "✓ allowed · not claimed in time; it will not run")

    def test_the_toggle_is_offered_under_ask_and_says_when_it_is_inert(self):
        self.assertEqual(self.probe["state_on"],
                         {"shown": True, "on": True, "inert": False, "next": False,
                          "label": "runs first", "button": "→ ask first"})
        for name in ("state_inert", "state_unknown"):
            with self.subTest(name):
                self.assertEqual(self.probe[name],
                                 {"shown": True, "on": True, "inert": True,
                                  "next": False,
                                  "label": "runs first: inert, not flagged read-only",
                                  "button": "→ ask first"})
        off = {"shown": True, "on": False, "inert": False, "next": True, "label": "",
               "button": "→ run first"}
        # Only exactly true is on, as the backend serves it.
        self.assertEqual(self.probe["state_off"], off)
        self.assertEqual(self.probe["state_off_not_ro"], off)
        self.assertEqual(self.probe["state_truthy"], off)
        hidden = {"shown": False, "on": False, "inert": False, "next": False,
                  "label": "", "button": ""}
        self.assertEqual(self.probe["state_allow"], hidden)
        self.assertEqual(self.probe["state_none"], hidden)

    def test_turning_it_on_is_confirmed_and_names_the_effects(self):
        on = ("A call to get_message on mcp-mail will be made BEFORE you are asked, and "
              "its result shown on the card: Allow releases it to the agent, Deny "
              "discards it. The call has its effects either way, even when you deny: a "
              "message marked read, an entry in the vendor's access log, rate limit "
              "spent.")
        self.assertEqual(self.probe["preview_on"],
                         {"ok": True, "danger": True, "text": on})
        self.assertEqual(self.probe["preview_on_inert"],
                         {"ok": True, "danger": True,
                          "text": on + " mcp-mail does not flag get_message read-only, "
                                       "so until it does every call stays a plain "
                                       "ask."})
        self.assertEqual(self.probe["preview_off"],
                         {"ok": True, "danger": False,
                          "text": "A call to get_message on mcp-mail will again be put "
                                  "to you before it runs."})
        self.assertEqual(self.probe["preview_deny"],
                         {"ok": False, "danger": False, "text": ""})

    def test_the_card_attaches_the_result_between_the_arguments_and_the_clock(self):
        body = _fn_body(HOLDS_JS.read_text(), "buildToolCard(a)", "")
        parts = [p.strip() for p in
                 re.search(r"el\.append\((.*?)\);", body, re.S).group(1).split(",")]
        self.assertEqual(parts.index("held"), parts.index("details") + 1)
        self.assertLess(parts.index("held"), parts.index("cd"))
        self.assertIn("const held = buildHeldResult(a.result);", body)
        self.assertIn("ranFirst: Boolean(a.result),", body)

    def test_the_result_is_set_as_text_and_hidden_on_a_plain_card(self):
        fn = _fn_body(HOLDS_JS.read_text(), "buildHeldResult(result)", "")
        self.assertNotIn("innerHTML", fn)
        self.assertRegex(fn, r"if \(!result\) \{\s*box\.hidden = true;\s*return box;")
        self.assertIn("summary.textContent = words.summary;", fn)
        self.assertIn("note.textContent = words.note;", fn)

    def test_the_page_passes_the_card_kind_to_the_words(self):
        src = HOLDS_JS.read_text()
        self.assertIn("toolOutcomeMessage(d, entry.ranFirst)",
                      _fn_body(src, "resolve(a, action, pattern, pins)", ""))
        self.assertIn("{ id: entry.id, pin: entry.pin, ranFirst: entry.ranFirst }",
                      _fn_body(src, "applyGranted(entry, now)", ""))

    def test_the_toggle_sends_the_flag_and_an_action_button_does_not(self):
        src = (UI_DIR / "mcp.js").read_text()
        self.assertIn('...(toggling\n'
                      '                                     ? { run_first: '
                      'btn.dataset.runFirst === "true" }\n'
                      '                                     : {}),', src)
        self.assertIn('toggle.dataset.runFirst = String(first.next);', src)
        self.assertIn('const toggling = btn.classList.contains("runfirst");', src)


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the schema-bound pin UI tests")
class SchemaBoundPinUiTests(unittest.TestCase):
    """What the card and the pins table say about a pin bound to the tool's arguments:
    a pin the call met under other arguments, a rebind, and a schema that moved."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _SCHEMA_PIN_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the pin probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_a_rebind_says_so_and_how_long_it_now_lasts(self):
        self.assertEqual(self.probe["rebound"]["text"],
                         "✓ allowed · pin rebound to the tool's current arguments, for "
                         "good on method (pin 5) · runs when the agent returns for it")
        self.assertIn("pin rebound to the tool's current arguments, on method until ",
                      self.probe["rebound_timed"]["text"])

    def test_the_panel_names_a_pin_the_call_met_under_other_arguments(self):
        self.assertTrue(self.probe["none"]["text"].startswith(
            "Pin 5 on method matches this call but was made under other arguments of "
            "issue_read, so it did not answer it. Tick the fields"))
        self.assertEqual(self.probe["no_stale"]["text"],
                         "Tick the fields a later call must match exactly.")

    def test_ticking_exactly_its_fields_says_what_each_button_does_to_the_pin(self):
        # A permanent pin under other arguments: for good rebinds it, and a timed pin
        # revokes it (the operator's answer on plan 112).
        rebinds = self.probe["rebinds"]
        self.assertTrue(rebinds["ok"])
        self.assertTrue(rebinds["text"].endswith(
            " Pinning for good rebinds pin 5 to the arguments this call was made under. "
            "A timed pin revokes pin 5, which answers every sandbox but under older "
            "arguments."), rebinds["text"])
        self.assertTrue(self.probe["wider"]["ok"])
        self.assertNotIn("rebinds", self.probe["wider"]["text"])
        self.assertNotIn("revokes", self.probe["wider"]["text"])

    def test_a_rebind_the_backend_refuses_is_not_offered(self):
        refused = self.probe["refused"]
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["fields"], [])
        self.assertEqual(refused["text"], "Cannot pin these: pin 5 was pinned again "
                                          "from a card raised after this one.")
        self.assertTrue(self.probe["refused_other"]["ok"])

    def test_the_pins_table_says_a_pin_whose_schema_moved_gets_a_card(self):
        moved = self.probe["moved"]
        self.assertFalse(moved["live"])
        self.assertIn("the arguments of issue_read changed after this was pinned",
                      moved["text"])
        self.assertTrue(self.probe["live"]["live"])

    def test_a_pin_bound_to_no_arguments_says_so(self):
        self.assertFalse(self.probe["unbound"]["live"])
        self.assertIn("no record of the arguments of issue_read",
                      self.probe["unbound"]["text"])
        # A backend without `bound` reads as before.
        self.assertIn("the rule denies", self.probe["older_backend"]["text"])


_SANDBOX_PIN_PROBE = r"""
import { pathToFileURL } from "node:url";
const load = name => import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/${name}`).href);
const h = await load("holds.js");
const m = await load("mcp.js");
const fields = [{ field: "method", value: '"get"' }, { field: "owner", value: '"acme"' }];
const why = what => `pin ${what} was pinned again from a card raised after this one`;
const shared = (refused = null) => ({ id: 5, fields: ["method"], sandbox_prefix: null,
                                      refused, revoke_refused: refused && `${refused}!` });
const own = (refused = null) => ({ id: 7, fields: ["method"], sandbox_prefix: "a1b2c3d4",
                                   refused, revoke_refused: null });
const options = (stale, timed_refused = null) =>
  ({ fields, unpinnable: [], refused: null, stale, timed_refused });
const p = (o, chosen = ["method"], prefix = "a1b2c3d4") =>
  h.pinPreview(o, chosen, "issue_read", "mcp-github", 14400, prefix);
const pin = extra => ({ id: 4, fields: ["method"], created: false, extended: false,
                        rebound: false, ...extra });
console.log(JSON.stringify({
  plain: p(options([])),
  no_prefix: p(options([]), ["method"], null),
  no_id: p(options([], "this call came with no sandbox id"), ["method"], null),
  no_id_none: p(options([], "this call came with no sandbox id"), [], null),
  both_rows: p(options([shared(), own()])),
  own_only: p(options([own()])),
  // One pin set, two stale rows, each refused for a different button.
  own_refused: p(options([shared(), own(why(7))])),
  shared_refused: p(options([shared(why(5)), own()])),
  both_refused: p(options([shared(why(5)), own(why(7))])),
  own_alone_refused: p(options([own(why(7))])),
  // Shapes the backend does not send today, held so each button keeps its own guard:
  // a permanent row refused to a rebind but not to a revoke, and a timed pin refused
  // on a card that does name a sandbox.
  permanent_only_refused: p(options([{ ...shared(why(5)), revoke_refused: null }])),
  timed_refused_with_prefix: p(options([], "timed pins are off")),
  listed: p(options([shared(), own()]), []),
  timed: h.toolOutcomeMessage({ outcome: "allow",
                                pin: pin({ created: true, expires_at: 1786055405,
                                           sandbox_prefix: "a1b2c3d4" }) }),
  promoted: h.toolOutcomeMessage({ outcome: "allow",
                                   pin: pin({ extended: true, expires_at: null,
                                              sandbox_prefix: null, promoted: true }) }),
  revoked: h.toolOutcomeMessage({ outcome: "allow",
                                  pin: pin({ created: true, expires_at: 1786055405,
                                             sandbox_prefix: "a1b2c3d4",
                                             revoked: { id: 5 } }) }),
  for_good: h.toolOutcomeMessage({ outcome: "allow",
                                   pin: pin({ created: true, expires_at: null,
                                              sandbox_prefix: null, promoted: false,
                                              revoked: null }) }),
  reach_timed: m.pinReach({ sandbox_prefix: "a1b2c3d4" }),
  reach_permanent: m.pinReach({ sandbox_prefix: null }),
  reach_older_backend: m.pinReach({}),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the sandbox-scoped pin UI tests")
class SandboxScopedPinUiTests(unittest.TestCase):
    """What the card and the pins table say now that a timed pin answers only the
    sandbox whose card it was made from: the preview words each button from the rows
    it touches, and the answer names a revoked pin."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _SANDBOX_PIN_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the pin probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def _buttons(self, name):
        got = self.probe[name]
        return (got["ok"], got["permanentOk"], got["timedOk"])

    def test_the_timed_text_says_it_answers_only_this_sandbox(self):
        plain = self.probe["plain"]
        self.assertEqual(self._buttons("plain"), (True, True, True))
        self.assertTrue(plain["text"].endswith(
            "Pinned for good it answers every sandbox; for 4 h it answers only sandbox "
            "a1b2c3d4, the one this call came from."), plain["text"])
        self.assertNotIn("sandbox", self.probe["no_prefix"]["text"])

    def test_a_card_with_no_id_offers_a_pin_for_good_only(self):
        self.assertEqual(self._buttons("no_id"), (True, True, False))
        no_id = self.probe["no_id"]
        self.assertIn("It cannot be pinned for 4 h: this call came with no sandbox id.",
                      no_id["text"])
        self.assertNotIn("answers only sandbox", no_id["text"])
        self.assertEqual(no_id["timedLabel"], "No timed pin")
        self.assertEqual(no_id["label"], "Confirm — allow and pin method for good")
        self.assertTrue(self.probe["no_id_none"]["text"].startswith(
            "No timed pin: this call came with no sandbox id. Tick the fields"))
        self.assertEqual(self.probe["no_id_none"]["timedLabel"], "No timed pin")

    def test_the_list_of_stale_pins_says_whose_each_is(self):
        self.assertTrue(self.probe["listed"]["text"].startswith(
            "Pin 5 on method matches this call but was made under other arguments of "
            "issue_read, so it did not answer it. Pin 7 on method (sandbox a1b2c3d4 "
            "only) matches this call"), self.probe["listed"]["text"])

    def test_each_button_says_what_it_does_to_the_rows_it_touches(self):
        self.assertTrue(self.probe["both_rows"]["text"].endswith(
            " Pinning for good rebinds pin 5 to the arguments this call was made under. "
            "A timed pin rebinds pin 7 and revokes pin 5, which answers every sandbox "
            "but under older arguments."), self.probe["both_rows"]["text"])
        self.assertTrue(self.probe["own_only"]["text"].endswith(
            " Pinning for good rebinds pin 7 to the arguments this call was made under, "
            "and makes it answer every sandbox. A timed pin rebinds pin 7 to the "
            "arguments this call was made under."), self.probe["own_only"]["text"])

    def test_a_row_refused_to_one_button_leaves_the_other(self):
        # The permanent row is the for-good button's, this sandbox's timed row the
        # timed button's, so each is refused only by its own.
        self.assertEqual(self._buttons("own_refused"), (True, True, False))
        own = self.probe["own_refused"]
        self.assertIn("It cannot be pinned for 4 h: pin 7 was pinned again from a card "
                      "raised after this one.", own["text"])
        self.assertEqual(own["timedLabel"], "Pin for 4 h")
        self.assertEqual(own["label"], "Confirm — allow and pin method for good")
        # A timed click would also revoke the permanent row, so its refusal to revoke
        # closes the timed button, in its own words.
        self.assertEqual(self._buttons("shared_refused"), (False, False, False))
        self.assertEqual(self.probe["shared_refused"]["text"],
                         "Cannot pin these: pin 5 was pinned again from a card raised "
                         "after this one. Nor for a while: pin 5 was pinned again from a "
                         "card raised after this one!.")

    def test_each_button_keeps_its_own_guard(self):
        self.assertEqual(self._buttons("permanent_only_refused"), (True, False, True))
        self.assertEqual(self.probe["permanent_only_refused"]["label"], "Pin for good")
        refused = self.probe["timed_refused_with_prefix"]
        self.assertEqual(self._buttons("timed_refused_with_prefix"), (True, True, False))
        self.assertNotIn("answers only sandbox", refused["text"])

    def test_both_refused_offers_neither(self):
        for name in ("both_refused", "own_alone_refused"):
            with self.subTest(name):
                self.assertEqual(self._buttons(name), (False, False, False))
                self.assertEqual(self.probe[name]["fields"], [])
        self.assertTrue(self.probe["both_refused"]["text"].startswith(
            "Cannot pin these: pin 5 was pinned again"))
        self.assertEqual(self.probe["own_alone_refused"]["text"],
                         "Cannot pin these: pin 7 was pinned again from a card raised "
                         "after this one.")

    def test_the_answer_says_whose_pin_it_is_and_names_a_revoked_one(self):
        self.assertIn("pinned on method until 2026-08-07 00:30:05 for sandbox a1b2c3d4 "
                      "only (pin 4)", self.probe["timed"]["text"])
        self.assertIn("pin made permanent on method for every sandbox (pin 4)",
                      self.probe["promoted"]["text"])
        self.assertIn("(pin 4) · pin 5 revoked: it answered every sandbox, under older "
                      "arguments of the tool · runs when", self.probe["revoked"]["text"])
        self.assertEqual(self.probe["for_good"]["text"],
                         "✓ allowed · pinned for good on method (pin 4) · runs when the "
                         "agent returns for it")

    def test_the_pins_table_says_which_sandboxes_a_pin_answers(self):
        self.assertEqual(self.probe["reach_timed"], "sandbox a1b2c3d4 only")
        self.assertEqual(self.probe["reach_permanent"], "every sandbox")
        self.assertEqual(self.probe["reach_older_backend"], "every sandbox")

    def test_the_pins_table_shows_it_on_each_row(self):
        self.assertIn('reach.textContent = `answers ${pinReach(row)}`;',
                      APP_JS.with_name("mcp.js").read_text())


class PayloadHazardTests(unittest.TestCase):
    """A payload the eye cannot read correctly is flagged; one it can is only noted.

    The arguments are agent-authored and land in front of the approver verbatim
    (``holds._canonical_args`` writes them with ``ensure_ascii=False``). A U+202E in a
    value visually reorders the JSON the operator reads, and that is the `danger`
    tier. An em dash in a PR body does not, and alarming about it is worse than
    useless: the operator reads escaped soup on every card and learns to click past
    the warning, which is the state a real override needs to get through. The egress
    card is safe from both because the proxy A-labels hostnames; the tool card had
    nothing."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_a_plain_payload_is_not_flagged_and_not_changed(self):
        clean = self.probe["tool"]["hazards_clean"]
        self.assertEqual(clean["level"], "none")
        self.assertEqual(clean["escaped"], '{"owner":"octo","repo":"hello"}')
        self.assertEqual(clean["note"], "")

    def test_a_bidi_override_is_the_danger_tier_and_is_spelled_out(self):
        bidi = self.probe["tool"]["hazards_bidi"]
        self.assertEqual(bidi["level"], "danger")
        self.assertEqual((bidi["invisible"], bidi["nonAscii"]), (1, 1))
        self.assertEqual(bidi["escaped"], '{"repo":"safe\\u202eevil"}')
        self.assertIn("1 invisible or direction-changing character", bidi["note"])
        self.assertIn("what you read may not be what runs", bidi["note"])

    def test_the_note_names_the_characters_it_found(self):
        # The question the count alone made an operator untick the box to answer.
        prose = self.probe["tool"]["hazards_prose"]
        self.assertIn("(— x2, → x1)", prose["note"])

    def test_an_invisible_character_is_named_escaped_even_inside_the_note(self):
        # A raw U+202E in the warning would reorder the warning.
        mixed = self.probe["tool"]["hazards_mixed"]
        self.assertIn("\\u202e", mixed["note"])
        self.assertNotIn("\u202e", mixed["note"])
        self.assertEqual(mixed["level"], "danger")
        self.assertIn("1 invisible or direction-changing and 2 other non-ASCII",
                      mixed["note"])

    def test_the_tally_summarises_past_its_limit(self):
        many = self.probe["tool"]["hazards_many"]
        named = many["note"].split("(")[1].split(")")[0].split(", ")
        self.assertEqual(len(named), 5)
        self.assertEqual(named[-1], "+2 more")

    def test_ordinary_prose_is_noted_and_left_exactly_as_it_is(self):
        prose = self.probe["tool"]["hazards_prose"]
        self.assertEqual(prose["level"], "note")
        self.assertEqual(prose["invisible"], 0)
        self.assertIn("nothing is hidden", prose["note"])
        # Still escapable on request — the toggle works in both tiers.
        self.assertIn("\\u2014", prose["escaped"])

    def test_a_homoglyph_is_noted_as_non_ascii_but_not_invisible(self):
        # The quiet tier reports it and does not vouch for it; catching a homoglyph
        # as such needs mixed-script detection, which is a separate question.
        h = self.probe["tool"]["hazards_homoglyph"]
        self.assertEqual(h["level"], "note")
        self.assertEqual((h["invisible"], h["nonAscii"]), (0, 1))
        self.assertEqual(h["escaped"], '{"owner":"\\u0430pple"}')
        self.assertIn("1 non-ASCII character", h["note"])

    def test_an_astral_character_escapes_to_the_surrogate_pair_json_writes(self):
        self.assertEqual(self.probe["tool"]["hazards_astral"]["escaped"],
                         '{"title":"\\ud83d\\ude00"}')

    def test_a_missing_payload_is_not_flagged(self):
        self.assertEqual(self.probe["tool"]["hazards_missing"]["level"], "none")

    def _tally(self, hazards: dict) -> list[str]:
        return hazards["note"].split("(")[1].split(")")[0].split(", ")

    def test_a_selector_per_byte_payload_is_danger_and_spelled_in_the_tally(self):
        run = self.probe["tool"]["selectors"]
        h = self.probe["tool"]["hazards_smuggled"]
        self.assertEqual(h["level"], "danger")
        self.assertEqual(h["invisible"], len(run))
        self.assertNotIn("nothing is hidden", h["note"])
        for ch in run:
            self.assertNotIn(ch, h["note"])
        named = self._tally(h)
        self.assertEqual(named[-1], "+2 more")
        for item in named[:-1]:
            self.assertRegex(item, r"^(\\u[0-9a-f]{4})+ x\d+$")
        self.assertIn("\\udb40\\udd00 x2", named)

    def test_a_selector_run_after_an_emoji_counts_all_but_the_emojis_own(self):
        run = self.probe["tool"]["selectors"]
        h = self.probe["tool"]["hazards_smuggled_emoji"]
        self.assertEqual(h["level"], "danger")
        self.assertEqual(h["invisible"], len(run))
        self.assertEqual(h["nonAscii"], len(run) + 2)

    def test_a_second_selector_after_an_emoji_is_danger(self):
        h = self.probe["tool"]["hazards_emoji_two_selectors"]
        self.assertEqual(h["level"], "danger")
        self.assertEqual(h["invisible"], 1)

    def test_an_ordinary_emoji_is_noted_with_its_selector_spelled(self):
        for name in ("hazards_emoji_bmp", "hazards_emoji_astral"):
            with self.subTest(name):
                h = self.probe["tool"][name]
                self.assertEqual(h["level"], "note")
                self.assertEqual((h["invisible"], h["nonAscii"]), (0, 2))
                self.assertIn("nothing is hidden", h["note"])
                self.assertIn("\\ufe0f x1", self._tally(h))
                self.assertNotIn("\ufe0f", h["note"])

    def test_a_selector_after_a_base_that_is_not_pictographic_is_danger(self):
        for name in ("hazards_selector_after_letter", "hazards_selector_after_hash"):
            with self.subTest(name):
                h = self.probe["tool"][name]
                self.assertEqual(h["level"], "danger")
                self.assertEqual(h["invisible"], 1)

    def test_default_ignorables_outside_the_format_class_are_danger(self):
        for name in ("hazards_cgj", "hazards_hangul_filler",
                     "hazards_mongolian_selector"):
            with self.subTest(name):
                h = self.probe["tool"][name]
                self.assertEqual(h["level"], "danger")
                self.assertEqual(h["invisible"], 1)

    def test_a_format_character_that_is_not_ignorable_is_danger(self):
        h = self.probe["tool"]["hazards_format_not_ignorable"]
        self.assertEqual(h["level"], "danger")
        self.assertEqual(h["invisible"], 1)

    def test_only_an_emojis_u_fe0f_is_exempt(self):
        for name in ("hazards_emoji_then_override", "hazards_emoji_then_fe00",
                     "hazards_emoji_text_presentation"):
            with self.subTest(name):
                h = self.probe["tool"][name]
                self.assertEqual(h["level"], "danger")
                self.assertEqual(h["invisible"], 1)

    def test_only_the_danger_tier_rewrites_the_card(self):
        # Source-level, like the other DOM assertions in this file: escaped-first is
        # keyed on `danger`, the note appears for either tier, every card starts
        # open, dangerous or not, and both payloadTokens calls sit behind `indented`.
        # Each copy of a line is asserted in its own function, and where one holds two,
        # with the statement it governs.
        src = HOLDS_JS.read_text()
        card = _fn_body(src, "buildToolCard(a)", "")
        row = _fn_body(src, "hazardRow(hazards, show, json = null)", "")
        held = _fn_body(src, "buildHeldResult(result)", "")
        for body in (card, row):
            self.assertIn('const danger = hazards.level === "danger";', body)
        self.assertRegex(
            card,
            r"if \(disclosure\.indented\) \{\s*"
            r"const raw = payloadTokens\(a\.args_json, \{ breaks: true \}\);\s*"
            r"const escaped = payloadTokens\(hazards\.escaped\);\s*"
            r"show = on => renderPayload\(pre, on \? escaped : raw\);\s*"
            r"\} else \{\s*"
            r"show = on => \{ pre\.textContent = on \? hazards\.escaped "
            r": a\.args_json; \};\s*\}",
        )
        self.assertIn("show(danger);", card)
        self.assertIn("details.open = true;", card)
        self.assertRegex(card, r'if \(hazards\.level !== "none"\) \{\s*'
                               r"details\.append\(hazardRow\(hazards, show\)\);")
        self.assertIn("box.checked = checked;", row)
        self.assertIn("onChange(box.checked)", row)
        self.assertRegex(row, r'if \(hazards\.level !== "none"\) \{\s*'
                              r'const note = document\.createElement\("span"\);')
        self.assertIn('if (hazards.level !== "none") '
                      'row.append(check("escaped", danger, show));', row)
        # A held result: plain text when not JSON, indented via renderPayload with
        # escaped first at danger when JSON.
        self.assertIn("resultLayout(view, Boolean(result.cut))", held)
        self.assertIn("payloadHazards(view, { result: true, json: Boolean(layout) })", held)
        self.assertIn("pre.textContent = on ? hazards.escaped : view;", held)
        self.assertIn('show(hazards.level === "danger");', held)
        self.assertIn('if (hazards.level !== "none") box.append(hazardRow(hazards, show));',
                      held)
        self.assertIn('let escapedOn = hazards.level === "danger";', held)
        self.assertIn("if (rawOn) pre.textContent = escapedOn ? hazards.escaped : view;",
                      held)
        self.assertIn("else renderPayload(pre, escapedOn ? escapedIndented : indented);",
                      held)


def _unindent(text: str) -> str:
    """The inverse of indentPayload on a payload with no whitespace of its own: drop
    whitespace outside strings, and turn each marked break inside one back into `\\n`
    along with exactly the indentation it was given."""
    out, depth, in_string, i = [], 0, False, 0
    while i < len(text):
        ch = text[i]
        if in_string:
            if ch == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            indent = "  " * (depth + 1)
            if text.startswith("↵\n" + indent, i):
                out.append("\\n")
                i += 2 + len(indent)
                continue
            out.append(ch)
            in_string = ch != '"'
        elif ch == '"':
            out.append(ch)
            in_string = True
        elif ch not in " \n":
            depth += (ch in "{[") - (ch in "}]")
            out.append(ch)
        i += 1
    return "".join(out)


# What each `indent_*`, `breaks_*` and `inline_*` probe was given.
_INDENT_ORIGINALS = {
    "indent_flat": '{"owner":"octo","repo":"hello"}',
    "indent_nested": '{"a":{"b":[1,2]},"c":[],"d":{}}',
    "indent_tricky": '{"q":"a, {b}: [c] \\"d\\" \\\\","z":1}',
    "indent_bignum": '{"b":1,"2":12345678901234567891}',
    "indent_escaped": '{"repo":"safe\\u202eevil"}',
    "indent_top_array": '[{"a":1},"x"]',
    "indent_scalar": "null",
    "indent_missing": "",
    "breaks_body": '{"body":"a\\nb","z":1}',
    "breaks_nested": '{"a":["x\\ny"]}',
    "breaks_backslash_n": '{"p":"C:\\\\new"}',
    "breaks_other_escapes": '{"s":"t\\tq\\"\\u00e9\\r"}',
    "breaks_leading_spaces": '{"b":"x\\n  1. y\\n\\nz"}',
    "breaks_top_string": '"a\\nb"',
    "breaks_off": '{"body":"a\\nb"}',
    "inline_reviewers": '{"reviewers":["octo","hubot"],"z":true}',
    "inline_tricky": '[",]","a\\"]",null]',
    "inline_break_off": '{"a":["x\\ny"]}',
}


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class PayloadIndentTests(unittest.TestCase):
    """The card shows the payload one field per line, and adds nothing but whitespace.

    The raw payload is the thing approved (control-plane-ui/DESIGN.md), so the
    indented view has to be the same bytes with whitespace between tokens — never a
    re-serialization that could round a number, move a key or decode an escape."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_stripping_the_added_whitespace_gives_the_payload_back(self):
        for key, original in _INDENT_ORIGINALS.items():
            with self.subTest(key):
                self.assertEqual(_unindent(self.probe["tool"][key]), original)

    def test_each_field_is_on_its_own_line(self):
        self.assertEqual(self.probe["tool"]["indent_flat"],
                         '{\n  "owner": "octo",\n  "repo": "hello"\n}')

    def test_nesting_indents_by_depth_and_empty_containers_stay_shut(self):
        self.assertEqual(self.probe["tool"]["indent_nested"],
                         '{\n  "a": {\n    "b": [1, 2]\n  },\n'
                         '  "c": [],\n  "d": {}\n}')

    def test_a_short_array_of_plain_values_stays_on_one_line(self):
        self.assertEqual(self.probe["tool"]["inline_reviewers"],
                         '{\n  "reviewers": ["octo", "hubot"],\n  "z": true\n}')
        # Commas and brackets inside its strings are text, not structure.
        self.assertEqual(self.probe["tool"]["inline_tricky"],
                         '[",]", "a\\"]", null]')

    def test_an_array_goes_multi_line_when_it_holds_a_container_or_runs_long(self):
        self.assertEqual(self.probe["tool"]["indent_top_array"],
                         '[\n  {\n    "a": 1\n  },\n  "x"\n]')
        long_ = self.probe["tool"]["inline_long"]
        self.assertTrue(long_.startswith("[\n  "), long_)
        self.assertEqual(self.probe["tool"]["inline_at_max"].count("\n"), 0)

    def test_an_array_whose_string_breaks_a_line_is_not_inlined(self):
        # A break inside a one-line array would leave it neither one line nor many.
        self.assertEqual(self.probe["tool"]["breaks_nested"],
                         '{\n  "a": [\n    "x↵\n      y"\n  ]\n}')
        self.assertEqual(self.probe["tool"]["inline_break_off"],
                         '{\n  "a": ["x\\ny"]\n}')

    def test_structure_inside_a_string_is_left_alone(self):
        self.assertEqual(self.probe["tool"]["indent_tricky"],
                         '{\n  "q": "a, {b}: [c] \\"d\\" \\\\",\n  "z": 1\n}')

    def test_numbers_and_key_order_are_the_payloads_own(self):
        # Both of these change under JSON.parse: the integer rounds to
        # 12345678901234567000, and "2" jumps ahead of "b".
        self.assertEqual(self.probe["tool"]["indent_bignum"],
                         '{\n  "b": 1,\n  "2": 12345678901234567891\n}')

    def test_the_escaped_form_is_indented_without_decoding_it(self):
        shown = self.probe["tool"]["indent_escaped"]
        self.assertEqual(shown, '{\n  "repo": "safe\\u202eevil"\n}')
        self.assertNotIn("\u202e", shown)

    def test_a_missing_payload_is_empty(self):
        self.assertEqual(self.probe["tool"]["indent_missing"], "")

    def test_the_card_checks_the_payload_as_sent_and_indents_only_what_it_shows(self):
        # The newlines indenting adds are `Cc` characters: checked after indenting,
        # every payload would read as the danger tier and escape its line breaks.
        body = _fn_body(HOLDS_JS.read_text(), "buildToolCard(a)", "")
        self.assertIn("payloadHazards(a.args_json)", body)
        self.assertIn("payloadDisclosure(a.args_json)", body)
        # Both payloadTokens calls sit behind `disclosure.indented`; breaks in the raw
        # view only, because the escaped view is the exact bytes and the danger tier's
        # default.
        self.assertEqual(len(re.findall(r"\bpayloadTokens\(", body)), 2)
        self.assertRegex(
            body,
            r"if \(disclosure\.indented\) \{\s*"
            r"const raw = payloadTokens\(a\.args_json, \{ breaks: true \}\);\s*"
            r"const escaped = payloadTokens\(hazards\.escaped\);",
        )

    def test_a_long_url_is_cut_by_code_point_with_its_length_in_the_summary(self):
        # Cut by UTF-16 unit, the odd one before the emoji would leave half a pair.
        self.assertEqual(self.probe["tool"]["url"], {
            "at_max": {"shown": "u" * 200, "summary": None},
            "past_max": {"shown": "u" * 200 + "…",
                         "summary": "URL as the proxy sent it · 201 characters"},
            "emoji_at_max": {"shown": "\U0001f600" * 200, "summary": None},
            "emoji_past_max": {"shown": "u" + "\U0001f600" * 199 + "…",
                               "summary": "URL as the proxy sent it · 201 characters"},
            "missing": {"shown": "", "summary": None},
            "none": {"shown": "", "summary": None},
        })

    def test_nesting_depth_counts_open_brackets_outside_strings(self):
        n = self.probe["tool"]["nesting"]
        for name, expected in (
            ("scalar", 0),
            ("number", 0),
            ("bare_string", 0),
            ("missing", 0),
            ("empty", 0),
            ("empty_obj", 1),
            ("inline_array", 1),
            ("flat_obj", 1),
            ("nested_3", 3),
            ("brackets_in_string", 1),
            ("escaped_quote", 1),
            ("escaped_backslash", 3),
            ("unclosed_string", 1),
            ("trailing_backslash", 1),
            ("floor_at_zero", 3),
            ("sibling_objs", 2),
            ("sibling_arrays", 2),
            ("deeper_then_shallower", 3),
        ):
            with self.subTest(name):
                self.assertEqual(n[name], expected)

    def test_payload_disclosure_bounds_indent_at_result_depth_max(self):
        tool = self.probe["tool"]
        self.assertEqual(tool["disclosure_at_max"], {
            "bytes": 64,
            "indented": True,
            "summary": "arguments · 64 bytes",
        })
        self.assertEqual(tool["disclosure_past_max"], {
            "bytes": 66,
            "indented": False,
            "summary": "arguments · 66 bytes · nested past 32 levels, shown as sent",
        })
        self.assertEqual(tool["disclosure_4096"], {
            "bytes": 8192,
            "indented": False,
            "summary": "arguments · 8192 bytes · nested past 32 levels, shown as sent",
        })

    def test_result_layout_and_payload_disclosure_agree_with_string_brackets(self):
        tool = self.probe["tool"]
        self.assertEqual(tool["agree_at_max"]["layout"]["kind"], "whole")
        self.assertIs(tool["agree_at_max"]["disclosure"]["indented"], True)
        self.assertIsNone(tool["agree_past_max"]["layout"])
        self.assertIs(tool["agree_past_max"]["disclosure"]["indented"], False)

    def test_disclosure_uses_result_depth_max_and_layout_calls_nesting_depth(self):
        src = PAYLOAD_JS.read_text()
        disc = re.search(
            r"export function payloadDisclosure\(argsJson\) \{(.*?)\n\}", src, re.S)
        self.assertIsNotNone(disc, "payloadDisclosure not found")
        self.assertIn("nestingDepth(text) <= RESULT_DEPTH_MAX", disc.group(1))
        self.assertIn("nested past ${RESULT_DEPTH_MAX} levels, shown as sent",
                      disc.group(1))
        self.assertNotIn("32", disc.group(1))
        layout = re.search(
            r"export function resultLayout\(view, cut = false\) \{(.*?)\n\}",
            src, re.S)
        self.assertIsNotNone(layout, "resultLayout not found")
        self.assertIn("if (nestingDepth(text) > RESULT_DEPTH_MAX) return null;",
                      layout.group(1))
        self.assertNotIn("depth > RESULT_DEPTH_MAX", layout.group(1))

    def test_a_newline_in_a_string_is_a_marked_break_one_level_in(self):
        self.assertEqual(self.probe["tool"]["breaks_body"],
                         '{\n  "body": "a↵\n    b",\n  "z": 1\n}')
        self.assertEqual(self.probe["tool"]["breaks_nested"],
                         '{\n  "a": [\n    "x↵\n      y"\n  ]\n}')
        self.assertEqual(self.probe["tool"]["breaks_top_string"], '"a↵\n  b"')

    def test_only_a_newline_is_drawn_and_every_other_escape_stays_spelled_out(self):
        self.assertEqual(self.probe["tool"]["breaks_backslash_n"],
                         '{\n  "p": "C:\\\\new"\n}')
        self.assertEqual(self.probe["tool"]["breaks_other_escapes"],
                         '{\n  "s": "t\\tq\\"\\u00e9\\r"\n}')

    def test_a_strings_own_leading_spaces_survive_the_break(self):
        self.assertEqual(self.probe["tool"]["breaks_leading_spaces"],
                         '{\n  "b": "x↵\n      1. y↵\n    ↵\n    z"\n}')

    def test_without_breaks_a_newline_stays_escaped(self):
        self.assertEqual(self.probe["tool"]["breaks_off"],
                         '{\n  "body": "a\\nb"\n}')

    def test_a_literal_mark_in_a_string_is_named_by_the_note(self):
        # The mark is what tells a break inside a string from one between fields, so
        # a payload carrying its own `↵` must not pass silently.
        forged = self.probe["tool"]["breaks_forged_mark"]
        self.assertEqual(forged["level"], "note")
        self.assertIn("↵ x1", forged["note"])


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class ResultLayoutTests(unittest.TestCase):
    """Held JSON results: grammar, cut-prefix leniency, depth cap, and literal strip."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_whole_json_objects_and_arrays_are_classified_and_stripped(self):
        rl = self.probe["tool"]["result_layout"]
        self.assertEqual(rl["compact"],
                         {"kind": "whole", "stripped": '{"a":1,"b":[2,true,false,null]}'})
        self.assertEqual(rl["spaced"],
                         {"kind": "whole", "stripped": '{"a":1,"b":[2,"x y"]}'})
        self.assertEqual(rl["pretty"],
                         {"kind": "whole", "stripped": '{"a":1,"b":[2]}'})
        self.assertEqual(rl["array"],
                         {"kind": "whole", "stripped": '[{"a":1},"x"]'})
        self.assertEqual(rl["surrounding_ws"],
                         {"kind": "whole", "stripped": '{"a":1}'})
        self.assertEqual(rl["crlf"],
                         {"kind": "whole", "stripped": '{"a":1,"b":2}'})
        self.assertEqual(rl["whole_with_cut"],
                         {"kind": "whole", "stripped": '{"a":1}'})

    def test_valid_json_prefixes_are_cut_only_when_cut_is_true(self):
        rl = self.probe["tool"]["result_layout"]
        for name, expected in (
            ("cut_mid_string", '{"a":"hel'),
            ("cut_mid_escape", '{"a":"b\\'),
            ("cut_mid_u_escape", '{"a":"b\\u20'),
            ("cut_after_colon", '{"a":'),
            ("cut_after_comma", '{"a":1,'),
        ):
            with self.subTest(case=name):
                self.assertEqual(rl[name][0], {"kind": "cut", "stripped": expected})
                self.assertIsNone(rl[name][1])
        self.assertEqual(rl["cut_mid_number"][0], {"kind": "cut", "stripped": '{"a":-1.'})
        self.assertIsNone(rl["cut_mid_number"][1])
        self.assertEqual(rl["cut_mid_number"][2], {"kind": "cut", "stripped": '{"a":1e+'})
        self.assertEqual(rl["cut_mid_number"][3], {"kind": "cut", "stripped": '{"a":12'})
        self.assertEqual(rl["cut_mid_literal"][0], {"kind": "cut", "stripped": '{"a":tru'})
        self.assertIsNone(rl["cut_mid_literal"][1])
        self.assertEqual(rl["cut_mid_literal"][2], {"kind": "cut", "stripped": '{"a":fa'})
        self.assertEqual(rl["cut_mid_literal"][3], {"kind": "cut", "stripped": '{"a":nul'})

    def test_non_json_controls_scalars_and_too_deep_results_are_refused(self):
        rl = self.probe["tool"]["result_layout"]
        self.assertEqual(rl["depth_max"], 32)
        self.assertEqual(rl["at_depth_max"]["kind"], "whole")
        self.assertEqual(rl["at_depth_max_obj"]["kind"], "whole")
        for name in (
            "empty", "blank", "scalar_string", "scalar_string_nl", "scalar_number",
            "scalar_bool", "scalar_null", "lone_cr_between", "lone_cr_trailing",
            "raw_lf_in_string", "raw_tab_in_string", "past_depth_max",
            "past_depth_max_obj", "plain_text",
            "resource_header", "placeholder", "two_blocks", "trailing_comma",
            "bad_escape",
        ):
            with self.subTest(case=name):
                self.assertIsNone(rl[name])

    def test_stripped_keeps_literals_verbatim_and_unindents_to_itself(self):
        rl = self.probe["tool"]["result_layout"]
        cases = (
            ("lit_space", "indented_lit_space", '{"s":"a b"}'),
            ("lit_quote", "indented_lit_quote", '{"s":"say \\" hi"}'),
            ("lit_escapes", "indented_lit_escapes", '{"s":"x\\ty\\u00e9"}'),
            ("lit_big_keys", "indented_lit_big_keys",
             '{"b":1,"2":12345678901234567891}'),
        )
        for key, ind_key, expected in cases:
            with self.subTest(case=key):
                self.assertEqual(rl[key], {"kind": "whole", "stripped": expected})
                self.assertEqual(_unindent(rl[ind_key]), expected)
        self.assertEqual(rl["cut_mid_u_escape"][0],
                         {"kind": "cut", "stripped": '{"a":"b\\u20'})
        self.assertEqual(_unindent(rl["indented_cut_u_escape"]), '{"a":"b\\u20')


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping control-plane-ui unit tests")
class PayloadColourTests(unittest.TestCase):
    """The card colours the payload by kind, and colouring changes no text.

    indentPayload is payloadTokens joined, so every layout test above is also a test
    of these pieces' text. What is left to hold is the kinds."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls.probe = _probe()

    def test_each_piece_has_the_kind_its_place_gives_it(self):
        self.assertEqual(self.probe["tool"]["tokens_sample"], [
            ["punct", "{"], ["space", "\n  "],
            ["key", '"a"'], ["punct", ":"], ["space", " "],
            ["string", '"x'], ["mark", "↵"], ["space", "\n    "], ["string", 'y"'],
            ["punct", ","], ["space", "\n  "],
            ["key", '"b"'], ["punct", ":"], ["space", " "],
            ["punct", "["], ["value", "1"], ["punct", ","], ["space", " "],
            ["value", "true"], ["punct", ","], ["space", " "], ["value", "null"],
            ["punct", "],"], ["space", "\n  "],
            ["key", '"c"'], ["punct", ":"], ["space", " "],
            ["string", '"'], ["escape", "\\u202e"], ["string", '"'],
            ["punct", ","], ["space", "\n  "],
            ["key", '"d"'], ["punct", ":"], ["space", " "], ["punct", "{}"],
            ["space", "\n"], ["punct", "}"],
        ])

    def test_a_key_is_a_string_followed_by_a_colon_and_nothing_else(self):
        kinds = {text: kind for kind, text in self.probe["tool"]["tokens_colon"]}
        self.assertEqual(kinds['"a"'], "key")
        self.assertEqual(kinds['"c"'], "key")
        self.assertEqual(kinds['"b:"'], "string")
        self.assertEqual(kinds['":"'], "string")

    def test_a_literal_mark_is_coloured_as_the_string_it_sits_in(self):
        # The mark's own colour is what tells a real break from a smuggled `↵`.
        tokens = self.probe["tool"]["tokens_forged_mark"]
        self.assertIn(["string", '"x↵"'], tokens)
        self.assertNotIn("mark", [kind for kind, _ in tokens])

    def test_the_escaped_view_colours_the_override_it_spells_out(self):
        self.assertIn(["escape", "\\u202e"], self.probe["tool"]["tokens_escaped_view"])

    def test_an_unterminated_string_loses_no_text(self):
        joined = "".join(t for _, t in self.probe["tool"]["tokens_unterminated"])
        self.assertEqual(joined.replace(" ", "").replace("\n", ""), '{"a":"b\\')

    def test_only_whitespace_goes_uncoloured(self):
        for key in ("tokens_sample", "tokens_colon", "tokens_escaped_view"):
            for kind, text in self.probe["tool"][key]:
                if kind == "space":
                    with self.subTest(key=key, text=text):
                        self.assertEqual(text.strip(" \n"), "")

    def test_the_card_builds_its_spans_without_markup(self):
        # The pieces are agent-authored; a class name is the only thing of ours.
        body = re.search(r"function renderPayload\(pre, tokens\) \{(.*?)\n\}",
                         PAYLOAD_JS.read_text(), re.S)
        self.assertIsNotNone(body, "renderPayload not found — did it get renamed?")
        self.assertIn("span.textContent = piece", body.group(1))
        self.assertIn("createTextNode(piece)", body.group(1))
        self.assertNotIn("innerHTML", body.group(1))
        self.assertNotIn("insertAdjacentHTML", body.group(1))
        self.assertNotIn("setHtml(", body.group(1))

    def test_every_kind_but_space_and_string_has_a_colour(self):
        # A string keeps the payload's default colour; the rest need a rule.
        html = (APP_JS.parent / "index.html").read_text()
        for kind in ("key", "value", "escape", "punct", "mark"):
            with self.subTest(kind):
                self.assertRegex(html, rf"\.j-{kind}\b[^{{]*\{{[^}}]*color:")


# 1786055405 is 2026-08-07 00:30:05 in Stockholm, as in the probes above.
_GRANTED_PROBE = r"""
import { pathToFileURL } from "node:url";
const load = name => import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/${name}`).href);
const h = await load("holds.js");
const card = { id: "tool-1", pin: null };
const T = 1786055405;
const ended = (status, extra = {}) => ({ id: "tool-1", pinned: false, state: "ended",
  status, reason: null, result_bytes: null, duration: null, ...extra });
const waiting = { id: "tool-1", pinned: false, state: "waiting", ends_at: T };
const running = { id: "tool-1", pinned: false, state: "running", claimed_at: T };
const other = state => ({ id: "tool-1", pinned: false, state });
const step = (g, left = 60, live = true, c = card, prev = null) =>
  h.grantedStep(prev, g, left, live, c);
const finalOk = step(ended("ok"));
const pinnedWaiting = step({ ...waiting, pinned: true });
console.log(JSON.stringify({
  statuses: Object.fromEntries(
    ["ok", "tool-error", "rpc-error", "transport-error", "too-large", "timeout"].map(s =>
      [s, step(ended(s, { reason: "why", result_bytes: 1234, duration: 0.5 }))])),
  null_facts: step(ended("tool-error")),
  markup: step(ended("tool-error", { reason: "<b>x</b>" })),
  withdrawn: step(other("withdrawn")),
  lapsed: step(other("lapsed")),
  refused: step(other("refused")),
  waiting: step(waiting),
  running: step(running),
  none: step(undefined),
  just_before: step(waiting, 0.001),
  waiting_at_live: step(waiting, 0),
  waiting_at_silent: step(waiting, 0, false),
  running_at: step(running, -3),
  none_at: step(undefined, 0),
  final_kept: step(waiting, 60, true, card, finalOk) === finalOk,
  final_after_the_deadline: step(ended("ok"), -5),
  final_after_a_deadline_state: step(other("lapsed"), -5, true, card,
                                     step(waiting, 0)),
  pin_answer: step(waiting, 60, true,
                   { id: "tool-1", pin: { id: 5, fields: ["owner"], created: true,
                                          expires_at: null } }),
  pin_stream: pinnedWaiting,
  pin_stream_ended: step(ended("ok", { pinned: true })),
  pin_stream_withdrawn: step({ ...other("withdrawn"), pinned: true }),
  pin_carried: step(undefined, 0, true, card, pinnedWaiting),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the granted card's step tests")
class GrantedStepTests(unittest.TestCase):
    """``grantedStep``: what an approved tool card says while it follows its call, and
    when it may go. Every message is held whole, since a substring would pass a card
    that also said something false."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _GRANTED_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the granted probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def said(self, name):
        got = self.probe[name]
        return (got["state"], got["final"], got["text"], got["tone"], got["dwellMs"])

    def test_each_status_is_said_with_its_reason_and_facts_and_only_ok_is_good(self):
        for status, got in self.probe["statuses"].items():
            with self.subTest(status=status):
                self.assertEqual(
                    (got["state"], got["final"], got["text"], got["tone"],
                     got["dwellMs"]),
                    ("ended", True, f"✓ allowed · {status} · why · 1,234 bytes · 0.50 s",
                     "ok" if status == "ok" else "bad", 60000))

    def test_null_facts_add_nothing_and_no_verb(self):
        self.assertEqual(self.said("null_facts"),
                         ("ended", True, "✓ allowed · tool-error", "bad", 60000))

    def test_a_reason_is_carried_verbatim_for_the_page_to_set_as_text(self):
        self.assertEqual(self.probe["markup"]["text"], "✓ allowed · tool-error · <b>x</b>")

    def test_the_other_final_states(self):
        self.assertEqual(self.said("withdrawn"),
                         ("withdrawn", True, "✓ allowed · withdrawn by the agent", "",
                          60000))
        self.assertEqual(self.said("lapsed"),
                         ("lapsed", True,
                          "✓ allowed · not claimed in time; it will not run", "bad", 60000))
        self.assertEqual(self.said("refused"),
                         ("refused", True, "✓ allowed · claim refused by policy · see the "
                          "record under tool-1", "bad", 60000))

    def test_before_the_deadline_it_stays_and_says_what_it_waits_for(self):
        self.assertEqual(self.said("waiting"),
                         ("waiting", False, "✓ allowed · waiting for the agent", "ok",
                          None))
        self.assertEqual(self.said("running"),
                         ("running", False,
                          "✓ allowed · claimed 00:30:05 · waiting for its result", "ok",
                          None))
        self.assertEqual(self.said("none"),
                         ("unknown", False, "✓ allowed · waiting for its result", "ok",
                          None))
        self.assertEqual(self.said("just_before"), self.said("waiting"))

    def test_at_the_deadline_only_a_live_waiting_entry_names_when_the_grant_lapses(self):
        self.assertEqual(self.said("waiting_at_live"),
                         ("unclaimed", False,
                          "✓ allowed · not claimed yet · the agent has until 00:30:05 · "
                          "the result will be in the record under tool-1", "", 8000))
        record = ("no-result", False,
                  "✓ allowed · no result on this card · see the record under tool-1", "",
                  8000)
        for name in ("waiting_at_silent", "running_at", "none_at"):
            with self.subTest(name):
                self.assertEqual(self.said(name), record)

    def test_a_final_state_is_kept_and_reached_after_the_deadline_too(self):
        self.assertTrue(self.probe["final_kept"])
        self.assertEqual(self.said("final_after_the_deadline"),
                         ("ended", True, "✓ allowed · ok", "ok", 60000))
        self.assertEqual(self.said("final_after_a_deadline_state")[:2], ("lapsed", True))

    def test_the_pin_clause_comes_from_the_answer_or_else_the_stream(self):
        self.assertEqual(self.probe["pin_answer"]["text"],
                         "✓ allowed · pinned for good on owner (pin 5) · waiting for the "
                         "agent · its pin may answer other calls")
        self.assertEqual(self.probe["pin_stream"]["text"],
                         "✓ allowed · pinned · see the Tools tab · waiting for the agent · "
                         "its pin may answer other calls")
        # Its own result needs no warning about the pin's other calls.
        self.assertEqual(self.probe["pin_stream_ended"]["text"],
                         "✓ allowed · pinned · see the Tools tab · ok")
        self.assertEqual(self.probe["pin_stream_withdrawn"]["text"],
                         "✓ allowed · pinned · see the Tools tab · withdrawn by the agent · "
                         "its pin may answer other calls")
        # An entry that dropped out of the push still came from a pinned card.
        self.assertEqual(self.probe["pin_carried"]["text"],
                         "✓ allowed · pinned · see the Tools tab · no result on this card · "
                         "see the record under tool-1 · its pin may answer other calls")


_GRANTS_STRIP_PROBE = r"""
import { pathToFileURL } from "node:url";
const g = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/grants.js`).href);
const T = Date.UTC(2026, 0, 2, 0, 15, 5) / 1000;
const CLAIMED = Date.UTC(2026, 0, 2, 0, 15, 12) / 1000;
const base = { id: "tool-1", pinned: false, tool: "create_pull_request",
               server: "mcp-github", client: "172.30.0.10", resolved_at: T - 900 };
const entries = [
  { ...base, id: "w", state: "waiting", ends_at: T, ran_first: false },
  { ...base, id: "wr", state: "waiting", ends_at: T, ran_first: true },
  { ...base, id: "r", state: "refused", ends_at: T, ran_first: false },
  { ...base, id: "rr", state: "refused", ends_at: T, ran_first: true },
  { ...base, id: "run", state: "running", claimed_at: CLAIMED, ran_first: false },
  { ...base, id: "runr", state: "running", claimed_at: CLAIMED, ran_first: true },
  { ...base, id: "e", state: "ended", status: "ok", ran_first: false },
  { ...base, id: "wd", state: "withdrawn", ran_first: false },
  { ...base, id: "l", state: "lapsed", ran_first: false },
];
console.log(JSON.stringify({
  live_ids: g.liveGrants(entries).map(e => e.id),
  live_bad: [g.liveGrants(null), g.liveGrants([null, { state: "unknown" }])],
  text: Object.fromEntries(entries.map(e => [e.id, g.grantStateText(e)])),
  text_null: g.grantStateText(null),
  notes: {
    quiet_live: g.grantsNote(0, true),
    quiet_down: g.grantsNote(0, false),
    one_live: g.grantsNote(1, true),
    many_live: g.grantsNote(3, true),
    many_down: g.grantsNote(3, false),
    bad_cut: g.grantsNote("x", true),
    inf_cut: g.grantsNote(Infinity, true),
    neg_cut: g.grantsNote(-2, true),
    frac_cut: g.grantsNote(2.9, true),
  },
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the live tool grants strip tests")
class GrantsStripTests(unittest.TestCase):
    """``grants.js``: live-only filtering, wording per state (including ``ran_first``),
    and the heading note for cut live grants and a silent stream."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _GRANTS_STRIP_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the grants probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_only_live_entries_are_listed(self):
        self.assertEqual(self.probe["live_ids"],
                         ["w", "wr", "r", "rr", "run", "runr"])
        self.assertEqual(self.probe["live_bad"], [[], []])

    def test_each_state_and_ran_first_wording(self):
        t = self.probe["text"]
        self.assertEqual(t["w"], "claimable until 01:15:05")
        self.assertEqual(t["wr"],
                         "claimable until 01:15:05 · result held by the gateway when "
                         "the call ran; a gateway restart loses it")
        self.assertEqual(t["r"],
                         "claim refused by policy; the agent was told it is final · "
                         "the grant stands until 01:15:05")
        self.assertEqual(t["rr"],
                         "claim refused by policy; the agent was told it is final · "
                         "the grant stands until 01:15:05 · its held result was "
                         "discarded")
        self.assertNotIn("result held", t["rr"])
        self.assertNotIn("gateway restart loses it", t["rr"])
        self.assertEqual(t["run"], "claimed 01:15:12 · call running")
        self.assertEqual(t["runr"], "claimed 01:15:12 · releasing its result")
        for non_live in ("e", "wd", "l"):
            self.assertEqual(t[non_live], "")
        self.assertEqual(self.probe["text_null"], "")

    def test_heading_note_reports_cut_and_stream_down(self):
        n = self.probe["notes"]
        self.assertEqual(n["quiet_live"], "")
        self.assertEqual(n["quiet_down"], "· as of the last push")
        self.assertEqual(n["one_live"], "· 1 live grant not shown")
        self.assertEqual(n["many_live"], "· 3 live grants not shown")
        self.assertEqual(n["many_down"], "· 3 live grants not shown · as of the last push")
        self.assertEqual(n["bad_cut"], "")
        self.assertEqual(n["inf_cut"], "")
        self.assertEqual(n["neg_cut"], "")
        self.assertEqual(n["frac_cut"], "· 2 live grants not shown")


_GIT_SURFACE_PROBE = r"""
import { pathToFileURL } from "node:url";
const dir = process.env.DOCKADE_UI_DIR;
const load = name => import(pathToFileURL(`${dir}/${name}`).href);
const holds = await load("holds.js");
const git = await load("git.js");
const audit = await load("audit.js");
const status = await load("status.js");

console.log(JSON.stringify({
  repo_actions: holds.LADDER_KINDS.repo.actions.map(([action]) => action),
  egress_actions: holds.LADDER_KINDS.egress.actions.map(([action]) => action),
  repo_subject: holds.cardSubject({ kind: "repo", repo: "github.com/acme/widgets" }),
  repo_subject_empty: holds.cardSubject({ kind: "repo" }),
  repo_announce: holds.pendingAnnouncement(
    [{ kind: "repo", repo: "github.com/acme/widgets" }], 1),
  repo_wild: holds.persistPreview(
    "allow_persist",
    { pattern: "github.com/acme/*", scope: "every repo of the owner" }, "repo"),
  repo_exact: holds.persistPreview(
    "allow_persist",
    { pattern: "github.com/acme/widgets", scope: "exact repo" }, "repo"),
  repo_dot_not_wild: holds.persistPreview(
    "allow_persist", { pattern: ".example.com", scope: "x" }, "repo"),
  egress_slash_not_wild: holds.persistPreview(
    "allow_persist", { pattern: "github.com/acme/*", scope: "x" }, "egress"),
  repo_wild_warn: holds.LADDER_KINDS.repo.wildWarn("github.com/acme/*"),
  repo_fallback: holds.LADDER_KINDS.repo.fallbackOption(
    { repo: "github.com/Acme/Widgets", host: "wrong.example" }),
  egress_fallback: holds.LADDER_KINDS.egress.fallbackOption(
    { host: "Example.COM", repo: "wrong/repo" }),
  revoke_block: git.repoRevokePreview(
    { pattern: "github.com/acme/widgets", action: "block" }),
  revoke_allow: git.repoRevokePreview(
    { pattern: "github.com/acme/widgets", action: "allow" }),
  revoke_unknown: git.repoRevokePreview({ pattern: "github.com/acme/widgets" }),
  revoke_null: git.repoRevokePreview(null),
  rule_empty: git.repoRulePreview("", "allow", "agent"),
  rule_whitespace: git.repoRulePreview("   ", "allow", "agent"),
  rule_padded: git.repoRulePreview("  github.com/acme/widgets  ", "allow", "agent"),
  rule_no_class: git.repoRulePreview("github.com/acme/widgets", "allow", ""),
  rule_exact_allow: git.repoRulePreview("github.com/acme/widgets", "allow", "agent"),
  rule_wild_allow: git.repoRulePreview("github.com/acme/*", "allow", "agent"),
  rule_wild_block: git.repoRulePreview("github.com/acme/*", "block", "agent"),
  added_with_landing: git.repoAddedNotice({
    action: "allow", pattern: "github.com/acme/widgets", client_class: "agent",
    landing: "for client class agent, github.com/acme/widgets: allow",
  }),
  added_bare: git.repoAddedNotice({
    action: "block", pattern: "github.com/acme/widgets", client_class: "agent",
  }),
  added_decisions: Object.fromEntries(
    [["allow_denied", "allow", "deny"], ["allow_allowed", "allow", "allow"],
     ["block_denied", "block", "deny"]].map(([name, action, decision]) =>
      [name, git.repoAddedNotice({
        action, pattern: "github.com/acme/widgets", client_class: "agent",
        landing: "…", landing_decisions: [decision] })])),
  push_conditions: git.PUSH_RULE_CONDITIONS,
  push_empty: git.pushRulePreview("", "sandbox"),
  push_null: git.pushRulePreview(null, "sandbox"),
  push_no_class: git.pushRulePreview("github.com/acme/widgets", ""),
  push_padded: git.pushRulePreview("  github.com/acme/widgets  ", "sandbox"),
  push_confirm: git.pushRuleConfirm(
    git.pushRulePreview("github.com/acme/widgets", "sandbox")),
  push_revoke: git.pushRevokePreview(
    { repo: "github.com/acme/widgets", client_class: "sandbox" }),
  audit_repo: audit.auditRow({
    ts: 1e9, kind: "hold", stage: "git-advertise",
    host: "github.com", repo: "github.com/acme/widgets",
    client: "172.28.0.5", client_class: "agent", reason: "unknown repo",
  }),
  repo_rules_status: {
    init: status.repoRulesStatus(0, false, false),
    empty: status.repoRulesStatus(0, false, true),
    rows: status.repoRulesStatus(2, false, true),
    stale: status.repoRulesStatus(2, true, true),
    cold: status.repoRulesStatus(0, true, false),
  },
  push_rules_status: {
    init: status.pushRulesStatus(0, false, false),
    empty: status.pushRulesStatus(0, false, true),
    rows: status.pushRulesStatus(2, false, true),
    stale: status.pushRulesStatus(2, true, true),
    cold: status.pushRulesStatus(0, true, false),
  },
  repo_leases_status: {
    init: status.repoLeasesStatus(0, false, false),
    empty: status.repoLeasesStatus(0, false, true),
    rows: status.repoLeasesStatus(1, false, true),
    stale: status.repoLeasesStatus(1, true, true),
    cold: status.repoLeasesStatus(0, true, false),
  },
  egress_rules_status: {
    empty: status.rulesStatus(0, false, true),
    stale: status.rulesStatus(2, true, true),
    cold: status.rulesStatus(0, true, false),
  },
  egress_leases_status: {
    empty: status.leasesStatus(0, false, true),
    stale: status.leasesStatus(1, true, true),
    cold: status.leasesStatus(0, true, false),
  },
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the git surface UI tests")
class GitSurfaceTests(unittest.TestCase):
    """Repo cards, repo rules/leases previews and status wording, audit target, and
    the backend REPO_ACTIONS agreement."""

    probe: dict

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _GIT_SURFACE_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "TZ": "Europe/Stockholm"},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the git probe:\n{proc.stderr}")
        cls.probe = json.loads(proc.stdout)

    def test_repo_card_actions_match_backend_repo_actions(self):
        tree = ast.parse((ROOT / "control-plane" / "api_approvals.py").read_text())
        node = next(
            n.value for n in tree.body
            if isinstance(n, ast.Assign)
            and [getattr(t, "id", None) for t in n.targets] == ["REPO_ACTIONS"]
        )
        backend_actions = [elt.value for elt in node.elts]
        self.assertEqual(self.probe["repo_actions"], backend_actions)
        self.assertNotIn("allow_once", self.probe["repo_actions"])

    def test_repo_card_subject_and_announcement(self):
        self.assertEqual(self.probe["repo_subject"], "github.com/acme/widgets")
        self.assertEqual(self.probe["repo_subject_empty"], "an unnamed repo")
        self.assertEqual(self.probe["repo_announce"],
                         "Approval needed for github.com/acme/widgets.")

    def test_persist_preview_wildcard_is_per_kind(self):
        self.assertTrue(self.probe["repo_wild"]["wild"])
        self.assertFalse(self.probe["repo_exact"]["wild"])
        self.assertFalse(self.probe["repo_dot_not_wild"]["wild"])
        self.assertFalse(self.probe["egress_slash_not_wild"]["wild"])
        self.assertIn("github.com/acme/", self.probe["repo_wild_warn"])
        self.assertEqual(self.probe["repo_fallback"],
                         {"pattern": "github.com/acme/widgets", "scope": "exact repo"})
        self.assertEqual(self.probe["egress_fallback"],
                         {"pattern": "example.com", "scope": "exact host"})

    def test_repo_revoke_preview_marks_block_loosening_and_hedges(self):
        block = self.probe["revoke_block"]
        allow = self.probe["revoke_allow"]
        self.assertTrue(block["allowed"])
        self.assertTrue(block["danger"])
        self.assertIn("no longer be blocked", block["text"])
        self.assertIn("Unless another rule or a live lease decides them", block["text"])
        self.assertIn("can then be allowed", block["text"])
        self.assertTrue(allow["allowed"])
        self.assertFalse(allow["danger"])
        self.assertIn("no longer be allowed", allow["text"])
        self.assertIn("Unless another rule or a live lease decides them", allow["text"])
        self.assertTrue(self.probe["revoke_unknown"]["danger"])
        self.assertTrue(self.probe["revoke_null"]["danger"])

    def test_repo_rule_preview_and_added_notice(self):
        self.assertFalse(self.probe["rule_empty"]["ok"])
        self.assertFalse(self.probe["rule_whitespace"]["ok"])
        self.assertEqual(self.probe["rule_whitespace"]["pattern"], "")
        self.assertTrue(self.probe["rule_padded"]["ok"])
        self.assertEqual(self.probe["rule_padded"]["pattern"], "github.com/acme/widgets")
        self.assertFalse(self.probe["rule_no_class"]["ok"])
        exact = self.probe["rule_exact_allow"]
        self.assertTrue(exact["ok"])
        self.assertTrue(exact["danger"])
        self.assertFalse(exact["wild"])
        wild_allow = self.probe["rule_wild_allow"]
        self.assertTrue(wild_allow["wild"])
        self.assertTrue(wild_allow["danger"])
        self.assertIn("every repo under that owner", wild_allow["text"])
        wild_block = self.probe["rule_wild_block"]
        self.assertTrue(wild_block["wild"])
        self.assertFalse(wild_block["danger"])
        self.assertIn("Now, for client class agent", self.probe["added_with_landing"]["text"])
        self.assertNotIn("Now,", self.probe["added_bare"]["text"])

    def test_an_added_repo_allow_that_decides_nothing_is_a_bad_notice(self):
        # The owner's block still denies the repo. A block that lands as a deny is what
        # was asked for, and a body without the decisions claims nothing.
        added = self.probe["added_decisions"]
        self.assertIs(added["allow_denied"]["bad"], True)
        self.assertIs(added["allow_allowed"]["bad"], False)
        self.assertIs(added["block_denied"]["bad"], False)
        self.assertIs(self.probe["added_with_landing"]["bad"], False)
        self.assertIs(self.probe["added_bare"]["bad"], False)

    def test_push_rule_preview_names_what_the_rule_allows_and_what_it_leaves(self):
        self.assertEqual(self.probe["push_empty"],
                         {"ok": False, "repo": "", "clientClass": "sandbox", "text": ""})
        self.assertEqual(self.probe["push_null"], self.probe["push_empty"])
        classless = self.probe["push_no_class"]
        self.assertFalse(classless["ok"])
        self.assertEqual(classless["text"], "Pick the client class this rule decides for.")
        p = self.probe["push_padded"]
        self.assertTrue(p["ok"])
        self.assertEqual(p["repo"], "github.com/acme/widgets")
        self.assertIn("from sandbox that creates a new task-… branch in "
                      "github.com/acme/widgets will raise no push card", p["text"])
        self.assertIn("still needs a repo rule for sandbox, and an egress rule for "
                      "github.com for class git", p["text"])
        self.assertIn("An update of a branch, or a branch of another name, still waits",
                      p["text"])
        self.assertIn("asked at the merge", p["text"])

    def test_the_push_rule_confirm_states_every_condition(self):
        conditions = self.probe["push_conditions"]
        said = " ".join(conditions)
        for needed in ("every credential a workflow holds", "read-only",
                       "GitHub's Workflows permission", "On a public repo a push publishes"):
            with self.subTest(needed=needed):
                self.assertIn(needed, said)
        parts = self.probe["push_confirm"].split("\n\n")
        self.assertEqual(parts, [
            self.probe["push_padded"]["text"], *(f"- {c}" for c in conditions),
            "Add the push rule for github.com/acme/widgets from sandbox?"])

    def test_push_rule_revoke_preview_says_the_card_comes_back(self):
        self.assertEqual(
            self.probe["push_revoke"],
            "A push from sandbox that creates a new task-… branch in "
            "github.com/acme/widgets will wait on its card again. A push already allowed "
            "still lands.")

    def test_audit_row_prefers_repo_over_host(self):
        row = self.probe["audit_repo"]
        self.assertEqual(row["stagePrefix"], "git-advertise · ")
        self.assertEqual(row["target"], "github.com/acme/widgets")

    def test_repo_status_sentences_are_distinct(self):
        rr = self.probe["repo_rules_status"]
        pr = self.probe["push_rules_status"]
        rl = self.probe["repo_leases_status"]
        er = self.probe["egress_rules_status"]
        el = self.probe["egress_leases_status"]
        self.assertFalse(rr["init"]["show"])
        self.assertFalse(rr["rows"]["show"])
        self.assertFalse(pr["init"]["show"])
        self.assertFalse(pr["rows"]["show"])
        self.assertFalse(rl["init"]["show"])
        self.assertFalse(rl["rows"]["show"])
        for state in ("empty", "stale", "cold"):
            with self.subTest(state=state):
                self.assertTrue(rr[state]["show"])
                self.assertTrue(rl[state]["show"])
                self.assertNotEqual(rr[state]["text"], er[state]["text"])
                self.assertNotEqual(rl[state]["text"], el[state]["text"])
                self.assertNotEqual(rr[state]["text"], rl[state]["text"])
                self.assertTrue(pr[state]["show"])
                self.assertNotIn(pr[state]["text"],
                                 [other[state]["text"] for other in (rr, rl, er, el)])

    def test_git_polls_report_status_on_failure_and_success(self):
        src = GIT_JS.read_text()
        for sig, helper, helper_sig, status_fn in (
            ("refreshRepoRules()", "renderRepoRulesStatus(",
             "renderRepoRulesStatus(rowCount)", "repoRulesStatus("),
            ("refreshPushRules()", "renderPushRulesStatus(",
             "renderPushRulesStatus(rowCount)", "pushRulesStatus("),
            ("refreshRepoLeases()", "renderRepoLeasesStatus(",
             "renderRepoLeasesStatus(rowCount)", "repoLeasesStatus("),
        ):
            with self.subTest(poll=sig):
                body = _fn_body(src, sig, indent="")
                failure, success = _poll_paths(body)
                self.assertIn(helper, failure)
                self.assertIn(helper, success)
                try_body = body.split("try {", 1)[1].split("} catch", 1)[0]
                self.assertIn("setHtml(", try_body)
                helper_body = _fn_body(src, helper_sig, indent="")
                self.assertIn("renderListStatus(", helper_body)
                self.assertIn(status_fn, helper_body)

    def test_the_git_tables_agree_with_their_headers(self):
        html = INDEX_HTML.read_text()
        git_src = GIT_JS.read_text()

        rules_section = re.search(
            r'<h2 id="repo-rules-heading">.*?<tbody id="repo-rules">', html, re.S)
        self.assertIsNotNone(rules_section)
        rule_headers = re.findall(r"<th>(.*?)</th>", rules_section.group(0), re.S)
        self.assertEqual([h.strip() for h in rule_headers],
                         ["action", "pattern", "matches", "for", "source", "added", ""])
        rules_body = re.search(
            r"setHtml\(repoRulesEl,.*?return html`<tr>(.*?)</tr>`", git_src, re.S)
        self.assertIsNotNone(rules_body, "the repo rules row template was restructured")
        rule_cells = rules_body.group(1).split("<td")[1:]
        self.assertEqual(len(rule_cells), len(rule_headers),
                         "the repo rules table body and header disagree on cell count")
        self.assertIn("${r.action}</span>", rule_cells[0])
        self.assertIn("<code>${r.pattern}</code>", rule_cells[1])
        self.assertIn("${r.scope}", rule_cells[2])
        self.assertIn('${r.client_class || ""}', rule_cells[3])
        self.assertIn("${r.source}", rule_cells[4])
        self.assertIn("fmtStamp(r.created_at)", rule_cells[5])
        self.assertIn('data-repo-rule="${String(r.id)}"', rule_cells[6])

        push_section = re.search(
            r'<h2 id="push-rules-heading">.*?<tbody id="push-rules">', html, re.S)
        self.assertIsNotNone(push_section)
        push_headers = re.findall(r"<th>(.*?)</th>", push_section.group(0), re.S)
        self.assertEqual(push_headers, ["repo", "for", "added", ""])
        push_body = re.search(
            r"setHtml\(pushRulesEl,.*?html`<tr>(.*?)</tr>`", git_src, re.S)
        self.assertIsNotNone(push_body, "the push rules row template was restructured")
        push_cells = push_body.group(1).split("<td")[1:]
        self.assertEqual(len(push_cells), len(push_headers),
                         "the push rules table body and header disagree on cell count")
        self.assertIn("<code>${r.repo}</code>", push_cells[0])
        self.assertIn("${r.client_class}", push_cells[1])
        self.assertIn("fmtStamp(r.created_at)", push_cells[2])
        self.assertIn('data-push-rule="${String(r.id)}"', push_cells[3])

        leases_section = re.search(
            r'<h2 id="repo-leases-heading">.*?<tbody id="repo-leases">', html, re.S)
        self.assertIsNotNone(leases_section)
        lease_headers = re.findall(r"<th>(.*?)</th>", leases_section.group(0), re.S)
        self.assertEqual([h.strip() for h in lease_headers],
                         ["repo", "client class", "expires in", "granted by", ""])
        leases_body = re.search(
            r"setHtml\(repoLeasesEl,.*?return html`<tr>(.*?)</tr>`", git_src, re.S)
        self.assertIsNotNone(leases_body, "the repo leases row template was restructured")
        lease_cells = leases_body.group(1).split("<td")[1:]
        self.assertEqual(len(lease_cells), len(lease_headers),
                         "the repo leases table body and header disagree on cell count")
        self.assertIn("<code>${r.repo}</code>", lease_cells[0])
        self.assertIn('${r.client_class || ""}', lease_cells[1])
        self.assertIn('data-expires="${String(r.expires_at)}"', lease_cells[2])
        self.assertIn("shortActor(r.granted_by)", lease_cells[3])
        self.assertIn('data-repo-lease="${String(r.id)}"', lease_cells[4])


_CREDENTIAL_STATE_PROBE = r"""
import { pathToFileURL } from "node:url";
const m = await import(pathToFileURL(`${process.env.DOCKADE_UI_DIR}/mcp.js`).href);
const nowMs = Date.UTC(2026, 8, 15, 10, 0, 0);
const past = nowMs / 1000 - 60;
const exact = nowMs / 1000;
const future = nowMs / 1000 + 60;
console.log(JSON.stringify({
  no_entry: m.credentialState(null, nowMs),
  no_key: m.credentialState({ tools: [] }, nowMs),
  bad_obj: m.credentialState({ credential: "bad" }, nowMs),
  array_obj: m.credentialState({ credential: [] }, nowMs),
  none: m.credentialState({ credential: { expires_at: null, unusable: false } }, nowMs),
  missing_expires: m.credentialState({ credential: { unusable: false } }, nowMs),
  unusable: m.credentialState({ credential: { expires_at: null, unusable: true } }, nowMs),
  str_unusable: m.credentialState({ credential: { expires_at: null, unusable: "true" } }, nowMs),
  bad_epoch: m.credentialState({ credential: { expires_at: "2099", unusable: false } }, nowMs),
  bool_epoch: m.credentialState({ credential: { expires_at: true, unusable: false } }, nowMs),
  huge_pos: m.credentialState({ credential: { expires_at: 1e20, unusable: false } }, nowMs),
  huge_neg: m.credentialState({ credential: { expires_at: -1e20, unusable: false } }, nowMs),
  expired: m.credentialState({ credential: { expires_at: past, unusable: false } }, nowMs),
  exact: m.credentialState({ credential: { expires_at: exact, unusable: false } }, nowMs),
  valid: m.credentialState({ credential: { expires_at: future, unusable: false } }, nowMs),
}));
"""


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the push card tests")
class PushCardTests(unittest.TestCase):
    """What a push card says, worked out from the card the control plane serves."""

    CARD: ClassVar[dict] = {
        "id": "push-1", "kind": "push", "repo": "github.com/acme/widgets",
        "branch": "task-1", "new_branch": False, "force": False,
        "old_sha": "a" * 40, "new_sha": "b" * 40, "default_branch": "trunk",
        "commits": 1, "subjects": ["Add it"], "subjects_left": 0,
        "files": 1, "insertions": 2, "deletions": 1,
        "paths": [{"path": "a.py", "insertions": 2, "deletions": 1}], "paths_left": 0,
    }

    @classmethod
    def setUpClass(cls) -> None:
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")

    @staticmethod
    def _run(script: str, data: object) -> Any:
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e",
             'import { pathToFileURL } from "node:url";\n'
             "const h = await import(pathToFileURL("
             "`${process.env.DOCKADE_UI_DIR}/holds.js`).href);\n"
             "const data = JSON.parse(process.env.DOCKADE_DATA);\n"
             f"console.log(JSON.stringify({script}));"],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir()),
                 "DOCKADE_DATA": json.dumps(data)},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node could not run the push probe:\n{proc.stderr}")
        return json.loads(proc.stdout)

    def _words(self, *changes: dict) -> list[dict]:
        """`pushWords` of the card with each change; a value of ``...`` drops the key."""
        cards = [{k: v for k, v in {**self.CARD, **c}.items() if v is not ...}
                 for c in changes]
        return self._run("data.map(h.pushWords)", cards)

    def test_the_actions_are_the_backend_s(self):
        actions = self._run("h.PUSH_ACTIONS", None)
        self.assertEqual([a[0] for a in actions], list(cp.api_approvals.PUSH_ACTIONS))
        self.assertEqual([a[2] for a in actions], ["allow", "deny"])

    def test_every_word_of_a_plain_push(self):
        self.assertEqual(self._words({}), [{
            "title": "Push to task-1 on github.com/acme/widgets",
            "how": "fast-forward",
            "shas": f"{'a' * 40} → {'b' * 40}",
            "caution": "",
            "commits": "1 new commit",
            "subjects": {"lines": ["Add it"], "note": ""},
            "diffstat": "1 file changed, 2 insertions, 1 deletion",
            "paths": {"lines": ["a.py · +2 -1"], "note": ""},
            "report": "As the git service reported it, unchecked by the control plane. "
                      "The default branch, by the same report: trunk.",
            "grants": "The answer covers this push only and writes no rule.",
        }])

    def test_only_an_explicit_false_reads_as_not_forced(self):
        zero = {"old_sha": "0" * 40, "new_branch": True}
        got = self._words({}, zero, {"force": True}, {**zero, "force": True},
                          {"force": ...}, {"force": None}, {"force": 0})
        self.assertEqual([w["how"] for w in got],
                         ["fast-forward", "new branch", *["force push"] * 5])
        self.assertEqual([bool(w["caution"]) for w in got],
                         [False, False, *[True] * 5])
        self.assertEqual([w["title"].split(" to ")[0] for w in got],
                         ["Push", "Push", *["Force push"] * 5])
        self.assertIn("that is not in this push is lost", got[2]["caution"])
        self.assertIn("GitHub API", got[2]["caution"])

    def test_the_how_agrees_with_the_audit_row(self):
        for force in (True, False):
            for old in ("a" * 40, "0" * 40):
                with self.subTest(force=force, old=old[0]):
                    how = self._words({"force": force, "old_sha": old,
                                       "new_branch": old == "0" * 40})[0]["how"]
                    row = cp.store._update_words("refs/heads/x", old, "b" * 40, force)
                    self.assertIn(f"({how.removesuffix(' push')})", row)

    def test_hidden_characters_are_spelled_in_a_subject_and_accents_are_not(self):
        subject = "caf\u00e9 \u202eevil\nsecond\tline"
        self.assertEqual(self._words({"subjects": [subject]})[0]["subjects"]["lines"],
                         ["caf\u00e9 \\u202eevil\\u000asecond\\u0009line"])

    def test_an_identifier_spells_every_non_ascii_character(self):
        words = self._words({
            "branch": "\u0430pple", "default_branch": "m\u0430in",
            "paths": [{"path": "caf\u00e9.py", "insertions": 1, "deletions": 0}]})[0]
        self.assertEqual(words["title"],
                         "Push to \\u0430pple on github.com/acme/widgets")
        self.assertIn("same report: m\\u0430in.", words["report"])
        self.assertEqual(words["paths"]["lines"], ["caf\\u00e9.py · +1 -0"])

    def test_a_list_not_of_the_served_shape_could_not_be_read(self):
        unread = {"lines": [], "note": "could not be read"}
        path = self.CARD["paths"][0]
        for key, values in (
                ("subjects", (None, ..., 5, "abc", {"length": 0}, ["ok", 1], [None])),
                ("paths", (None, ..., 5, "abc", {}, [path, "x"], [None],
                           [{**path, "path": 1}], [{**path, "insertions": "2"}],
                           [{**path, "deletions": -1}], [{**path, "deletions": 1.5}],
                           [{"path": "a.py"}]))):
            for value, words in zip(
                    values, self._words(*({key: v, f"{key}_left": None}
                                          for v in values)), strict=True):
                with self.subTest(key=key, value=value):
                    self.assertEqual(words[key], unread)

    def test_an_empty_list_says_none_and_a_cut_one_its_remainder(self):
        got = self._words({"subjects": [], "paths": [], "commits": 0},
                          {"subjects_left": 4, "paths_left": 7},
                          {"subjects": [], "subjects_left": 3})
        self.assertEqual(got[0]["commits"], "0 new commits")
        self.assertEqual(got[0]["subjects"], {"lines": [], "note": "none"})
        self.assertEqual(got[0]["paths"], {"lines": [], "note": "none"})
        self.assertEqual(got[1]["subjects"],
                         {"lines": ["Add it"], "note": "4 more not shown"})
        self.assertEqual(got[1]["paths"]["note"], "7 more not shown")
        self.assertEqual(got[2]["subjects"], {"lines": [], "note": "3 more not shown"})

    def test_a_path_with_a_null_count_is_binary(self):
        path = {"path": "logo.png", "insertions": None, "deletions": None}
        got = self._words({"paths": [path, {**path, "insertions": 3},
                                     {**path, "deletions": 0}]})[0]
        self.assertEqual(got["paths"]["lines"], ["logo.png · binary"] * 3)

    def test_a_field_that_is_missing_is_named_rather_than_thrown_on(self):
        words = self._run("h.pushWords(data)", {"id": "x", "kind": "push"})
        self.assertEqual(words["title"],
                         "Force push to an unnamed branch on an unnamed repo")
        self.assertEqual(words["shas"], "unknown → unknown")
        self.assertEqual(words["commits"], "an unknown number of new commits")
        self.assertEqual(words["diffstat"],
                         "an unknown number of files changed, an unknown number of "
                         "insertions, an unknown number of deletions")
        self.assertIn("same report: unknown.", words["report"])

    def test_a_push_a_force_push_and_a_fetch_of_one_repo_announce_apart(self):
        repo = "github.com/acme/widgets"
        push = {**self.CARD, "branch": "t\u0430sk-1"}
        said = self._run("data.map(a => h.pendingAnnouncement([a], 1))",
                         [push, {**push, "force": True}, {"kind": "repo", "repo": repo}])
        self.assertEqual(said, [
            f"Approval needed for a push to t\\u0430sk-1 on {repo}.",
            f"Approval needed for a force push to t\\u0430sk-1 on {repo}.",
            f"Approval needed for {repo}."])

    def test_an_allow_is_not_reported_as_pushed(self):
        allow, deny = self._run(
            'data.map(outcome => h.pushOutcomeMessage({ outcome }, "push-1"))',
            ["allow", "deny"])
        self.assertEqual(allow, {
            "text": "✓ allowed · this push only · the record will show its result under "
                    "push-1 once the git service reports one", "tone": "ok"})
        self.assertEqual(deny, {"text": "✕ denied · this push only", "tone": "bad"})

    def test_a_card_the_queue_served_reads_whole(self):
        # The real builder over a stored row, so a field renamed there fails here.
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(cp.store, "DB_PATH", str(Path(tmp) / "push.db")):
            cp.store._init_db()
            with cp.store._connect() as conn:
                conn.execute(
                    "INSERT INTO push_approvals(id, ts, repo, ref, old_sha, new_sha, force, "
                    "default_branch, commits, subjects, files, insertions, deletions, paths, "
                    "client, client_class, status) VALUES "
                    "('push-1', 0, 'github.com/acme/widgets', 'refs/heads/task-1', ?, ?, 0, "
                    "'trunk', 5, ?, 4, 10, 2, 'x', '172.28.0.5', 'agent', 'pending')",
                    ("0" * 40, "b" * 40, json.dumps(["Add it", "Test it"])))
                conn.commit()
            card, = cp.holds._list_push_holds()
        self.assertEqual(self._run("h.renderableHolds([data]).map(h.pushWords)", card), [{
            "title": "Push to task-1 on github.com/acme/widgets",
            "how": "new branch",
            "shas": f"{'0' * 40} → {'b' * 40}",
            "caution": "",
            "commits": "5 new commits",
            "subjects": {"lines": ["Add it", "Test it"], "note": "3 more not shown"},
            "diffstat": "4 files changed, 10 insertions, 2 deletions",
            "paths": {"lines": [], "note": "could not be read"},
            "report": "As the git service reported it, unchecked by the control plane. "
                      "The default branch, by the same report: trunk.",
            "grants": "The answer covers this push only and writes no rule.",
        }])


@unittest.skipIf(not _NODE and not _STRICT,
                 "node is not installed — skipping the credentialState tests")
class CredentialStateTests(unittest.TestCase):
    """Pure ``credentialState`` helper across all five states and edge cases."""

    def test_every_credential_state(self):
        if not _NODE:
            raise AssertionError("node is not installed and DOCKADE_REQUIRE_TOOLS is set")
        proc = subprocess.run(  # noqa: S603 (absolute path, fixed args)
            [_NODE, "--input-type=module", "-e", _CREDENTIAL_STATE_PROBE],
            env={**os.environ, "DOCKADE_UI_DIR": str(_served_dir())},
            capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"node probe failed:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertEqual(out["no_entry"]["state"], "unknown")
        self.assertEqual(out["no_key"]["state"], "unknown")
        self.assertEqual(out["bad_obj"]["state"], "unknown")
        self.assertEqual(out["array_obj"]["state"], "unknown")
        self.assertEqual(out["none"], {"state": "none", "text": "none recorded",
                                       "expiresAt": None})
        self.assertEqual(out["missing_expires"], {"state": "none", "text": "none recorded",
                                                  "expiresAt": None})
        self.assertEqual(out["unusable"], {"state": "unusable", "text": "unusable record",
                                           "expiresAt": None})
        self.assertEqual(out["str_unusable"], {"state": "none", "text": "none recorded",
                                               "expiresAt": None})
        self.assertEqual(out["bad_epoch"]["state"], "unusable")
        self.assertEqual(out["bool_epoch"]["state"], "unusable")
        self.assertEqual(out["huge_pos"], {"state": "unusable", "text": "unusable record",
                                           "expiresAt": None})
        self.assertEqual(out["huge_neg"], {"state": "unusable", "text": "unusable record",
                                           "expiresAt": None})
        self.assertEqual(out["expired"]["state"], "expired")
        self.assertTrue(out["expired"]["text"].startswith("expired "))
        self.assertEqual(out["exact"]["state"], "expired")
        self.assertEqual(out["valid"]["state"], "valid")
        self.assertTrue(out["valid"]["text"].startswith("expires "))


if __name__ == "__main__":
    unittest.main()
