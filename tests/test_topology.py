# SPDX-License-Identifier: Apache-2.0
"""Guards over the network topology in ``docker-compose.yml``.

The API-surface split is only half code. ``control-plane/app.py`` serves
``/authorize``, the MCP gateway's bridge, the git service's bridge and the management
API on separate sockets, and ``tests/test_control_plane_api.py`` asserts which handler
lands on which — but what makes that worth anything is that each enforcer has a route
to its own bridge and to nothing else, and that lives here, in compose.

Neither half is checkable from the other. The app cannot see the topology it runs
under, and compose cannot see which routes an app serves. So the coupling has no
compiler between its ends and a test stands in, the same arrangement as the
relay-allowlist guard in ``test_control_plane_ui_js.py``.

Read as text rather than through PyYAML, on purpose: the unit suite installs no
packages (see ``tests/_loader.py``), and PyYAML is not in the stdlib. ``ComposeFormTests``
holds both files, and the example of a server outside the catalogue, to a subset of YAML, and ``_compose_tree`` reads that subset into a
tree, refusing anything outside it; ``ComposeTreeParityTests`` holds the tree equal to
PyYAML's wherever PyYAML is installed. Every rule reads the tree, so a key is read at
its own depth. A field Compose takes in more than one shape is read in each, or its
reader raises ``ComposeShapeError`` rather than read it as absent. Of the readers that
take a scalar as a path, ``_host_sources`` refuses a value it cannot follow rather than
passing it; ``_mount_spellings`` and ``_long_mount`` read a value as written, a
``${VAR:-d}`` included.
"""
from __future__ import annotations

import ast
import contextlib
import functools
import ipaddress
import itertools
import json
import os
import posixpath
import pwd
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar
from unittest import mock

import _egress_tunnel
from _loader import load_discovery
from test_docs import _NeedsGit

ROOT = Path(__file__).resolve().parents[1]
#: The files, in the Makefile's -f order. ComposeFormTests pins the Makefile to this
#: tuple, so the reader and what runs cannot name different files.
COMPOSE_FILES = ("docker-compose.yml", "mcp-servers.yml")
#: BOTH compose files' texts, by name, because the Makefile's COMPOSE merges them with
#: -f and the merged model is what actually runs. docker-compose.yml owns the
#: topology; mcp-servers.yml owns the MCP server catalogue. Reading only the first
#: would leave every placement rule below asserted against the file where servers are
#: NOT declared — blind in exactly the place new services get added. Every reader
#: builds its tree from here, so a mutant harness patches this one mapping.
COMPOSE_TEXTS = {name: (ROOT / name).read_text() for name in COMPOSE_FILES}
#: The example of a server outside the catalogue: a compose project of its own, which
#: the Makefile never merges, so no rule over COMPOSE_FILES reads it.
#: ``OutOfCatalogueServerTests`` holds its shape.
EXAMPLE = "mcp-local.example.yml"
ADDON = (ROOT / "proxies" / "egress" / "addon.py").read_text()
HOLDS = (ROOT / "control-plane" / "holds.py").read_text()
BOUNDARY = (ROOT / "sandbox-common" / "boundary-check.sh").read_text()
APP = (ROOT / "control-plane" / "app.py").read_text()
POLICY = (ROOT / "control-plane" / "policy.py").read_text()

#: The control plane's listeners. Duplicated from app.py's defaults rather
#: than imported, deliberately: this file is asserting that compose and the app
#: AGREE, and importing the value from one side would make half the comparison
#: vacuous.
AUTHORIZE_PORT = 8091
MANAGE_PORT = 8090
TOOL_PORT = 8092
GIT_PORT = 8093
#: The listener each control network carries, by network. Its keys are held equal to
#: ``_control_networks()``, so a control network added in compose fails until its
#: listener's port is written here.
CONTROL_NETWORK_PORTS = {"control-net": MANAGE_PORT,
                         "authorize-net": AUTHORIZE_PORT,
                         "tool-authorize-net": TOOL_PORT,
                         "git-authorize-net": GIT_PORT}


#: The top-level keys each compose file may declare, each once. A ``networks:`` in
#: mcp-servers.yml would be merged over docker-compose.yml's and read by no rule; an
#: ``x-`` key exists to hold an anchor.
_TOP_LEVEL_KEYS = {"docker-compose.yml": ("name", "networks", "volumes", "services"),
                   "mcp-servers.yml": ("services",),
                   EXAMPLE: ("name", "services", "networks")}
_KEY_LINE = re.compile(r"(?P<key>[A-Za-z0-9_.-]+):(?: +(?P<value>.*))?")
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"' r"|'(?:[^']|'')*'")
_BLOCK_HEADER = re.compile(r"[|>]-?")
_QUOTED_LIST = re.compile(r'\[ *"[^"\\]*"(?: *, *"[^"\\]*")* *\]')
_TAG_ANCHOR_ALIAS = "a tag, anchor or alias"
_NOT_A_KEY_LINE = "not a plain `key:` line"


def _value_form(value: str, key: str | None) -> tuple[str | None, bool]:
    """What is wrong with a key's or an item's value, if anything, and whether it
    opens a block scalar."""
    v = value.strip()
    if v[0] in "!&*":
        return _TAG_ANCHOR_ALIAS, False
    if v[0] == "#":
        return "a comment where a value belongs", False
    if v[0] in "|>":
        header, _, rest = v.partition(" ")
        if not _BLOCK_HEADER.fullmatch(header) or rest.strip()[:1] not in ("", "#"):
            return "a block scalar header", False
        return None, True
    if v[0] in "[{":
        # mcp-github's `command:`, which `_walk` reads as a list.
        if key in ("command", "entrypoint") and _QUOTED_LIST.fullmatch(v):
            return None, False
        return "a flow collection", False
    if v[0] in "\"'":
        m = _QUOTED.match(v)
        if not m:
            return "a quoted scalar not closed on its line", False
        if "\\" in m.group(0) and v[0] == '"':
            return "a backslash escape in a double-quoted scalar", False
        rest = v[m.end():]
        if rest and not re.fullmatch(r" +#.*", rest):
            return "text after a quoted scalar", False
        return None, False
    if (v[0] in "-?:" and v[1:2] in ("", " ")) or v[0] in ",]}%@`":
        return "a value starting with an indicator", False
    plain = v.split(" #", 1)[0].rstrip()
    if ": " in plain or plain.endswith(":"):
        return "a mapping inside a plain scalar", False
    return None, False


def _block_scalar_allowed(key: str | None, parent: str | None) -> bool:
    """Where a ``|``/``>`` block may stand: where the files have one today, as every
    form here is (ComposeFormTests says how one widens)."""
    return key in ("command", "entrypoint") or (key, parent) == ("test", "healthcheck")


_BLOCK_SCALAR_ELSEWHERE = "a block scalar outside command, entrypoint or healthcheck test"
_BLANK_IN_BLOCK_SCALAR = "a blank line inside a block scalar"
_FOLDED_DEEPER = "a folded block scalar line deeper than its first"
_KEY_TWICE = "a key twice in one mapping"


class ComposeFormError(Exception):
    """A compose file outside the form ``_compose_tree`` reads. Not an AssertionError,
    so no handler that reads one as "the rule fails" or "absent" can swallow it."""


class _BlockScalar:
    """A ``|``/``>`` block being read: where it goes, and its lines so far."""

    def __init__(self, parent: int, header: str, put: Callable[[str], None]) -> None:
        self.parent = parent        # its key's or dash's column; its lines lie deeper
        self.folded = header.startswith(">")
        self.strip = header.endswith("-")
        self.put = put
        self.indent: int | None = None
        self.lines: list[str] = []
        self.last = 0                # the number of its last line
        self.blanks: list[int] = []  # blank lines since the last line, by number

    def close(self, broken: bool = True) -> None:
        """``broken``: whether its last line ends in a line break, which `|` and `>`
        keep."""
        value = (" " if self.folded else "\n").join(self.lines)
        self.put(value + ("\n" if self.lines and broken and not self.strip else ""))


def _scalar_value(value: str) -> str:
    """A one-line scalar as YAML reads it, every scalar a string: quotes off (``''`` is
    ``'`` in single quotes; the gate refuses escapes in double ones), and a plain
    one's trailing comment off."""
    v = value.strip()
    if v[0] == '"':
        return _QUOTED.match(v).group(0)[1:-1]
    if v[0] == "'":
        return _QUOTED.match(v).group(0)[1:-1].replace("''", "'")
    return v.split(" #", 1)[0].rstrip()


def _walk(name: str, text: str) -> tuple[list[str], dict]:
    """One compose file's lines outside the form read here, as ``file:line: form``,
    and the tree of nested dicts, lists and strings the lines inside it make. The tree
    is whole only when the list is empty. See ComposeFormTests."""
    out: list[str] = []
    root: dict = {}
    # Open blocks: (column, "map" or "seq", the key that opened it, its container).
    stack: list[tuple[int, str, str | None, dict | list]] = [(0, "map", None, root)]
    expect: int | None = None    # where the block under a key with no value opens
    expect_key: str | None = None
    expect_in: dict = root       # the mapping that key is in
    scalar: _BlockScalar | None = None
    top_seen: list[str] = []
    n = 0

    def key(col: int, k: str, value: str | None) -> None:
        nonlocal expect, expect_key, expect_in, scalar
        mapping = stack[-1][3]
        if k in ("extends", "include"):
            out.append(f"{name}:{n}: `{k}`")
        if col == 0:
            if k not in _TOP_LEVEL_KEYS[name]:
                out.append(f"{name}:{n}: top-level `{k}`")
            elif k in top_seen:
                out.append(f"{name}:{n}: top-level `{k}` again")
            top_seen.append(k)
        elif k in mapping:
            # PyYAML keeps the last; another reader may keep the first, or refuse.
            out.append(f"{name}:{n}: {_KEY_TWICE}")
        if not value or not value.strip():
            expect, expect_key, expect_in = col + 2, k, mapping
            return
        form, block = _value_form(value, k)
        if form:
            out.append(f"{name}:{n}: {form}")
        elif block:
            if not _block_scalar_allowed(k, stack[-1][2]):
                out.append(f"{name}:{n}: {_BLOCK_SCALAR_ELSEWHERE}")
            scalar = _BlockScalar(col, value.split()[0], lambda v: mapping.__setitem__(k, v))
        elif value.strip()[0] == "[":
            mapping[k] = re.findall(r'"([^"]*)"', value)
        else:
            mapping[k] = _scalar_value(value)

    for n, line in enumerate(text.splitlines(), 1):
        indent = len(line) - len(line.lstrip(" "))
        body = line[indent:]
        if scalar is not None:
            # A line of spaces past the block's indent is a line of it, as YAML reads it.
            if not body.strip() and (scalar.indent is None or len(line) <= scalar.indent):
                scalar.blanks.append(n)
                continue
            if indent > scalar.parent:
                if scalar.indent is None:
                    scalar.indent = indent
                elif indent < scalar.indent:
                    out.append(f"{name}:{n}: a block scalar line shallower than its first")
                    continue
                # A blank line there is a line break YAML keeps, even in a `>` block.
                out.extend(f"{name}:{b}: {_BLANK_IN_BLOCK_SCALAR}" for b in scalar.blanks)
                scalar.blanks = []
                content = line[scalar.indent:]
                if scalar.folded and content[:1] in (" ", "\t"):
                    # Folding keeps a deeper line's breaks; the reader joins with spaces.
                    out.append(f"{name}:{n}: {_FOLDED_DEEPER}")
                scalar.lines.append(content)
                scalar.last = n
                continue
            scalar.close()
            scalar = None
        if line.startswith(("---", "...")):
            out.append(f"{name}:{n}: a document marker")
            continue
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if "\t" in line:
            out.append(f"{name}:{n}: a tab")
            continue
        if indent % 2:
            out.append(f"{name}:{n}: an odd indent")
            continue
        item = body == "-" or body.startswith("- ")
        if expect is not None:
            if indent == expect:
                block: dict | list = [] if item else {}
                expect_in[expect_key] = block
                stack.append((indent, "seq" if item else "map", expect_key, block))
            else:
                out.append(f"{name}:{n}: not at indent {expect}, under a key with no value")
            expect = None
        while stack[-1][0] > indent:
            stack.pop()
        if stack[-1][0] != indent:
            out.append(f"{name}:{n}: an indent no open block has")
            continue
        if (stack[-1][1] == "seq") != item:
            out.append(f"{name}:{n}: an item in a mapping, or a key in a sequence")
            continue
        if not item:
            m = _KEY_LINE.fullmatch(body)
            if not m:
                out.append(f"{name}:{n}: {_NOT_A_KEY_LINE}")
                continue
            key(indent, m["key"], m["value"])
            continue
        rest = body[2:]
        if not rest.strip() or rest.startswith(" "):
            out.append(f"{name}:{n}: an item not one space after its dash")
            continue
        items = stack[-1][3]
        m = _KEY_LINE.fullmatch(rest)
        if m:
            mapping: dict = {}
            items.append(mapping)
            stack.append((indent + 2, "map", None, mapping))
            key(indent + 2, m["key"], m["value"])
            continue
        form, block_scalar = _value_form(rest, None)
        if form:
            out.append(f"{name}:{n}: {form}")
        elif block_scalar:
            if not _block_scalar_allowed(stack[-1][2], stack[-2][2]):
                out.append(f"{name}:{n}: {_BLOCK_SCALAR_ELSEWHERE}")
            items.append("")
            at = len(items) - 1
            scalar = _BlockScalar(indent, rest.split()[0],
                                  lambda v, items=items, at=at: items.__setitem__(at, v))
        else:
            items.append(_scalar_value(rest))
    if scalar is not None:
        # At the end of the text: its last line has a break if a line or one follows.
        scalar.close(scalar.last < n or text.endswith(("\n", "\r")))
    if expect is not None:
        out.append(f"{name}:{n}: a key with nothing under it")
    return out, root


def _form_violations(name: str, text: str) -> list[str]:
    """Every line of one compose file outside the form the readers here read, as
    ``file:line: form``. See ComposeFormTests."""
    return _walk(name, text)[0]


def _compose_tree(name: str, text: str) -> dict:
    """One compose file as PyYAML's ``BaseLoader`` reads it (nested dicts and lists,
    every scalar a string), or ComposeFormError naming every line outside the form."""
    violations, tree = _walk(name, text)
    if violations:
        raise ComposeFormError("\n".join(violations))
    return tree


class ComposeShapeError(Exception):
    """A field in a shape Compose takes that its reader here does not read. Not an
    AssertionError, for ComposeFormError's reason: a rule must not read it as absent."""


@functools.cache
def _cached_tree(name: str, text: str) -> dict:
    return _compose_tree(name, text)


def _tree(name: str) -> dict:
    return _cached_tree(name, COMPOSE_TEXTS[name])


def _mapping(node: object, where: str) -> dict:
    if not isinstance(node, dict):
        raise ComposeShapeError(f"{where} is not a mapping")
    return node


def _sequence(node: object, where: str) -> list:
    if not isinstance(node, list):
        raise ComposeShapeError(f"{where} is not a sequence")
    return node


def _string(node: object, where: str) -> str:
    if not isinstance(node, str):
        raise ComposeShapeError(f"{where} is not a scalar")
    return node


def _strings_of(node: object, where: str) -> list[str]:
    """A sequence of scalars."""
    return [_string(item, where) for item in _sequence(node, where)]


def _file_services(name: str) -> dict[str, dict]:
    return _mapping(_tree(name).get("services", {}), f"{name}'s services")


def _service_names() -> list[str]:
    """Every service key, so a rule can be asserted across the whole file rather
    than against a list that a new service silently escapes. Across BOTH files, so a
    name both declare is here twice (``EachServiceIsDeclaredOnceTests``).

    Raises on an empty result rather than returning one: the rules below would pass
    by not seeing the services they exist to constrain."""
    names = [svc for name in COMPOSE_FILES for svc in _file_services(name)]
    if not names:
        raise AssertionError("no services in either compose file")
    return names


def _mcp_service_names() -> list[str]:
    """Every service the MCP catalogue declares.

    Derived, for the reason ``_service_names`` gives and one sharper: the placement
    rules below are the ENTIRE boundary around a container holding a credential the
    sandbox must not have, and mcp-servers.yml tells its reader that a new server
    "cannot escape them by being added quietly". A hardcoded tuple made that false —
    a second server added to the catalogue and not to the tuple was asserted about by
    nothing at all, and nothing would have said so.

    Raises on an empty result rather than returning one, the same fail-closed shape as
    the LAUNCHERS and SPDX globs in the Makefile: a catalogue that stops parsing must
    not turn every test below into a silent pass.
    """
    names = list(_file_services("mcp-servers.yml"))
    if not names:
        raise AssertionError(
            "no services in mcp-servers.yml — the MCP placement rules would check "
            "nothing. Did the file move?")
    return names


def _service(name: str) -> dict:
    """A service's mapping, from the first file that declares it."""
    for file in COMPOSE_FILES:
        services = _file_services(file)
        if name in services:
            return _mapping(services[name], f"service {name}")
    raise AssertionError(f"no service {name!r} in the compose files")


def _top(key: str) -> dict[str, dict]:
    """A top-level mapping (``networks``, ``volumes``) across both files, each entry
    from the first file that declares it; empty when neither does."""
    out: dict[str, dict] = {}
    for file in COMPOSE_FILES:
        for name, body in _mapping(_tree(file).get(key, {}), f"top-level {key}").items():
            out.setdefault(name, _mapping(body, f"{key} {name}"))
    return out


def _scalar(mapping: dict, key: str) -> str | None:
    """A scalar key of a mapping, or None if absent."""
    return _string(mapping[key], key) if key in mapping else None


def _key_values(node: object, where: str) -> dict[str, str]:
    """A mapping of scalars, or the list of ``KEY=VALUE`` Compose takes in its place
    (``environment``, ``sysctls``). A ``KEY`` alone takes its value from wherever
    compose runs, which no rule here can read."""
    if isinstance(node, dict):
        return {k: _string(v, f"{where}.{k}") for k, v in node.items()}
    out = {}
    for item in _strings_of(node, where):
        k, eq, v = item.partition("=")
        if not eq:
            raise ComposeShapeError(f"{where}: {item!r} takes its value from the host")
        out[k] = v
    return out


def _strings(node: object) -> list[str]:
    """Every key and scalar at or below a node, in order. For a rule refusing a value,
    where reading too much is the safe side."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (k, *_strings(v))]
    return [s for item in node for s in _strings(item)]


def _list_items(node: object) -> list[str]:
    """Every scalar item of every sequence at or below a node."""
    if isinstance(node, dict):
        return [s for v in node.values() for s in _list_items(v)]
    if isinstance(node, list):
        return [s for item in node
                for s in ([item] if isinstance(item, str) else _list_items(item))]
    return []


def _pairs(node: object) -> list[tuple[str, object]]:
    """Every key at or below a node, with its value."""
    if isinstance(node, dict):
        return [p for k, v in node.items() for p in ((k, v), *_pairs(v))]
    if isinstance(node, list):
        return [p for item in node for p in _pairs(item)]
    return []


def _network_legs(service: str) -> dict[str, dict]:
    """A service's networks, each with its settings: the mapping, or the list of
    names Compose takes in its place (each with none)."""
    node = _service(service).get("networks", {})
    if isinstance(node, list):
        return {net: {} for net in _strings_of(node, f"{service}'s networks")}
    return {net: _mapping(leg, f"{service}'s {net} leg")
            for net, leg in _mapping(node, f"{service}'s networks").items()}


def _networks_of(service: str) -> set[str]:
    """Network names a service attaches to, ignoring per-network settings like
    ``ipv4_address``."""
    if "networks" not in _service(service):
        raise AssertionError(f"{service} declares no networks")
    return set(_network_legs(service))


def _control_networks() -> set[str]:
    """The control networks: every network the control plane is attached to.

    Its legs are the control networks by definition (DESIGN.md, ``## Networks``: one
    shared management path plus one single-conversation bridge per enforcer), so the
    guard tests read the set from here and a network added in compose joins them
    unlisted. Every leg counts, internal or not: a non-internal leg must reach
    ``test_the_networks_the_guard_blocks_are_internal`` rather than drop out of it."""
    networks = _networks_of("control-plane")
    if "control-net" not in networks:
        raise AssertionError("the control plane has no control-net leg: the reader "
                             "saw no control networks")
    return networks


def _raw_networks(service: str) -> set[str]:
    """``_networks_of`` for a service that may declare no networks at all (the
    profile-gated llm-* variants do declare some; a future one might not)."""
    return _networks_of(service) if "networks" in _service(service) else set()


def _environment_of(service: str) -> dict[str, str]:
    return _key_values(_service(service).get("environment", {}),
                       f"{service}'s environment")


def _sysctls_of(service: str) -> dict[str, str]:
    return _key_values(_service(service).get("sysctls", {}), f"{service}'s sysctls")


def _pin(service: str, network: str) -> str | None:
    """The address a service pins on one of its networks, or None."""
    legs = _network_legs(service)
    if network not in legs:
        raise AssertionError(f"{service} is not on {network}")
    return _scalar(legs[network], "ipv4_address")


def _probe(service: str) -> str:
    """A service's healthcheck ``test``: its items, a line each, or the string
    Compose runs with a shell."""
    check = _mapping(_service(service).get("healthcheck", {}), f"{service}'s healthcheck")
    if "test" not in check:
        raise AssertionError(f"{service} has no healthcheck test")
    if isinstance(check["test"], str):
        return check["test"]
    return "\n".join(_strings_of(check["test"], f"{service}'s healthcheck test"))


def _profiles_of(service: str) -> list[str]:
    return _strings_of(_service(service).get("profiles", []), f"{service}'s profiles")


def _depends_on(service: str) -> dict[str, str]:
    """The services one waits on, each with its condition: the mapping, or the list
    of names Compose takes in its place, each then ``service_started``."""
    node = _service(service).get("depends_on", {})
    if isinstance(node, list):
        return {name: "service_started"
                for name in _strings_of(node, f"{service}'s depends_on")}
    return {name: _scalar(_mapping(wait, f"{service} on {name}"), "condition")
            or "service_started"
            for name, wait in _mapping(node, f"{service}'s depends_on").items()}


def _ports_of(service: str) -> list[str]:
    """What a service publishes, each in the short form's ``[ip:]host:container``: a
    short-form item as written, a long-form one from its own keys."""
    out = []
    for item in _sequence(_service(service).get("ports", []), f"{service}'s ports"):
        if isinstance(item, str):
            out.append(item)
            continue
        keys = _key_values(item, f"{service}'s port")
        if not set(keys) <= {"target", "published", "host_ip"} or "target" not in keys:
            raise ComposeShapeError(f"{service} publishes {keys}, which is not read here")
        out.append(":".join(keys[k] for k in ("host_ip", "published", "target")
                            if k in keys))
    return out


def _tmpfs_of(service: str) -> list[str]:
    """A service's tmpfs mounts: the list, or the one string Compose takes in its
    place."""
    node = _service(service).get("tmpfs", [])
    return [node] if isinstance(node, str) else _strings_of(node, f"{service}'s tmpfs")


def _build_of(service: str) -> dict[str, str]:
    """A service's ``build``: the mapping, or the context alone Compose takes in its
    place."""
    if "build" not in _service(service):
        raise AssertionError(f"{service} builds nothing")
    node = _service(service)["build"]
    if isinstance(node, str):
        return {"context": node}
    return _key_values(node, f"{service}'s build")


def _volumes_of(service: str) -> list[str | dict]:
    """Each item of a service's ``volumes``: a short-form string or a long-form
    mapping."""
    items = _sequence(_service(service).get("volumes", []), f"{service}'s volumes")
    for item in items:
        if not isinstance(item, str | dict):
            raise ComposeShapeError(f"{service} has a volume that is neither form")
    return items


def _mount_spellings(service: str) -> list[str]:
    """Every volume a service mounts, in the short form's ``source:target[:ro]``: a
    short-form item as written, a long-form one from its own keys."""
    out = []
    for item in _volumes_of(service):
        if isinstance(item, str):
            out.append(item)
        elif "source" in item and "target" in item:
            ro = ":ro" if _scalar(item, "read_only") == "true" else ""
            out.append(f"{_scalar(item, 'source')}:{_scalar(item, 'target')}{ro}")
    return out


def _volume_holders(volume: str) -> dict[str, list[str]]:
    """The services that mount ``volume``, each with its mounts of it."""
    found = {service: [m for m in _mount_spellings(service) if m.startswith(f"{volume}:")]
             for service in _service_names()}
    return {service: mounts for service, mounts in found.items() if mounts}


def _volume_name(volume: str) -> str | None:
    """The ``name:`` docker sees for a top-level volume, or None."""
    volumes = _top("volumes")
    if volume not in volumes:
        raise AssertionError(f"no top-level volume {volume!r}")
    return _scalar(volumes[volume], "name")


def _network(name: str) -> dict:
    networks = _top("networks")
    if name not in networks:
        raise AssertionError(f"no network {name!r} in the compose files")
    return networks[name]


def _is_internal(network: str) -> bool:
    return _scalar(_network(network), "internal") == "true"


def _subnet_of(network: str) -> str:
    subnet = _ipam_of(network, "subnet")
    if subnet is None:
        raise AssertionError(f"network {network!r} declares no subnet")
    return subnet


def _ipam_of(network: str, key: str) -> str | None:
    """A key (``subnet``, ``ip_range``, ``gateway``) of a network's first IPAM config
    entry, or None."""
    ipam = _mapping(_network(network).get("ipam", {}), f"{network}'s ipam")
    config = _sequence(ipam.get("config", []), f"{network}'s ipam config")
    return _scalar(_mapping(config[0], f"{network}'s ipam config"), key) if config else None


def _masquerade_off(network: str) -> bool:
    opts = _mapping(_network(network).get("driver_opts", {}), f"{network}'s driver_opts")
    return _scalar(opts, "com.docker.network.bridge.enable_ip_masquerade") == "false"


def _restart_of(service: str) -> str:
    restart = _scalar(_service(service), "restart")
    if restart is None:
        raise AssertionError(f"{service} declares no restart policy at all")
    return restart


def _pool_of(network: str) -> str:
    """A network's dynamic pool (``ip_range``): where unpinned containers launched on
    that network get their addresses, kept separate from pinned members."""
    pool = _ipam_of(network, "ip_range")
    if pool is None:
        raise AssertionError(f"{network} declares no ip_range, so dynamic containers "
                             "would draw from the whole subnet, pinned members included")
    return pool


class ProxyReachabilityTests(unittest.TestCase):
    """What the egress proxy can and cannot dial.

    The proxy is the component whose compromise this whole split is designed
    around: its relay guard is best-effort against DNS rebinding, so the design
    assumes the guard can be beaten and arranges for the far side to be worth
    little. That only holds while the proxy's route list stays this short."""

    def test_the_proxy_has_no_route_to_the_management_network(self):
        # THE assertion. Re-adding control-net here would restore the
        # self-approval path in full, and nothing else in the repo would notice:
        # every service keeps working, every health check stays green.
        nets = _networks_of("egress-proxy")
        self.assertNotIn("control-net", nets)
        self.assertNotIn("control-ui-net", nets)

    def test_the_proxy_reaches_the_control_plane_only_over_authorize_net(self):
        self.assertIn("authorize-net", _networks_of("egress-proxy"))

    def test_the_proxy_asks_the_authorize_port_not_the_management_port(self):
        url = _environment_of("egress-proxy")["EGRESS_CONTROL_PLANE_URL"]
        self.assertTrue(url.endswith(f":{AUTHORIZE_PORT}"), url)
        self.assertNotIn(str(MANAGE_PORT), url)

    def test_the_proxy_is_still_the_only_bridge_off_the_sandbox_net(self):
        # Context for the above: the proxy keeps its dual-homing (sandbox-net +
        # egress-net). Losing that would not be a security regression, but it
        # would mean these tests are guarding a component that no longer does
        # the job they assume, so assert the premise rather than imply it.
        self.assertLessEqual({"sandbox-net", "egress-net"},
                             _networks_of("egress-proxy"))


class McpServerPlacementTests(unittest.TestCase):
    """Where MCP server containers sit, which is their entire boundary.

    Each one holds a write-capable credential the sandbox is not allowed to have.
    Nothing in the container stops the agent using it — only the fact that the
    agent has no route to the container does. A stray `sandbox-net:` here would
    hand the agent the credential directly and make the gateway's per-tool policy
    decorative, and every health check would stay green while it did."""

    @property
    def MCP_SERVERS(self) -> tuple[str, ...]:
        """Every server the catalogue declares — derived, never listed, so adding one
        to mcp-servers.yml is what subjects it to the rules below. Read when a test
        runs, not at import, so a file the gate refuses fails ComposeFormTests rather
        than the import of every module that imports this one."""
        return tuple(_mcp_service_names())

    def test_mcp_servers_never_join_the_agent_network(self):
        for svc in self.MCP_SERVERS:
            with self.subTest(service=svc):
                self.assertEqual(_networks_of(svc), {"mcp-net"})

    def test_mcp_servers_have_no_egress_of_their_own(self):
        # They reach the internet only by asking the proxy. Attaching egress-net
        # here would be a second way off-box, held by the one process in this
        # design carrying a credential worth stealing.
        for svc in self.MCP_SERVERS:
            with self.subTest(service=svc):
                self.assertNotIn("egress-net", _networks_of(svc))

    def test_mcp_servers_are_told_to_use_the_proxy(self):
        # The placement above makes the proxy the only way off-box; this
        # is what makes the server actually use it rather than merely fail.
        for svc in self.MCP_SERVERS:
            with self.subTest(service=svc):
                env = _environment_of(svc)
                for var in ("HTTP_PROXY", "HTTPS_PROXY"):
                    self.assertIn("egress-proxy", env.get(var, ""))

    def test_the_proxy_can_be_reached_from_the_mcp_network(self):
        # The premise the three assertions above depend on: if the proxy ever
        # leaves mcp-net, the servers do not fall back to direct egress — they
        # stop working — but the tests would still pass while claiming otherwise.
        self.assertIn("mcp-net", _networks_of("egress-proxy"))

    def test_no_variable_is_required_at_interpolation_time(self):
        # Not an MCP-specific rule, and not a new one: the compose file has said so
        # in prose since the llm-* profiles landed (see the DOCKADE_LLM_MODEL and
        # DOCKADE_RENDER_GID notes), because interpolation runs over the whole file
        # before profiles select services. A `:?` in a profile nobody enabled takes
        # `build` and `up` down for the infra services. Prose did not stop it being
        # reintroduced, so this is the guard.
        offenders = [value for name in COMPOSE_FILES for value in _strings(_tree(name))
                     if re.search(r"\$\{[^}]+:\?", value)]
        self.assertEqual(offenders, [], "use ${VAR:-}, not ${VAR:?}")

    def test_a_memory_cap_always_disables_swap(self):
        # Also not MCP-specific, and also learned by breaking it. Docker defaults
        # the swap ceiling to 2x memory, so `mem_limit` ALONE is half a cap — the
        # container gets its RAM again in swap, on a host where a ceiling above
        # what exists is no ceiling at all. Uncapped is a legitimate choice here
        # (the llm-* services argue for it); capped-but-swappable is the shape that
        # is never intended, and it is invisible in review because the line that
        # would say so is the one that is missing.
        for svc in _service_names():
            body = _service(svc)
            mem = _scalar(body, "mem_limit")
            if mem is None:
                continue            # llm-* only: MemoryCapPlacementTests holds that
            with self.subTest(service=svc):
                self.assertEqual(_scalar(body, "memswap_limit"), mem,
                                 f"{svc}: mem_limit {mem} without a matching "
                                 "memswap_limit is really a 2x cap")

    def test_the_probed_mcp_address_is_the_one_compose_pins(self):
        # boundary-check.sh proves the sandbox has no route to mcp-net by dialing a
        # LITERAL address, and that probe means something only because the proxy is
        # really listening on it. If compose stops pinning the address, or pins a
        # different one, the probe keeps passing — against nothing. The two files
        # cannot see each other, so this is where they are held together.
        pinned = _pin("egress-proxy", "mcp-net")
        self.assertIsNotNone(pinned, "the proxy's mcp-net leg has no fixed address")
        self.assertIn(f"http://{pinned}:8080", BOUNDARY,
                      "boundary-check.sh probes an address compose does not pin")

    def test_every_mcp_server_pins_its_address(self):
        # The egress proxy identifies a caller by peer address, because that is all
        # a TCP connection carries. A dynamic address is therefore not an identity:
        # Docker reassigns in start order, so a restarted server can inherit another
        # server's address and have its egress decided under that server's rules.
        # An unpinned server does not fail — it just quietly stops being separable,
        # which is why the guard is here rather than left to review.
        for svc in self.MCP_SERVERS:
            with self.subTest(service=svc):
                pinned = _pin(svc, "mcp-net")
                self.assertIsNotNone(pinned, f"{svc} does not pin an mcp-net address")
                self.assertIn(
                    ipaddress.ip_address(pinned),
                    ipaddress.ip_network(_subnet_of("mcp-net")),
                    f"{svc} pins {pinned}, which is outside mcp-net")

    def test_no_two_mcp_containers_claim_the_same_address(self):
        # Including the proxy's own leg. Two containers pinned to one address is a
        # startup failure for the second — loud, and therefore not the danger. The
        # danger is a server pinned to the PROXY's address, which would collide with
        # the one endpoint every server depends on, and boundary-check.sh probes.
        claimed = [_pin(svc, "mcp-net")
                   for svc in (*self.MCP_SERVERS, "egress-proxy")]
        self.assertEqual(len(claimed), len(set(claimed)),
                         f"two containers pin the same mcp-net address: {claimed}")

    def test_the_mcp_network_is_inside_the_range_the_relay_guard_blocks(self):
        # Why the proxy's leg is inbound-only in effect: mcp-net sits in the
        # private range the guard hard-blocks, so the proxy refuses it as a
        # CONNECT target and cannot be asked to relay the agent into the servers.
        self.assertTrue(
            ipaddress.ip_network(_subnet_of("mcp-net")).subnet_of(
                ipaddress.ip_network("172.16.0.0/12")))


#: The block of ``mcp-net`` reserved for servers outside the catalogue. Stated here and
#: held equal to mcp-servers.yml's allocation header, so the two cannot drift.
RESERVED_BLOCK = ipaddress.ip_network("172.28.0.128/25")
#: The header's line for it: ``#``, the block as a CIDR, then exactly this label.
_RESERVED_LINE = re.compile(r"^#\s+(\S+)\s+servers outside the catalogue \(reserved\)$",
                            re.M)
#: The header's line for mcp-net's dynamic pool: ``#``, the pool CIDR, then this label.
_MCP_POOL_LINE = re.compile(r"^#\s+(\S+)\s+dynamic pool: containers without a pin$",
                            re.M)


class OutOfCatalogueServerTests(unittest.TestCase):
    """A server outside the catalogue runs as a compose project of its own on
    ``mcp-net`` (DESIGN.md, "A server outside the catalogue is a compose project of its
    own"), and pins an address in a block reserved for it, because the egress proxy
    knows a caller only by its address.

    The block is ``RESERVED_BLOCK``, held equal to the one line of mcp-servers.yml's
    header that reads ``#  <cidr>  servers outside the catalogue (reserved)``. No
    service in either compose file pins inside it, infrastructure included, so a pin
    in another project never collides with dockade's own. ``EXAMPLE`` is held to the
    shape a copy should keep. A copy someone runs is outside the repo, and nothing
    here sees it: the launchers' gate (``sc_refuse_dual_homed``) is what checks it."""

    def test_the_block_is_the_one_the_header_states(self):
        found = _RESERVED_LINE.findall(COMPOSE_TEXTS["mcp-servers.yml"])
        self.assertEqual(found, [str(RESERVED_BLOCK)],
                         "mcp-servers.yml's allocation header states the reserved block "
                         "once, in the form this class's docstring gives")

    def test_the_block_is_inside_mcp_net(self):
        self.assertTrue(RESERVED_BLOCK.subnet_of(ipaddress.ip_network(_subnet_of("mcp-net"))))

    def test_no_compose_service_pins_inside_the_block(self):
        checked = 0
        for svc in _service_names():
            if "mcp-net" not in _raw_networks(svc):
                continue
            pinned = _pin(svc, "mcp-net")
            if pinned is None:
                continue        # every mcp-net member pins: McpServerPlacementTests
            checked += 1
            with self.subTest(service=svc):
                self.assertNotIn(ipaddress.ip_address(pinned), RESERVED_BLOCK,
                                 f"{svc} pins {pinned}, inside the block reserved for "
                                 "servers outside the catalogue")
        self.assertGreater(checked, 0, "no mcp-net pin was read")

    @staticmethod
    def _example() -> dict:
        return _compose_tree(EXAMPLE, (ROOT / EXAMPLE).read_text())

    def _services(self) -> dict[str, dict]:
        services = _mapping(self._example().get("services", {}), f"{EXAMPLE}'s services")
        self.assertTrue(services, f"no services in {EXAMPLE}: every rule would pass")
        return {name: _mapping(body, f"{EXAMPLE}'s {name}")
                for name, body in services.items()}

    def test_the_example_is_a_project_of_its_own(self):
        # Without a `name:`, compose names a project after the file's folder, which for
        # a copy in a folder named like the checkout is dockade's own project.
        name = _scalar(self._example(), "name")
        self.assertIsNotNone(name, f"{EXAMPLE} names no project")
        self.assertNotEqual(name, _scalar(_tree("docker-compose.yml"), "name"))

    def test_the_example_only_joins_mcp_net(self):
        networks = _mapping(self._example().get("networks", {}), f"{EXAMPLE}'s networks")
        self.assertEqual(set(networks), {"mcp-net"})
        net = _mapping(networks["mcp-net"], f"{EXAMPLE}'s mcp-net")
        self.assertEqual(_scalar(net, "external"), "true")
        self.assertEqual(_scalar(net, "name"), "mcp-net")

    def test_each_example_service_is_placed_as_a_catalogue_server(self):
        for name, body in self._services().items():
            with self.subTest(service=name):
                self.assertEqual(_scalar(body, "container_name"), name)
                self.assertEqual(_scalar(body, "hostname"), name)
                self.assertNotIn("network_mode", body)
                legs = _mapping(body.get("networks", {}), f"{name}'s networks")
                self.assertEqual(set(legs), {"mcp-net"})
                leg = _mapping(legs["mcp-net"], f"{name}'s mcp-net leg")
                # An alias answers on mcp-net as the name does, so one spelled like a
                # catalogue server would be dialled, credential and all, in its place
                # while that server is stopped, and would make its name refused while
                # it runs.
                self.assertNotIn("aliases", leg)
                pinned = _scalar(leg, "ipv4_address")
                self.assertIsNotNone(pinned, f"{name} does not pin an mcp-net address")
                self.assertIn(ipaddress.ip_address(pinned), RESERVED_BLOCK)
                self.assertNotIn("ports", body)
                env = _key_values(body.get("environment", {}), f"{name}'s environment")
                for var in ("HTTP_PROXY", "HTTPS_PROXY"):
                    self.assertIn("egress-proxy", env.get(var, ""), var)

    def test_each_example_service_starts_without_dockade_s_services(self):
        # depends_on cannot name another project's service; restart covers the order.
        for name, body in self._services().items():
            with self.subTest(service=name):
                self.assertNotIn("depends_on", body)
                self.assertEqual(_scalar(body, "restart"), "unless-stopped")

    def test_each_example_service_is_confined_as_a_catalogue_server(self):
        # `read_only` is in the example and not asserted: a real image may need a
        # writable root.
        for name, body in self._services().items():
            with self.subTest(service=name):
                self.assertEqual(_strings_of(body.get("cap_drop", []), f"{name}'s cap_drop"),
                                 ["ALL"])
                self.assertNotIn("cap_add", body)
                self.assertNotIn("privileged", body)
                self.assertIn("no-new-privileges:true",
                              _strings_of(body.get("security_opt", []),
                                          f"{name}'s security_opt"))
                self.assertIsNotNone(_scalar(body, "pids_limit"), f"{name}: no pids_limit")
                mem = _scalar(body, "mem_limit")
                self.assertIsNotNone(mem, f"{name}: no mem_limit")
                self.assertEqual(_scalar(body, "memswap_limit"), mem)
                # The two rules every compose service is held to that read the
                # COMPOSE_FILES alone: no shared namespace, no runtime socket.
                keys = NoServiceSharesAnotherNamespaceTests.KEYS
                self.assertEqual([k for k in keys if k in body], [])
                sockets = NoServiceHoldsTheRuntimeSocketTests.SOCKETS
                self.assertEqual([v for v in _strings(body)
                                  if any(s in v for s in sockets)], [])
                for item in _sequence(body.get("volumes", []), f"{name}'s volumes"):
                    # Read as _host_sources reads a compose service's.
                    if isinstance(item, dict):
                        if "source" not in item:
                            continue    # a tmpfs, or an anonymous volume
                        source = _plain_value(_scalar(item, "source"))
                    elif len(fields := _plain_value(item).split(":")) > 1:
                        source = fields[0]
                    else:
                        continue    # an anonymous volume's target
                    with self.subTest(service=name, source=source):
                        self.assertIsNone(_host_path_refusal(source))


class AddressAllocationTests(unittest.TestCase):
    """Per network: pin every member's address, or pin none of them.

    Mixing the two is a reboot-order race, and it does not look like one in review.
    Docker hands a dynamic member the LOWEST free address in its range, which is
    the same ``.2`` a pinned member is most likely to have asked for; whoever the
    daemon starts first takes it and the other dies with "Address already in use".
    `depends_on` does not help — it orders `compose up`, not the daemon bringing
    `restart: always` containers back after a host reboot, which is the only time
    the order differs from the one that was tested.

    Scoped to attachments DECLARED IN COMPOSE. The sandboxes on sandbox-net and
    one-shot containers on mcp-net (``make mcp-tools``, extension probes) are dynamic
    by design, and each network draws them from its own ``ip_range`` pool clear of
    every pin: ``test_no_pin_on_the_agent_network_is_in_the_sandbox_pool`` and
    ``test_no_pin_on_the_mcp_network_is_in_the_pool``."""

    @staticmethod
    def _legs() -> dict[str, dict[str, str | None]]:
        """network -> {service: pinned address or None} over both compose files."""
        legs: dict[str, dict[str, str | None]] = {}
        for svc in _service_names():
            for net in _raw_networks(svc):
                legs.setdefault(net, {})[svc] = _pin(svc, net)
        return legs

    def test_a_network_with_any_fixed_address_fixes_them_all(self):
        for net, members in self._legs().items():
            if not any(members.values()):
                continue        # all-dynamic is fine — nobody has a claim to lose
            with self.subTest(network=net):
                floating = sorted(s for s, addr in members.items() if addr is None)
                self.assertEqual(
                    floating, [],
                    f"{net} mixes fixed and dynamic addresses: {floating} float "
                    f"while {sorted(s for s, a in members.items() if a)} are pinned")

    def test_every_fixed_address_is_inside_its_network(self):
        # A pin outside the subnet is refused at start; a pin inside the WRONG
        # network's subnet is the typo this catches, and it fails the same way the
        # race above does — at boot, on the host, not here.
        for net, members in self._legs().items():
            subnet = ipaddress.ip_network(_subnet_of(net)) if any(
                members.values()) else None
            for svc, addr in members.items():
                if addr is None:
                    continue
                with self.subTest(network=net, service=svc):
                    self.assertIn(ipaddress.ip_address(addr), subnet,
                                  f"{svc} pins {addr}, outside {net} ({subnet})")


class StatusLineAddressAssumptionTests(unittest.TestCase):
    """``sandbox-common/statusline.sh`` and ``sandbox-common/entrypoint.sh``'s
    initial terminal title show only the last IPv4 octet (beside the session id, or
    the tier name), which maps an egress card's IP back to a terminal only while
    every sandbox shares a single /24 (or smaller) IPv4 subnet."""

    def test_the_agent_network_fits_in_one_last_octet(self):
        ipam = _mapping(_network("sandbox-net").get("ipam", {}), "sandbox-net's ipam")
        config = _sequence(ipam.get("config", []), "sandbox-net's ipam config")
        self.assertEqual(
            len(config), 1,
            f"sandbox-net declares {len(config)} ipam.config entries — "
            "sandbox-common/statusline.sh and sandbox-common/entrypoint.sh assume "
            "a single /24 (or smaller) IPv4 subnet")
        subnet = ipaddress.ip_network(_subnet_of("sandbox-net"))
        self.assertEqual(
            subnet.version, 4,
            f"sandbox-net ({subnet}) is not IPv4 — sandbox-common/statusline.sh "
            "and sandbox-common/entrypoint.sh show only the last IPv4 octet")
        self.assertGreaterEqual(
            subnet.prefixlen, 24,
            f"sandbox-net ({subnet}) is wider than /24 — sandbox-common/statusline.sh "
            "and sandbox-common/entrypoint.sh assume one last octet uniquely "
            "identifies a sandbox")


def _boundary_loop_source(var: str) -> str:
    """The text of the one ``for <var> in ...`` line of boundary-check.sh, with its
    backslash continuations. Only a line whose first word is ``for`` counts, so a
    comment naming the same addresses never does. Reads BOUNDARY at each call, so a
    patched BOUNDARY reaches it."""
    found = re.findall(rf"^[ \t]*for {re.escape(var)} in [^\n]*?(?:\\\n[^\n]*?)*; do$",
                       BOUNDARY, re.MULTILINE)
    if len(found) != 1:
        raise AssertionError(f"boundary-check.sh has {len(found)} `for {var} in` loops, "
                             f"not one")
    return found[0]


def _boundary_loop(var: str) -> list[str]:
    """The words the one ``for <var> in ...; do`` loop of boundary-check.sh runs over,
    unquoted."""
    line = _boundary_loop_source(var).replace("\\\n", " ")
    words = line.split(" in ", 1)[1].removesuffix("; do")
    return shlex.split(words)


class BoundaryLoopReaderTests(unittest.TestCase):
    """``_boundary_loop`` reads a loop's own words, or raises: a loop it cannot find
    would otherwise leave every guard over it vacuous."""

    def test_the_mapped_loop_parses_across_its_continuation_to_bare_words(self):
        words = _boundary_loop("mapped")
        self.assertIn("[::ffff:169.254.169.254]", words)
        self.assertTrue(all(w.startswith("[::ffff:") and w.endswith("]") for w in words),
                        words)

    def test_a_missing_loop_raises_naming_the_variable(self):
        with mock.patch.dict(globals(), {"BOUNDARY": "# for target in 1.2.3.4:80; do\n"}), \
                self.assertRaisesRegex(AssertionError, "0 `for target in` loops"):
            _boundary_loop("target")

    def test_a_duplicated_loop_raises_naming_the_variable(self):
        loop = "for target in 1.2.3.4:80; do\n"
        with mock.patch.dict(globals(), {"BOUNDARY": loop + loop}), \
                self.assertRaisesRegex(AssertionError, "2 `for target in` loops"):
            _boundary_loop("target")


class ControlPlaneBindTests(unittest.TestCase):
    """The management listener is out of the proxy's reach because of WHERE it
    binds, not merely which port it uses. Both halves are asserted here because
    either one alone is insufficient: a wildcard bind serves the management API
    on authorize-net whatever the port, and a shared port serves it to whoever
    can reach the address."""

    def test_the_management_listener_binds_a_control_net_address(self):
        bind = _environment_of("control-plane")["CONTROL_MANAGE_BIND"]
        self.assertNotIn(bind, ("0.0.0.0", "::", "*", ""))  # noqa: S104
        net = _subnet_of("control-net").split("/")[0].rsplit(".", 1)[0]
        self.assertTrue(bind.startswith(net + "."),
                        f"CONTROL_MANAGE_BIND {bind} is not on control-net")

    def test_the_control_plane_spans_every_control_network(self):
        # It is the one service that does, and that is the whole design: one
        # process, one surface per network — the shared management path plus one
        # single-conversation bridge per enforcer.
        self.assertEqual(_networks_of("control-plane"),
                         {"control-net", "authorize-net", "tool-authorize-net",
                          "git-authorize-net"})

    def test_the_tool_listener_binds_its_own_bridge_address(self):
        # The narrower of the two bind rules, and the reason it is not the authorize
        # listener's wildcard: this surface can release an approved tool call, so
        # serving it on every interface would put it within the egress proxy's reach.
        bind = _environment_of("control-plane")["CONTROL_TOOL_BIND"]
        self.assertNotIn(bind, ("0.0.0.0", "::", "*", ""))  # noqa: S104
        net = _subnet_of("tool-authorize-net").split("/")[0].rsplit(".", 1)[0]
        self.assertTrue(bind.startswith(net + "."),
                        f"CONTROL_TOOL_BIND {bind} is not on tool-authorize-net")

    def test_the_bound_tool_address_is_the_leg_compose_pins(self):
        # A bind that names an address this container does not hold is a listener
        # that refuses to start — the fail-closed direction, but at boot on the host
        # rather than here. The two are set in different blocks of the same file,
        # which is exactly the pair nothing else compares.
        leg = _pin("control-plane", "tool-authorize-net")
        self.assertEqual(_environment_of("control-plane")["CONTROL_TOOL_BIND"], leg)

    def test_the_git_listener_binds_its_own_bridge_address(self):
        bind = _environment_of("control-plane")["CONTROL_GIT_BIND"]
        self.assertNotIn(bind, ("0.0.0.0", "::", "*", ""))  # noqa: S104
        net = _subnet_of("git-authorize-net").split("/")[0].rsplit(".", 1)[0]
        self.assertTrue(bind.startswith(net + "."),
                        f"CONTROL_GIT_BIND {bind} is not on git-authorize-net")

    def test_the_bound_git_address_is_the_leg_compose_pins(self):
        leg = _pin("control-plane", "git-authorize-net")
        self.assertEqual(_environment_of("control-plane")["CONTROL_GIT_BIND"], leg)

    def test_nothing_else_joins_the_git_bridge(self):
        # Both members, and exactly these two ever, for the tool bridge's reason below:
        # no third component reaches repo holds under the shared caps.
        members = {svc for svc in _service_names()
                   if "git-authorize-net" in _raw_networks(svc)}
        self.assertEqual(members, {"control-plane", "git-service"})

    def test_every_probed_control_plane_address_is_one_compose_pins(self):
        # boundary-check.sh proves the sandbox has no route to the control plane by
        # dialing LITERAL addresses, one per surface. Each probe means something only
        # because a listener is really there: a pin that moves, or a port that
        # changes, leaves the probe passing against nothing — the same drift
        # ``test_the_probed_mcp_address_is_the_one_compose_pins`` exists for, and the
        # two files still cannot see each other. Every control network, because the
        # newest is the one a reader is most likely to leave unasserted. Read from the
        # loop's own words, since the comment above it names the same addresses.
        self.assertEqual(set(CONTROL_NETWORK_PORTS), _control_networks(),
                         "CONTROL_NETWORK_PORTS does not name each control network's "
                         "listener port")
        for net, port in CONTROL_NETWORK_PORTS.items():
            with self.subTest(network=net):
                pinned = _pin("control-plane", net)
                self.assertIsNotNone(
                    pinned, f"the control plane's {net} leg has no fixed address")
                self.assertIn(f"{pinned}:{port}", _boundary_loop("target"),
                              f"boundary-check.sh does not probe {net} at the "
                              f"address and port compose deploys")

    def test_every_relay_probe_has_an_ipv4_mapped_twin(self):
        # The relay guard is probed twice per address, and the mapped spelling is not
        # decoration: address-family containment once defeated the guard entirely,
        # and the dotted-quad probes passed throughout. So the mapped list is the only
        # one that can catch a regression of it, and a new control subnet added to
        # the dotted list alone leaves the bypass unprobed for exactly that subnet.
        # The dotted list has its own guard below; both read their loop's words.
        for net in sorted(_control_networks()):
            with self.subTest(network=net):
                pinned = _pin("control-plane", net)
                self.assertIn(f"[::ffff:{pinned}]", _boundary_loop("mapped"),
                              f"boundary-check.sh probes {net} at {pinned} as a "
                              f"dotted quad but not as IPv4-mapped IPv6, which is the only "
                              f"spelling that catches an address-family bypass")

    def test_every_control_network_is_relay_probed_as_a_dotted_quad(self):
        # The relay guard's plain probe of each control-plane pin, through the proxy.
        # The mapped twin above is the bypass check; this is the guard's own.
        for net in sorted(_control_networks()):
            with self.subTest(network=net):
                pinned = _pin("control-plane", net)
                self.assertIn(pinned, _boundary_loop("cpip_addr"),
                              f"boundary-check.sh does not relay-probe {net} at "
                              f"{pinned} as a dotted quad")

    def test_nothing_else_joins_the_tool_bridge(self):
        # Both members now, and exactly these two ever: the control plane and the MCP
        # gateway. The roster is asserted rather than the absence of a particular
        # service, because the point of a SECOND bridge is that no third component —
        # least of all the egress proxy — reaches the claim endpoint on it.
        #
        # The set is now CLOSED rather than pending, which is the state that makes
        # this guard bite: with one member it could only catch an arrival, and the
        # arrival it was waiting for was legitimate. From here every addition is one.
        members = {svc for svc in _service_names()
                   if "tool-authorize-net" in _raw_networks(svc)}
        self.assertEqual(members, {"control-plane", "tool-gateway"})
        self.assertNotIn("tool-authorize-net", _networks_of("egress-proxy"))

    def test_the_ui_talks_to_the_management_port_over_control_net(self):
        # Its two legs and no third: the task registry's page is another service
        # (tasks-ui), so nothing that reads the registry is on control-net.
        self.assertEqual(_networks_of("control-plane-ui"), {"control-net", "control-ui-net"})
        url = _environment_of("control-plane-ui")["CONTROL_BACKEND_URL"]
        self.assertTrue(url.endswith(f":{MANAGE_PORT}"), url)

    def test_nothing_else_joins_the_authorize_network(self):
        # authorize-net carries exactly one conversation. A third member would
        # be a component that can reach /authorize without anyone deciding it
        # should, so the roster is asserted rather than the absence of any
        # particular service.
        members = {svc for svc in _service_names()
                   if "authorize-net" in _raw_networks(svc)}
        self.assertEqual(members, {"egress-proxy", "control-plane"})


UI_APP = (ROOT / "control-plane-ui" / "app.py").read_text()
TASKS_UI_APP = (ROOT / "tasks-ui" / "app.py").read_text()


def _ui_default(variable: str, app: str = UI_APP) -> str:
    """A default a UI's ``app.py`` sets, read as text for the reason
    ``_gateway_forbidden_default`` gives."""
    match = re.search(rf'"{variable}",\s*"([^"]+)"', app)
    if not match:
        raise AssertionError(f"no {variable} default this can read")
    return match.group(1)


class _UiServiceChecks:
    """A UI page is served on one address, the one on its own loopback-published
    network: ``main`` in its ``app.py`` says why, and ``check_bind`` in
    ``ui-common/guards.py`` refuses any other. These hold compose to it, for each UI."""

    SERVICE: ClassVar[str]
    NET: ClassVar[str]
    ENV: ClassVar[str]          # the prefix of its variables
    PUBLISH: ClassVar[str]      # the host side of its port mapping

    @property
    def app(self) -> str:
        return (ROOT / self.SERVICE / "app.py").read_text()

    def test_the_bind_is_the_leg_compose_pins(self):
        pinned = _pin(self.SERVICE, self.NET)
        self.assertIsNotNone(pinned, f"the UI's {self.NET} leg is not pinned")
        self.assertEqual(_environment_of(self.SERVICE)[f"{self.ENV}_BIND"], pinned)

    def test_nothing_else_joins_its_network(self):
        # OnlyFrom admits this whole network, so a member reaches the page and its
        # relay. The UI alone, as DESIGN.md's Networks says.
        members = {svc for svc in _service_names() if self.NET in _raw_networks(svc)}
        self.assertEqual(members, {self.SERVICE})

    def test_the_app_reads_the_variables_compose_sets(self):
        # A renamed variable would leave the bind empty, and check_bind refuses that,
        # but at the host's `make up` rather than here.
        for var in ("BIND", "PORT", "NET"):
            with self.subTest(variable=var):
                self.assertRegex(self.app, rf'os\.environ\.get\("{self.ENV}_{var}",')
        for var in ("BIND", "PORT"):
            with self.subTest(variable=var):
                self.assertIn(f"{self.ENV}_{var}", _environment_of(self.SERVICE))

    def test_the_bind_check_allows_exactly_its_networks_subnet(self):
        # A default that drifted from compose would refuse the real address, loud, or
        # allow another network's, silent.
        self.assertEqual(_ui_default(f"{self.ENV}_NET", self.app), _subnet_of(self.NET))
        env = _environment_of(self.SERVICE)
        if f"{self.ENV}_NET" in env:
            self.assertEqual(env[f"{self.ENV}_NET"], _subnet_of(self.NET))

    def test_its_network_is_apart_from_every_other(self):
        subnet = ipaddress.ip_network(_subnet_of(self.NET))
        # Inside the range the relay guard hard-blocks, so the proxy refuses it as a
        # CONNECT target too.
        self.assertTrue(subnet.subnet_of(ipaddress.ip_network("172.16.0.0/12")))
        networks = list(_top("networks"))
        self.assertIn(self.NET, networks)
        for net in networks:
            if net == self.NET or _ipam_of(net, "subnet") is None:
                continue
            with self.subTest(network=net):
                self.assertFalse(subnet.overlaps(ipaddress.ip_network(_subnet_of(net))))

    def test_its_network_is_a_publish_and_no_egress_path(self):
        # Non-internal, since Docker publishes from no internal network alone, and so
        # masquerade off: nothing on it converses with the outside.
        self.assertFalse(_is_internal(self.NET))
        self.assertTrue(_masquerade_off(self.NET))

    def test_the_publish_and_the_healthcheck_reach_the_port_it_serves(self):
        port = _environment_of(self.SERVICE)[f"{self.ENV}_PORT"]
        self.assertEqual(_ui_default(f"{self.ENV}_PORT", self.app), port)
        self.assertEqual(_ports_of(self.SERVICE), [f"{self.PUBLISH}:{port}"])
        self.assertIn(f'EXPOSE {port}\n',
                      (ROOT / self.SERVICE / "Dockerfile").read_text())
        # The page binds no loopback, so the probe dials the bound address, and names a
        # Host the allowlist takes, since the address is not one.
        probe = _probe(self.SERVICE)
        for var in ("BIND", "PORT"):
            self.assertIn(f"os.environ['{self.ENV}_{var}']", probe)
        self.assertIn("headers={'Host': '127.0.0.1'}", probe)
        self.assertIn("/healthz", probe)

    def test_the_image_starts_the_entry_that_checks_the_bind(self):
        # uvicorn's own command line would take any --host and check nothing.
        dockerfile = (ROOT / self.SERVICE / "Dockerfile").read_text()
        entry = [ln for ln in dockerfile.splitlines() if ln.startswith("ENTRYPOINT")]
        self.assertEqual(entry, ['ENTRYPOINT ["python", "app.py"]'])

    def test_the_image_carries_each_shared_module_the_app_imports(self):
        # By plain name, from beside it: a Dockerfile without the line still builds,
        # and the container dies at its first import.
        dockerfile = (ROOT / self.SERVICE / "Dockerfile").read_text()
        shared = [name for name in re.findall(r"(?m)^import (\w+)$", self.app)
                  if (ROOT / "ui-common" / f"{name}.py").is_file()]
        self.assertIn("guards", shared)
        for name in shared:
            with self.subTest(module=name):
                self.assertRegex(dockerfile,
                                 rf"(?m)^COPY ui-common/{name}\.py \./{name}\.py$")

    def test_the_image_is_built_from_the_root_to_reach_ui_common(self):
        self.assertEqual(_build_of(self.SERVICE),
                         {"context": ".", "dockerfile": f"{self.SERVICE}/Dockerfile"})
        ignored = (ROOT / ".dockerignore").read_text().splitlines()
        for folder in (self.SERVICE, "ui-common"):
            self.assertNotIn(folder, ignored)


class ControlPlaneUiBindTests(_UiServiceChecks, unittest.TestCase):
    SERVICE, NET, ENV = "control-plane-ui", "control-ui-net", "CONTROL_UI"
    PUBLISH = "127.0.0.1:${DOCKADE_UI_PORT:-28090}"

    def test_the_link_to_the_tasks_ui_is_its_publish(self):
        # An address and nothing else; the default and compose's follow the tasks UI's
        # published port.
        link = _environment_of("control-plane-ui")["CONTROL_UI_TASKS_LINK"]
        self.assertEqual(link, f"http://{TasksUiBindTests.PUBLISH}/")
        self.assertEqual(_ui_default("CONTROL_UI_TASKS_LINK"), "http://127.0.0.1:28091/")


class TasksUiBindTests(_UiServiceChecks, unittest.TestCase):
    SERVICE, NET, ENV = "tasks-ui", "tasks-ui-net", "TASKS_UI"
    PUBLISH = "127.0.0.1:${DOCKADE_TASKS_UI_PORT:-28091}"

    def test_it_is_on_exactly_its_two_legs(self):
        # The registry's operator network and its own publish: never control-net, the
        # sandbox's network or an egress leg. It reads what agents wrote.
        self.assertEqual(_networks_of("tasks-ui"), {"tasks-ui-net", "tasks-operator-net"})

    def test_it_runs_with_the_registry_and_waits_for_it(self):
        self.assertEqual(_profiles_of("tasks-ui"), ["tasks"])
        self.assertEqual(_depends_on("tasks-ui"), {"tasks": "service_healthy"})

    def test_make_starts_and_stops_it_with_the_registry(self):
        # The page is the registry's: up together, down together, and back together
        # after a restore, which stops the registry under it.
        makefile = (ROOT / "Makefile").read_text()

        def recipe(target):
            return re.search(rf"^{target}:.*?(?=\n\S)", makefile, re.M | re.S).group(0)
        self.assertRegex(recipe("tasks-up"), r"up -d [^\n]*\btasks tasks-ui\n")
        self.assertIn("stop tasks-ui tasks\n", recipe("tasks-down"))
        self.assertIn("rm -f tasks-ui tasks\n", recipe("tasks-down"))
        self.assertRegex(recipe("restore-tasks"), r"trap '[^']*up -d [^']*\btasks tasks-ui' EXIT")

    def test_its_registry_leg_is_not_the_approval_uis_old_address(self):
        # 172.26.0.3 was the approval UI's leg here until this page existed. A host still
        # running that UI, or rolled back to it, would have the two racing for one pinned
        # address, and whichever starts second does not start.
        mine = _pin("tasks-ui", "tasks-operator-net")
        self.assertNotEqual(mine, "172.26.0.3")

    def test_it_writes_nothing_but_a_tmpfs(self):
        self.assertEqual(_scalar(_service("tasks-ui"), "read_only"), "true")
        self.assertEqual(_tmpfs_of("tasks-ui"), ["/tmp"])  # noqa: S108 (compose's value, read)

    def test_its_pins_are_the_approval_uis(self):
        # Both run ui-common's guards, which were tested against these.
        def pins(path):
            return sorted(ln for ln in path.read_text().splitlines()
                          if ln and not ln.startswith("#"))
        self.assertEqual(pins(ROOT / "tasks-ui" / "requirements.txt"),
                         pins(ROOT / "control-plane-ui" / "requirements.txt"))


#: Each surface the operator acts through, and the sandbox must never reach: its
#: service, the network it is served on, and the variable naming its port.
OPERATOR_SURFACES = (
    ("control-plane-ui", "control-ui-net", "CONTROL_UI_PORT"),
    ("tasks-ui", "tasks-ui-net", "TASKS_UI_PORT"),
    ("tasks", "tasks-operator-net", "TASKS_OPERATOR_PORT"),
)


class OperatorSurfaceProbeTests(unittest.TestCase):
    """boundary-check.sh dials each operator surface, and asks the proxy to relay to it,
    by LITERAL address, so a pin or port that moves leaves its probe passing against
    nothing, as the control plane's would (ControlPlaneBindTests)."""

    #: Each loop with its guard and the word it probes a surface with, as written.
    LOOPS: ClassVar[tuple[tuple[str, str, Callable[[str, str], str]], ...]] = (
        ("uitarget", "test_every_surface_is_dialled_where_compose_serves_it",
         lambda pin, port: f"{pin}:{port}"),
        ("cpip_addr", "test_every_surface_is_relay_probed_in_both_spellings",
         lambda pin, _port: pin),
        ("mapped", "test_every_surface_is_relay_probed_in_both_spellings",
         lambda pin, _port: f'"[::ffff:{pin}]"'),
    )

    def surfaces(self) -> list[tuple[str, str, str]]:
        """Each surface's network, pinned address and port, as compose has them."""
        found = []
        for service, net, port in OPERATOR_SURFACES:
            pinned = _pin(service, net)
            self.assertIsNotNone(pinned, f"{service}'s {net} leg is not pinned")
            found.append((net, pinned, _environment_of(service)[port]))
        return found

    def test_the_table_names_every_operator_surface(self):
        # A third UI gets a _UiServiceChecks class, so it cannot arrive unprobed.
        uis = {(cls.SERVICE, cls.NET) for cls in _UiServiceChecks.__subclasses__()}
        registry = ("tasks", TaskRegistryPlacementTests.LEGS["TASKS_OPERATOR_BIND"])
        self.assertEqual({(service, net) for service, net, _ in OPERATOR_SURFACES},
                         uis | {registry})

    def test_every_surface_is_dialled_where_compose_serves_it(self):
        for net, pinned, port in self.surfaces():
            with self.subTest(network=net):
                self.assertIn(f"{pinned}:{port}", _boundary_loop("uitarget"),
                              f"boundary-check.sh does not probe {net} at the address "
                              f"and port compose deploys")

    def test_every_surface_is_relay_probed_in_both_spellings(self):
        for net, pinned, _port in self.surfaces():
            for var, word in (("cpip_addr", pinned), ("mapped", f"[::ffff:{pinned}]")):
                with self.subTest(network=net, loop=var):
                    self.assertIn(word, _boundary_loop(var),
                                  f"boundary-check.sh does not relay-probe {net} at {word}")

    def test_a_surface_dropped_from_a_loop_fails_its_guard(self):
        for var, method, word_of in self.LOOPS:
            loop = _boundary_loop_source(var)
            for net, pinned, port in self.surfaces():
                with self.subTest(loop=var, network=net):
                    word = word_of(pinned, port)
                    dropped, count = re.subn(rf" {re.escape(word)}(?=[ ;\\])", "", loop)
                    self.assertEqual(count, 1, f"{word} is in the {var} loop {count} times")
                    # A comment still naming it must not stand in for the probe.
                    text = _swap(loop, f"# probes {word}\n{dropped}")(BOUNDARY)
                    with mock.patch.dict(globals(), {"BOUNDARY": text}):
                        failure = _failure(type(self), method)
                    self.assertIsNotNone(failure, f"{method} passes {net} dropped from "
                                                  f"the {var} loop")
                    self.assertIn(net, failure)


#: The two mode gates boundary-check.sh branches on, as it writes them.
_LOCAL_GATE = 'if [ "${SANDBOX_MODE:-}" = "local" ]; then'
_GOVERNED_GATE = 'if [ -n "${HTTPS_PROXY:-}" ]; then'


def _refusals_by_gate(script: str) -> dict[tuple[str, ...], list[tuple[str, str]]]:
    """Every ``refused <name> <port>`` call in boundary-check.sh, by the ``if`` and
    ``elif``/``else`` lines it sits under, outermost first."""
    found: dict[tuple[str, ...], list[tuple[str, str]]] = {}
    gates: list[str] = []
    for raw in script.splitlines():
        line = raw.strip()
        if re.match(r"if\b", line):
            if not re.search(r"\bfi$", line):
                gates.append(line)
        elif re.match(r"(elif|else)\b", line):
            gates[-1] = line
        elif re.match(r"fi\b", line):
            gates.pop()
        elif call := re.match(r"refused\s+(\S+)\s+(\S+)\s", line):
            found.setdefault(tuple(gates), []).append((call[1], call[2]))
    if gates:
        raise AssertionError(f"boundary-check.sh's ifs do not balance: {gates}")
    return found


class ModeRefusalTests(unittest.TestCase):
    """What each mode must be refused on sandbox-net, as boundary-check.sh asserts it.
    By name, so each is one the embedded resolver answers for while its service runs: a
    wrong name would print "not asserted" forever, and a wrong port pass forever."""

    REFUSED: ClassVar[dict[str, list[tuple[str, str]]]] = {
        _LOCAL_GATE: [("egress-proxy", "8080"), ("tool-gateway", "8100"),
                      ("git-service", "8120")],
        _GOVERNED_GATE: [("llm", "8080")],
    }

    def test_each_mode_asserts_exactly_its_refusals(self):
        # Under the mode's gate alone: deeper, a refusal would hang on a second condition.
        self.assertEqual(_refusals_by_gate(BOUNDARY),
                         {(gate,): calls for gate, calls in self.REFUSED.items()})

    def test_each_refused_name_and_port_is_its_service_s(self):
        dockerfile = (ROOT / "proxies" / "egress" / "Dockerfile").read_text()
        listen = re.search(r'"--listen-port", "(\d+)"', dockerfile)
        self.assertIsNotNone(listen, "the egress proxy's Dockerfile sets no --listen-port")
        ports = {"egress-proxy": listen[1], "tool-gateway": _gateway_port(),
                 "git-service": _environment_of("git-service")["GIT_PORT"]}
        for name, port in ports.items():
            with self.subTest(service=name):
                self.assertEqual(_scalar(_service(name), "container_name"), name)
                self.assertIn("sandbox-net", _networks_of(name))
                self.assertIn((name, port), self.REFUSED[_LOCAL_GATE])
        self.assertEqual(len(self.REFUSED[_LOCAL_GATE]), len(ports))
        models = [svc for svc in _service_names() if svc.startswith("llm-")]
        self.assertTrue(models, "compose has no llm-* service")
        [(alias, port)] = self.REFUSED[_GOVERNED_GATE]
        for service in models:
            with self.subTest(service=service):
                self.assertIn(alias, _strings(_network_legs(service)["sandbox-net"]["aliases"]))
                self.assertRegex("\n".join(_strings(_service(service)["entrypoint"])),
                                 rf"--port {port}\b")

    def test_a_refusal_dropped_moved_or_swapped_fails(self):
        call = '    refused egress-proxy 8080 "a no-egress tier reaches the egress proxy"\n'
        llm = "    refused llm 8080 "
        mutants = {
            "dropped": _swap(call, ""),
            "commented out": _swap(call, f"    # {call.strip()}\n"),
            "swapped for the other mode's": _swap("refused egress-proxy 8080", "refused llm 8080"),
            "another port": _swap("refused egress-proxy 8080", "refused egress-proxy 8081"),
            "moved to the other mode": _edits(_swap(call, ""), _swap(llm, call + llm)),
            "ungated": _edits(_swap(call, ""), _swap("printf '%s== mcp ==", call + "printf '%s== mcp ==")),
        }
        for name, edit in mutants.items():
            with self.subTest(mutant=name), \
                    mock.patch.dict(globals(), {"BOUNDARY": edit(BOUNDARY)}):
                self.assertIsNotNone(
                    _failure(type(self), "test_each_mode_asserts_exactly_its_refusals"))


class RootContextIgnoreTests(unittest.TestCase):
    """Every root-context build, not only the UIs', reads ``.dockerignore``."""

    IGNORED = tuple(ln.strip() for ln in (ROOT / ".dockerignore").read_text().splitlines()
                    if not ln.startswith("#"))

    def test_bytecode_is_ignored_at_any_depth(self):
        self.assertIn("**/__pycache__", self.IGNORED)
        self.assertIn("**/*.pyc", self.IGNORED)

    def test_no_bytecode_pattern_is_anchored_to_the_root(self):
        for line in self.IGNORED:
            if "__pycache__" in line or line.endswith(".pyc"):
                with self.subTest(line=line):
                    self.assertTrue(line.startswith("**/"))

    def test_no_pattern_excludes_a_file_a_root_context_build_copies(self):
        # The builds as ReffilesCoverCopySourcesTests reads them; its two readers use
        # nothing of their class but the assertions every TestCase has.
        builds = (ReffilesCoverCopySourcesTests.compose_builds(self)
                  + ReffilesCoverCopySourcesTests.launcher_builds(self))
        roots = sorted({dockerfile for dockerfile, context in builds if context == "."})
        self.assertIn("claude-sandbox/Dockerfile", roots)
        for dockerfile in roots:
            for source in _copy_sources((ROOT / dockerfile).read_text(), dockerfile, "."):
                with self.subTest(dockerfile=dockerfile, source=source):
                    self.assertFalse(_dockerignored(source, self.IGNORED),
                                     f".dockerignore excludes {source}, which "
                                     f"{dockerfile} COPYs: the build would fail")

    def test_every_launcher_is_outside_the_build_context(self):
        launchers = sorted(p.name for p in ROOT.glob("run-*-sandbox.sh"))
        self.assertIn("run-claude-sandbox.sh", launchers)
        for name in launchers:
            with self.subTest(launcher=name):
                self.assertTrue(_dockerignored(name, self.IGNORED))

    def test_the_matcher_reads_patterns_as_the_builder_does(self):
        patterns = ("tests", "*.md", "**/__pycache__", "*-sandbox/instructions.md",
                    "secrets", "!secrets/keep")
        for path, ignored in (("tests/test_x.py", True), ("README.md", True),
                              ("claude-sandbox/user-CLAUDE.md", False),
                              ("__pycache__/a.pyc", True), ("a/b/__pycache__/c.pyc", True),
                              ("claude-sandbox/instructions.md", True),
                              ("secrets/x", True), ("secrets/keep", False),
                              ("testsuite/x", False)):
            with self.subTest(path=path):
                self.assertEqual(_dockerignored(path, patterns), ignored)


def _dockerignored(path: str, patterns: tuple[str, ...]) -> bool:
    """Whether ``.dockerignore`` patterns exclude ``path`` from a root build context.

    As the builder reads them: the last matching pattern wins, ``!`` re-includes, a
    pattern matching a directory excludes all below it, ``*`` and ``?`` stay within a
    path segment and ``**`` spans any number of them, none included."""
    def regex(pattern: str) -> re.Pattern[str]:
        out, i = "", 0
        while i < len(pattern):
            if pattern.startswith("**/", i):
                out, i = out + "(?:.*/)?", i + 3
            elif pattern.startswith("**", i):
                out, i = out + ".*", i + 2
            else:
                out += {"*": "[^/]*", "?": "[^/]"}.get(pattern[i], re.escape(pattern[i]))
                i += 1
        return re.compile(out + "(?:/.*)?")

    ignored = False
    for raw in patterns:
        negate = raw.startswith("!")
        pattern = posixpath.normpath(raw.removeprefix("!").strip().lstrip("/"))
        if pattern != "." and regex(pattern).fullmatch(path):
            ignored = not negate
    return ignored


GATEWAY_SRC = (ROOT / "tool-gateway" / "app.py").read_text()
#: A ``user``'s uid as the invoking user's, by a variable whose default is not root.
_INVOKING_UID = r"^\$\{DOCKADE_UID:-[1-9][0-9]*\}(:|$)"


def _gateway_port() -> str:
    """The agent-facing port as compose sets it."""
    return _environment_of("tool-gateway")["GATEWAY_AGENT_PORT"]


def _gateway_forbidden_default() -> set[str]:
    """The CIDRs tool-gateway/app.py refuses to serve the agent surface on.

    Read out of the source rather than imported, for the reason the relay-guard
    tests read the addon that way: importing would run the module's env-var
    resolution under the TEST's environment, which is not the one the container
    starts with."""
    match = re.search(r'"GATEWAY_BIND_FORBIDDEN",\s*\n?\s*"([^"]+)"', GATEWAY_SRC)
    if not match:
        raise AssertionError(
            "tool-gateway/app.py no longer has a GATEWAY_BIND_FORBIDDEN default this "
            "can read, so the guard is no longer held equal to the compose subnets")
    return {part.strip() for part in match.group(1).split(",") if part.strip()}


def _gateway_mcp_net_default() -> str:
    """The network tool-gateway/discovery.py lets a credential be sent to. Read out of
    the source for the reason ``_gateway_forbidden_default`` is."""
    source = (ROOT / "tool-gateway" / "discovery.py").read_text()
    match = re.search(r'"GATEWAY_MCP_NET",\s*"([^"]+)"', source)
    if not match:
        raise AssertionError(
            "tool-gateway/discovery.py no longer has a GATEWAY_MCP_NET default this can "
            "read, so where credentials go is no longer held equal to mcp-net")
    return match.group(1)


class GatewayPlacementTests(unittest.TestCase):
    """The gateway is triple-homed, and only ONE of the three legs is served on.

    Everything here is a placement rather than a setting, which is why it is
    asserted here rather than described in DESIGN.md: nothing inside the gateway
    process can observe which networks it was attached to, so compose is the only
    place these properties exist and this is the only place they are checked."""

    def test_the_gateway_is_on_exactly_its_three_legs(self):
        # Named exhaustively rather than checked one at a time. A fourth leg is the
        # failure this catches, and it would not announce itself: an added network
        # breaks nothing at runtime and every probe below would keep passing.
        self.assertEqual(_networks_of("tool-gateway"),
                         {"sandbox-net", "mcp-net", "tool-authorize-net"})

    def test_credentials_go_only_to_the_mcp_net_compose_deploys(self):
        # The gateway checks a server's resolved address against this before sending
        # its bearer token. A default that drifted from the real subnet would refuse
        # every server — loud — or, worse, admit a network the agent is on.
        self.assertEqual(_gateway_mcp_net_default(), _subnet_of("mcp-net"))
        override = _environment_of("tool-gateway").get("GATEWAY_MCP_NET")
        if override is not None:
            self.assertEqual(override, _subnet_of("mcp-net"))

    def test_the_gateway_has_no_egress_of_its_own(self):
        # The whole point of the servers' egress going through the proxy is that a
        # container holding a write-capable credential has no unaudited path out. A
        # leg here would put exactly that next to the credentials being brokered.
        self.assertNotIn("egress-net", _networks_of("tool-gateway"))

    def test_the_agent_listener_binds_the_sandbox_net_address_and_only_that(self):
        # The bind and the leg are written in two places and must agree: a bind that
        # names an address compose does not deploy is a listener that refuses to
        # start, and one that names a DIFFERENT deployed address is the lateral edge
        # the guard in app.py exists to refuse.
        env = _environment_of("tool-gateway")
        pinned = _pin("tool-gateway", "sandbox-net")
        self.assertIsNotNone(pinned, "the gateway's sandbox-net leg has no fixed "
                                     "address, so GATEWAY_AGENT_BIND cannot name it")
        self.assertEqual(env["GATEWAY_AGENT_BIND"], pinned)

    def test_the_bind_guard_names_every_network_the_agent_surface_must_not_reach(self):
        # Same arrangement as the relay guard's FORBIDDEN_CIDRS: the default in the
        # source is held equal to the real subnets here, so the two cannot drift. The
        # entry that matters is mcp-net — a server container reaching the agent-facing
        # endpoint is the lateral move this whole placement exists to prevent.
        forbidden = _gateway_forbidden_default()
        for net in sorted(_control_networks() | {"mcp-net"}):
            with self.subTest(network=net):
                self.assertIn(_subnet_of(net), forbidden,
                              f"{net} is absent from GATEWAY_BIND_FORBIDDEN, so a "
                              f"bind on it would be accepted")

    def test_the_guard_does_not_forbid_the_network_it_must_bind(self):
        # The other direction, and a real way to write this wrong: listing sandbox-net
        # would make the gateway refuse its own correct configuration, and it would
        # fail closed at boot rather than here — a restart loop on the host, which is
        # a slower and less legible way to learn it.
        self.assertNotIn(_subnet_of("sandbox-net"), _gateway_forbidden_default())

    def test_the_gateway_does_not_take_an_address_from_the_catalogue_range(self):
        # mcp-servers.yml allocates .11-.127 to servers and grows; the gateway is not a
        # tenant of that catalogue. Overlap would not fail at boot — it would fail the
        # NEXT time a server was added and took an address already held.
        addr = ipaddress.ip_address(
            _pin("tool-gateway", "mcp-net"))
        for svc in _mcp_service_names():
            with self.subTest(server=svc):
                self.assertNotEqual(
                    addr,
                    ipaddress.ip_address(
                        _pin(svc, "mcp-net")),
                    f"{svc} and tool-gateway both claim {addr} on mcp-net")

    def test_the_hand_probe_reaches_the_gateway_where_compose_deploys_it(self):
        # `make gateway-tools` dials a literal address from a throwaway container on
        # sandbox-net. The name would resolve to that same leg — embedded DNS answers
        # only with the legs the querier shares — but a literal is what this test can
        # hold against the deployed address. A drift here does not fail loudly: the
        # probe would report an
        # unreachable gateway on a perfectly healthy deployment, which reads as a
        # broken surface rather than as a stale constant.
        makefile = (ROOT / "Makefile").read_text()
        env = _environment_of("tool-gateway")
        for name, deployed in (("GATEWAY_ADDR", env["GATEWAY_AGENT_BIND"]),
                               ("GATEWAY_PORT", _gateway_port())):
            with self.subTest(variable=name):
                match = re.search(rf"^{name}\s*\?=\s*(\S+)", makefile, re.M)
                self.assertIsNotNone(match, f"no {name} in the Makefile")
                self.assertEqual(match.group(1), deployed)

    def test_the_hand_probe_dials_from_the_agents_own_network(self):
        # Probing from anywhere else would either fail — which is the whole point of
        # the single-address bind — or need a published port, which would put the
        # agent's tool surface on the host.
        makefile = (ROOT / "Makefile").read_text()
        target = re.search(r"^gateway-tools:.*?(?=\n\S)", makefile, re.M | re.S)
        self.assertIsNotNone(target, "no gateway-tools target in the Makefile")
        self.assertIn("--network sandbox-net", target.group(0))

    def test_boundary_check_probes_the_gateway_where_compose_deploys_it(self):
        # The positive control. If this address drifts from compose, the probe fails
        # on a correct deployment and the two bind probes below it go vacuous — they
        # are gated on it, so a stale address here silently disables them rather than
        # failing loudly, which is the shape of bug this whole file exists to catch.
        pinned = _pin("tool-gateway", "sandbox-net")
        self.assertIn(f"{pinned}:{_gateway_port()}", BOUNDARY,
                      "boundary-check.sh does not probe the gateway at the address "
                      "and port compose deploys")

    def test_boundary_check_probes_every_leg_the_agent_surface_must_not_be_on(self):
        # The other two legs, by the same argument the mapped-IPv6 twins are held in
        # step with their dotted quads: a leg added to compose and not to the probe
        # list leaves exactly that leg unasserted, and it is the newest leg — the one
        # least likely to have been thought about — that goes unchecked.
        port = _gateway_port()
        for net in ("mcp-net", "tool-authorize-net"):
            with self.subTest(network=net):
                pinned = _pin("tool-gateway", net)
                self.assertIn(f"{pinned}:{port}", BOUNDARY,
                              f"boundary-check.sh does not probe the gateway's {net} "
                              f"leg, so a wildcard bind there would go undetected")

    def test_the_gateway_dials_the_control_planes_tool_leg_and_not_another(self):
        # The gateway reaches the control plane by ADDRESS while it reaches servers by
        # NAME, and the asymmetry is the property under test. A server is single-homed,
        # so its name resolves to its one leg; the control plane has three, two of them
        # networks this container must never speak to. An address names the LEG rather
        # than the container, so it stays correct if a second shared network is ever
        # added — and it is what this test can hold against the bind.
        #
        # Held against CONTROL_TOOL_BIND rather than against a literal: that variable
        # is what the control plane actually binds, so this fails if either side moves
        # instead of only when both are edited to disagree with this file.
        url = _environment_of("tool-gateway")["GATEWAY_CONTROL_URL"]
        bind = _environment_of("control-plane")["CONTROL_TOOL_BIND"]
        self.assertIn(f"//{bind}:", url,
                      f"GATEWAY_CONTROL_URL {url} does not dial the address the "
                      f"control plane binds its tool listener to ({bind})")
        leg = _pin("tool-gateway", "tool-authorize-net")
        self.assertNotIn(f"//{leg}:", url,
                         "GATEWAY_CONTROL_URL points at the gateway's own leg")

    def test_the_gateway_reaches_the_control_plane_over_no_other_network(self):
        # The reason the address above is safe to hardcode: it is on the one network
        # the two share. If the gateway ever gained a leg on authorize-net or
        # control-net, dialling "the control plane" would stop being unambiguous and
        # this file's whole single-leg argument would need revisiting.
        legs = _networks_of("tool-gateway")
        self.assertEqual(legs & {"authorize-net", "control-net", "control-ui-net"},
                         set(),
                         "the gateway has a leg on a control network, so it no longer "
                         "reaches the control plane over tool-authorize-net alone")

    def test_the_secrets_mount_is_read_only_and_never_made_by_docker(self):
        # The gateway only ever READS a token. Write access would let a compromised
        # gateway rewrite the credential every future call is made with, and would put
        # the agent one process-compromise away from editing what the broker spends —
        # which is the whole thing this container is between the agent and.
        mount = _long_mount("tool-gateway", "/run/dockade/secrets")
        self.assertEqual(mount["source"], "${MCP_SECRETS:-./secrets}")
        self.assertEqual(mount["read_only"], "true")
        # A missing directory fails the start: made by dockerd it would be root's, and
        # every later write there would need sudo. `make` makes it (SecretsDirTests).
        self.assertEqual(mount["create_host_path"], "false")

    def test_no_service_mounts_the_secrets_in_the_short_form(self):
        # The short form makes a missing source, as root, whatever the long form beside
        # it says.
        for svc in _service_names():
            with self.subTest(service=svc):
                self.assertEqual([item for item in _list_items(_service(svc))
                                  if "MCP_SECRETS" in item], [])

    def test_the_gateway_runs_as_a_user_that_can_read_the_secrets_mount(self):
        # These two lines are one fact split across a file boundary, and getting it
        # wrong is SILENT until enumeration: the container starts, the healthcheck
        # passes, and the only symptom is a permission error inside a report an
        # operator may not be reading. The host files are mode 0600 (secrets-perm-check
        # keeps them that way), so the mount is useless to any uid but the owner's.
        user = _scalar(_service("tool-gateway"), "user")
        self.assertTrue(user, "the gateway has a secrets mount but no user override, "
                              "so it runs as the image uid and can read none of it")
        # The invoking user's id, defaulting to one that is not root, which would read
        # the mount by ignoring its mode — the one way to make this test pass while
        # throwing away the reason it exists.
        self.assertRegex(user, _INVOKING_UID, f"{user} does not take the invoking user's id")
        self.assertNotIn("root", user)

    def test_the_gateway_image_uid_collides_with_no_other_infra_image(self):
        # It is only a fallback for a hand-run `docker run`, and it still has to be its
        # own: two images sharing a uid is harmless right up until they share a mount,
        # and then each can read what the other was given.
        uids = {}
        # Nested too (proxies/git), and no deeper: a deeper glob would walk worktrees.
        for path in sorted([*ROOT.glob("*/Dockerfile"), *ROOT.glob("*/*/Dockerfile")]):
            for match in re.finditer(r"--uid (\d+)", path.read_text()):
                uids.setdefault(match.group(1), []).append(
                    path.parent.relative_to(ROOT).as_posix())
        shared = {uid: who for uid, who in uids.items() if len(set(who)) > 1}
        self.assertEqual(shared, {}, f"uid claimed by more than one image: {shared}")

    def test_no_other_service_is_given_the_secrets(self):
        # One holder of the directory, deliberately. Every additional container with it
        # is another process whose compromise spends the same token, and the servers in
        # particular must NOT have it — in http mode they ignore an env credential
        # anyway (NOTES.md), so a copy there would be exposure buying nothing. The task
        # registry is the one other service given anything from it: its own file, alone
        # (``TaskRegistryPlacementTests``).
        holders = {svc for svc in _service_names()
                   if any("MCP_SECRETS" in s or "/run/dockade/secrets" in s
                          for s in _strings(_service(svc)))}
        self.assertEqual(holders, {"tool-gateway", "tasks"},
                         f"more than the gateway is given the MCP credentials: {holders}")

    def test_the_gateway_runs_the_same_stack_as_the_control_plane(self):
        # One definition of "the Python service shape we ship". Two services on two
        # FastAPI versions is a drift nobody decides — it happens when one gets bumped
        # and the other is forgotten, and the symptom surfaces in whichever is touched
        # next rather than at the bump.
        gw = (ROOT / "tool-gateway" / "requirements.txt").read_text()
        cp = (ROOT / "control-plane" / "requirements.txt").read_text()
        pins = lambda text: {  # noqa: E731
            line.strip() for line in text.splitlines()
            if line.strip() and not line.startswith("#")}
        self.assertEqual(pins(gw), pins(cp))


GIT_APP = (ROOT / "proxies" / "git" / "app.py").read_text()


def _git_default(variable: str) -> str:
    """A default proxies/git/app.py sets, read as text for the reason
    ``_gateway_forbidden_default`` gives."""
    match = re.search(rf'"{variable}",\s*"([^"]+)"', GIT_APP)
    if not match:
        raise AssertionError(f"proxies/git/app.py has no {variable} default this can read")
    return match.group(1)


class GitServicePlacementTests(unittest.TestCase):
    """The git service: served on its sandbox-net leg alone, asking the control plane
    over git-authorize-net, and fetching through the egress proxy over git-egress-net,
    where the proxy's ingress network makes it class ``git``. Placements, so asserted
    here, as the gateway's are."""

    def test_it_is_on_exactly_its_three_legs_and_has_no_egress(self):
        self.assertEqual(_networks_of("git-service"),
                         {"sandbox-net", "git-authorize-net", "git-egress-net"})

    def test_it_binds_its_sandbox_net_pin_inside_the_subnet_the_app_checks(self):
        pinned = _pin("git-service", "sandbox-net")
        self.assertEqual(_environment_of("git-service")["GIT_BIND"], pinned)
        self.assertEqual(_git_default("GIT_SANDBOX_NET"), _subnet_of("sandbox-net"))
        self.assertNotIn("GIT_SANDBOX_NET", _environment_of("git-service"))

    def test_its_port_default_is_the_one_compose_sets(self):
        self.assertEqual(_git_default("GIT_PORT"), _environment_of("git-service")["GIT_PORT"])

    def test_it_dials_the_control_planes_git_leg_by_address(self):
        env, cp_env = _environment_of("git-service"), _environment_of("control-plane")
        want = f"http://{cp_env['CONTROL_GIT_BIND']}:{GIT_PORT}"
        self.assertEqual(env["GIT_CONTROL_URL"], want)
        self.assertEqual(_git_default("GIT_CONTROL_URL"), want)

    def test_it_dials_the_proxys_git_egress_leg_and_not_its_sandbox_net_one(self):
        # The sandbox-net leg would reach the proxy too, and be refused there.
        want = f"http://{_pin('egress-proxy', 'git-egress-net')}:8080"
        self.assertEqual(_environment_of("git-service")["GIT_EGRESS_PROXY_URL"], want)
        self.assertEqual(_git_default("GIT_EGRESS_PROXY_URL"), want)

    def test_git_egress_net_is_internal_private_and_its_two_members_pinned(self):
        self.assertTrue(_is_internal("git-egress-net"))
        members = {svc: _pin(svc, "git-egress-net") for svc in _service_names()
                   if "git-egress-net" in _raw_networks(svc)}
        self.assertEqual(set(members), {"egress-proxy", "git-service"})
        self.assertNotIn(None, members.values())
        # Inside the relay guard's private block, so the proxy refuses it as a target.
        private = re.search(r'"EGRESS_PRIVATE_CIDRS",(.*?)\)', ADDON, re.S)
        self.assertIsNotNone(private, "could not find the PRIVATE_CIDRS default")
        cidrs = re.findall(r"\d+\.\d+\.\d+\.\d+/\d+", private.group(1))
        subnet = ipaddress.ip_network(_subnet_of("git-egress-net"))
        self.assertTrue(any(subnet.subnet_of(ipaddress.ip_network(c)) for c in cidrs),
                        f"{subnet} is outside every PRIVATE_CIDRS entry: {cidrs}")

    def test_the_proxys_git_egress_leg_never_becomes_its_default_route(self):
        legs = _network_legs("egress-proxy")
        priority = {net: int(_scalar(leg, "priority") or 0) for net, leg in legs.items()}
        self.assertEqual(min(priority, key=priority.get), "git-egress-net", priority)

    def test_the_token_mount_is_read_only_its_alone_and_never_in_the_checkout(self):
        target = re.search(r'SECRETS_DIR = "([^"]+)"', GIT_APP).group(1)
        mount = _long_mount("git-service", target)
        self.assertEqual(mount["read_only"], "true")
        self.assertEqual(mount["create_host_path"], "false")
        # Absent and absolute: never a path a sandbox working on dockade could write.
        self.assertRegex(mount["source"], r"^\$\{GIT_SECRETS:-/[^}]+\}$")
        holders = {svc for svc in _service_names()
                   if any("GIT_SECRETS" in v or target in v
                          for v in _strings(_service(svc)))}
        self.assertEqual(holders, {"git-service"})

    def test_it_runs_as_a_user_that_can_read_the_token_mount(self):
        user = _scalar(_service("git-service"), "user")
        self.assertRegex(user or "", _INVOKING_UID)

    def test_its_root_is_read_only_and_its_probe_asks_nothing(self):
        # A probe that sent an HTTP request would be a question audited every 30 s.
        self.assertEqual(_scalar(_service("git-service"), "read_only"), "true")
        probe = _probe("git-service")
        self.assertIn("create_connection", probe)
        self.assertIn("GIT_BIND", probe)
        self.assertNotIn("urllib", probe)

    def test_its_waits_outlast_the_holds_behind_them(self):
        # An advertisement may be held up to CONTROL_HOLD_TIMEOUT; the proxy may hold
        # the CONNECT behind an allow up to EGRESS_CONTROL_TIMEOUT.
        holds = ProxyOutlastsTheHoldWindowTests
        hold = holds._default(HOLDS, "CONTROL_HOLD_TIMEOUT", "control-plane/holds.py")
        proxy = holds._default(ADDON, "EGRESS_CONTROL_TIMEOUT", "proxies/egress/addon.py")
        for name in ("GIT_CONTROL_TIMEOUT", "GIT_UPSTREAM_TIMEOUT"):
            self.assertNotIn(name, _environment_of("git-service"))
        self.assertGreater(float(_git_default("GIT_CONTROL_TIMEOUT")), hold)
        self.assertGreater(float(_git_default("GIT_UPSTREAM_TIMEOUT")), proxy)

    def test_boundary_check_probes_the_service_where_compose_deploys_it(self):
        # The defaults it probes when the launcher passed no GIT_SERVICE_IP/PORT; a
        # drift makes the gate SKIP or FAIL on a correct deployment.
        env = _environment_of("git-service")
        self.assertIn(f'git_host="${{GIT_SERVICE_IP:-{_pin("git-service", "sandbox-net")}}}"',
                      BOUNDARY)
        self.assertIn(f'git_port="${{GIT_SERVICE_PORT:-{env["GIT_PORT"]}}}"', BOUNDARY)

    def test_boundary_check_probes_its_other_legs_and_the_proxys_git_leg(self):
        # A leg added to compose and not here is the one left unasserted. The proxy's
        # leg is the routing probe: a sandbox reaching it would be class `git`.
        port = _environment_of("git-service")["GIT_PORT"]
        for net in ("git-egress-net", "git-authorize-net"):
            with self.subTest(network=net):
                self.assertIn(f"{_pin('git-service', net)}:{port}", BOUNDARY)
        self.assertIn(f"http://{_pin('egress-proxy', 'git-egress-net')}:8080", BOUNDARY)

    def test_every_module_beside_app_py_is_shipped(self):
        context = posixpath.normpath(_build_of("git-service")["context"])
        dockerfile = posixpath.join(context, "Dockerfile")
        shipped = set(_copy_sources((ROOT / dockerfile).read_text(), dockerfile, context))
        modules = sorted((ROOT / context).glob("*.py"))
        self.assertIn("app.py", [p.name for p in modules])
        for path in modules:
            with self.subTest(module=path.name):
                self.assertIn(path.relative_to(ROOT).as_posix(), shipped)


class OutcomeStreamWiringTests(unittest.TestCase):
    """The volume the gateway writes and the control plane drains.

    The one property that cannot be seen from either process. The gateway opens a path
    and the control plane opens a path, and nothing in either checks that they are the
    same volume, or that only one of them can write to it. A mismatch produces no error
    anywhere: the gateway records happily, the ingest finds no file, and the outcome
    column is simply always empty — the exact failure the stream exists to remove,
    wearing a working system as a disguise."""

    MOUNT = "/var/log/tool-gateway"

    def _mounts(self, service: str) -> list[str]:
        return [m for m in _mount_spellings(service) if m.startswith("tool-audit:")]

    def test_the_gateway_mounts_it_writable(self):
        # It is the writer. A `:ro` here would be a gateway that starts, serves tool
        # calls and fails on the first record — after the call has already happened.
        mounts = self._mounts("tool-gateway")
        self.assertEqual(mounts, [f"tool-audit:{self.MOUNT}"])

    def test_the_control_plane_mounts_it_read_only(self):
        # The reader must not be able to rewrite the evidence it is reading — the same
        # arrangement, and the same reason, as the egress proxy's audit volume. `:ro`
        # is the whole assertion: the control plane drains this file into the crown
        # jewel, and a writable mount would let the store's own reader edit its source.
        self.assertEqual(self._mounts("control-plane"), [f"tool-audit:{self.MOUNT}:ro"])

    def test_nothing_else_touches_it(self):
        # ONE writer, one reader. A second writer would make the ingest's
        # inode-following cursor ambiguous about whose records it is draining.
        for service in _service_names():
            if service in ("tool-gateway", "control-plane"):
                continue
            with self.subTest(service=service):
                self.assertEqual(self._mounts(service), [])

    def test_both_ends_name_the_same_file(self):
        # THE ONE THAT FAILS SILENTLY. Three files, no compiler: the gateway's default,
        # the control plane's, and the two mounts. A writer pointing outside the mount
        # still WORKS — it lands on the container filesystem — so the gateway looks
        # healthy while every record dies with it; a reader pointing elsewhere simply
        # finds no file, and the `status` column is empty forever. Neither errors.
        paths = {}
        for module, variable in (("tool-gateway/outcomes.py", "AUDIT_PATH"),
                                 ("control-plane/ingest.py", "TOOL_AUDIT_LOG")):
            source = (ROOT / module).read_text()
            found = re.search(
                rf'^{variable} = os\.environ\.get\(\s*"[A-Z_]+",\s*\n?\s*"([^"]+)"',
                source, re.M)
            self.assertIsNotNone(found, f"{module} no longer names {variable}")
            paths[module] = found.group(1)
        self.assertEqual(len(set(paths.values())), 1,
                         f"the writer and the reader disagree on the path: {paths}")
        written = next(iter(paths.values()))
        self.assertTrue(written.startswith(self.MOUNT + "/"),
                        f"{written} is outside the mounted volume, so records would "
                        f"not survive the container")

    def test_the_tool_stall_grace_outlasts_the_longest_call(self):
        # A tool line is written when the call ENDS, and a call may run for the
        # gateway's call timeout: a grace shorter than that reports a slow call as a
        # stalled file. Two images, no compiler, so the timeout is read from the
        # gateway's default and compose's override, and the grace from ingest's source.
        timeout = self._seconds("tool-gateway/execute.py", "CALL_TIMEOUT",
                                "GATEWAY_CALL_TIMEOUT", "tool-gateway")
        namespace: dict = {}
        for node in ast.parse((ROOT / "control-plane" / "ingest.py").read_text()).body:
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and getattr(node.targets[0], "id", None) in ("STALL_GRACE",
                                                                 "TOOL_STALL_GRACE")):
                exec(compile(ast.Module([node], []), "ingest.py", "exec"),  # noqa: S102
                     namespace)
        namespace.pop("__builtins__", None)
        self.assertEqual(set(namespace), {"STALL_GRACE", "TOOL_STALL_GRACE"},
                         "ingest's stall graces moved or changed form")
        self.assertGreaterEqual(namespace["TOOL_STALL_GRACE"],
                                timeout + namespace["STALL_GRACE"])

    def _seconds(self, module: str, name: str, variable: str, service: str) -> float:
        """``name``'s default in ``module``, or compose's value for ``service``. The
        gateway reads through ``gateway_settings.seconds``, the control plane through
        ``env_numbers.seconds``, whose default is a string."""
        source = (ROOT / module).read_text()
        found = re.search(
            rf'^{name} = (?:env_numbers\.seconds\(\s*"{variable}", "([0-9.]+)",'
            rf'|gateway_settings\.seconds\(\s*"{variable}", ([0-9.]+),)', source, re.M)
        self.assertIsNotNone(found, f"{module}'s {name} moved or changed form")
        value = float(found.group(1) or found.group(2))
        override = _environment_of(service).get(variable)
        if override is not None:
            default = re.fullmatch(r"\$\{[A-Z_]+:-([^}]*)\}", override)
            value = float(default.group(1) if default else override)
        return value

    def test_a_run_first_ask_outlasts_its_call_and_both_reports(self):
        # A call run before its card is made after the decision and reported after the
        # call, so a `preparing` ask waits for one decision, the whole call and the
        # report: a bound only above the call refuses the report of a slow call that
        # did run, and its result is discarded. Two images, no compiler.
        call = self._seconds("tool-gateway/execute.py", "CALL_TIMEOUT",
                             "GATEWAY_CALL_TIMEOUT", "tool-gateway")
        decide = self._seconds("tool-gateway/execute.py", "DECIDE_TIMEOUT",
                               "GATEWAY_DECIDE_TIMEOUT", "tool-gateway")
        prepare = self._seconds("control-plane/holds.py", "TOOL_PREPARE_TIMEOUT",
                                "CONTROL_TOOL_PREPARE_TIMEOUT", "control-plane")
        self.assertGreater(prepare, call + 2 * decide)

    def test_the_call_timeout_is_under_the_hold_window(self):
        # Not a safety property: DESIGN.md and the timeout's text say what follows from
        # this order. Two images, no compiler.
        call = self._seconds("tool-gateway/execute.py", "CALL_TIMEOUT",
                             "GATEWAY_CALL_TIMEOUT", "tool-gateway")
        hold = self._seconds("control-plane/holds.py", "HOLD_TIMEOUT",
                             "CONTROL_HOLD_TIMEOUT", "control-plane")
        self.assertLess(
            call, hold,
            f"a tool call may now wait {call}s and an egress hold {hold}s, so a call can "
            f"outlast a hold on its server's own egress: revisit DESIGN.md, "
            f'"A server\'s own egress can be held while a tool call waits on it", and '
            f"execute.TIMEOUT_ADVICE")

    def test_the_gateways_image_creates_the_directory(self):
        # A fresh named volume inherits ownership and mode from the image path it
        # covers. Without this the volume is root-owned, and compose runs this service
        # as the INVOKING USER — so the first record fails on a permission error that
        # names a log file rather than the mount that caused it.
        dockerfile = (ROOT / "tool-gateway" / "Dockerfile").read_text()
        self.assertRegex(dockerfile, rf"mkdir -p {self.MOUNT}")
        self.assertRegex(dockerfile, rf"chmod 1777 {self.MOUNT}")


class GitPushStreamWiringTests(unittest.TestCase):
    """The git service's two volumes: ``git-audit``, which it writes and the control
    plane drains, for ``OutcomeStreamWiringTests``'s reasons, and ``git-mirror``, which
    holds private repos' contents and is its alone."""

    MOUNT = "/var/log/git-service"
    MIRROR = "/var/lib/git-service"

    def test_one_service_writes_the_stream_and_one_reads_it(self):
        self.assertEqual(_volume_holders("git-audit"), {
            "git-service": [f"git-audit:{self.MOUNT}"],
            "control-plane": [f"git-audit:{self.MOUNT}:ro"]})

    def test_the_mirror_is_the_git_services_alone_where_it_looks_for_it(self):
        self.assertEqual(_volume_holders("git-mirror"),
                         {"git-service": [f"git-mirror:{self.MIRROR}"]})
        self.assertEqual(_git_default("GIT_MIRROR_DIR"), self.MIRROR)
        self.assertNotIn("GIT_MIRROR_DIR", _environment_of("git-service"))

    def test_both_ends_name_the_same_file_inside_the_mount(self):
        reader = re.search(r'"GIT_PUSH_AUDIT_LOG",\s*"([^"]+)"',
                           (ROOT / "control-plane" / "ingest.py").read_text())
        self.assertIsNotNone(reader, "ingest.py no longer names GIT_PUSH_AUDIT_LOG")
        self.assertEqual(_git_default("GIT_PUSH_AUDIT_LOG"), reader.group(1))
        self.assertTrue(reader.group(1).startswith(self.MOUNT + "/"), reader.group(1))
        for service in ("git-service", "control-plane"):
            self.assertNotIn("GIT_PUSH_AUDIT_LOG", _environment_of(service))

    def test_no_two_volumes_share_a_name(self):
        # Two keys with one name are one volume, whatever the mounts above say.
        names = [_volume_name(volume) for volume in _top("volumes")]
        self.assertNotIn(None, names)
        self.assertEqual(sorted(names), sorted(set(names)))

    def test_the_stall_grace_outlasts_the_longest_push(self):
        # The line is written when the push upstream ends: a grace under its bound would
        # report a slow push as a stalled file.
        bound = re.search(r"^PUSH_TIMEOUT = ([0-9.]+)$", GIT_APP, re.M)
        source = (ROOT / "control-plane" / "ingest.py").read_text()
        slack = re.search(r"^STALL_GRACE = ([0-9.]+)$", source, re.M)
        grace = re.search(r"^GIT_PUSH_STALL_GRACE = ([0-9.]+) \+ STALL_GRACE$", source, re.M)
        self.assertTrue(bound and slack and grace, "a bound moved or changed form")
        self.assertGreaterEqual(float(grace.group(1)), float(bound.group(1)))
        self.assertGreater(float(slack.group(1)), 0)

    def test_the_image_makes_both_directories_for_any_uid(self):
        # A fresh named volume takes its mode from the image path it covers, and compose
        # runs this service as the invoking user.
        dockerfile = (ROOT / "proxies/git/Dockerfile").read_text()
        for verb in ("mkdir -p", "chmod 1777"):
            self.assertIn(f"{verb} {self.MOUNT} {self.MIRROR}", dockerfile)

    def test_the_image_installs_git(self):
        self.assertEqual(_apt_installed_packages((ROOT / "proxies/git/Dockerfile").read_text()),
                         {"git", "ca-certificates"})

    def test_the_mode_check_covers_the_write_tokens(self):
        recipe = (ROOT / "Makefile").read_text().split("\nsecrets-perm-check:", 1)[1]
        self.assertIn('"$(GIT_SECRETS)"/*.write', recipe.split("\n\n", 1)[0])


class AuditStoreVolumeTests(unittest.TestCase):
    """The volumes under the audit itself: ``control-state``, the store, and
    ``egress-audit``, the proxy's stream into it. Whatever can write the store can
    rewrite the audit unmarked (DESIGN.md, "What the audit proves, and against whom"),
    and ingest stores the decisions a stream's lines claim, so who mounts each, and how,
    is the property."""

    def test_the_control_plane_alone_mounts_the_store(self):
        self.assertEqual(list(_volume_holders("control-state")), ["control-plane"])

    def test_the_proxy_writes_its_stream_and_the_control_plane_reads_it(self):
        self.assertEqual(_volume_holders("egress-audit"), {
            "egress-proxy": ["egress-audit:/var/log/egress"],
            "control-plane": ["egress-audit:/var/log/egress:ro"]})

    def test_a_volume_whose_name_only_starts_the_same_is_another(self):
        text = _swap("    read_only: true\n",
                     "    volumes:\n      - control-state-old:/x\n    read_only: true\n")(
                         COMPOSE_TEXTS["mcp-servers.yml"])
        with mock.patch.dict(COMPOSE_TEXTS, {"mcp-servers.yml": text}):
            self.assertEqual(list(_volume_holders("control-state")), ["control-plane"])


class ContentVolumeWiringTests(unittest.TestCase):
    """The volume the gateway keeps response bodies on, which nothing else mounts.

    The bodies are third-party text that entered the agent's context. The control plane
    gets their size and hash through the outcome stream and must never be able to read
    the text itself, so the property is the absence of every other mount, the control
    plane's above all (DESIGN.md, "Only the gateway can say how a call ended"). The one
    body text it does get comes over the bridge, not a mount: the cut view a call run
    first puts on its card until the ask closes (DESIGN.md, "Run then ask")."""

    MOUNT = "/var/log/tool-content"

    def _mounts(self, service: str) -> list[str]:
        return [m for m in _mount_spellings(service) if m.startswith("tool-content:")]

    def test_the_gateway_mounts_it_writable(self):
        self.assertEqual(self._mounts("tool-gateway"), [f"tool-content:{self.MOUNT}"])

    def test_nothing_else_touches_it(self):
        for service in _service_names():
            if service == "tool-gateway":
                continue
            with self.subTest(service=service):
                self.assertEqual(self._mounts(service), [])

    def test_the_gateway_and_its_reader_name_a_file_on_it(self):
        # A writer pointing outside the mount still works, onto the container's own
        # filesystem, and every body is lost at the next restart with no error.
        source = (ROOT / "tool-gateway" / "outcomes.py").read_text()
        found = re.search(
            r'^CONTENT_PATH = os\.environ\.get\(\s*"GATEWAY_CONTENT_LOG",\s*\n?\s*"([^"]+)"',
            source, re.M)
        self.assertIsNotNone(found, "outcomes.py no longer names CONTENT_PATH")
        written = found.group(1)
        self.assertTrue(written.startswith(self.MOUNT + "/"), written)
        makefile = (ROOT / "Makefile").read_text()
        script = re.search(r"^define TOOL_CONTENT_PY\n(.*?)^endef$", makefile,
                           re.S | re.M).group(1)
        read = re.search(r'"GATEWAY_CONTENT_LOG", "([^"]+)"', script)
        self.assertIsNotNone(read, "`make tool-content` no longer names its file")
        self.assertEqual(read.group(1), written)

    def test_it_is_not_under_the_volume_the_control_plane_reads(self):
        self.assertFalse(
            (self.MOUNT + "/").startswith(OutcomeStreamWiringTests.MOUNT + "/"))
        self.assertFalse(
            (OutcomeStreamWiringTests.MOUNT + "/").startswith(self.MOUNT + "/"))

    def test_the_gateways_image_creates_the_directory(self):
        dockerfile = (ROOT / "tool-gateway" / "Dockerfile").read_text()
        self.assertRegex(dockerfile, rf"mkdir -p {self.MOUNT}\b")
        self.assertRegex(dockerfile, rf"chmod 1777 {self.MOUNT}\b")


class RestartPolicyTests(unittest.TestCase):
    """`always` on every service docker-compose.yml starts without a profile (the
    `always` services, derived so that a new one is held unlisted), `unless-stopped` on
    the profile-gated ones. The line is not stylistic: the two policies differ in
    exactly one case — whether a container that was down when the daemon stopped comes
    back when it starts — and that case cost this stack its governance authority across
    one ordinary power cycle, silently, with the proxy still up and reporting healthy.

    Asserted rather than left to review because the failure is invisible: a service
    demoted to `unless-stopped` behaves identically until the one reboot where it
    does not come back."""

    def test_the_always_services_come_back(self):
        for service in _file_services("docker-compose.yml"):
            if _profiles_of(service):
                continue
            with self.subTest(service=service):
                self.assertEqual(_restart_of(service), "always")

    def test_the_model_server_honours_a_deliberate_stop(self):
        # Stopping llm-intel to reclaim the shared memory pool is an ordinary
        # operator action, so it must NOT be resurrected by a reboot. This is the
        # other half of the line above — without it, "always everywhere" would
        # satisfy the test above and quietly break a real workflow.
        self.assertEqual(_restart_of("llm-intel"), "unless-stopped")


class GatewayMemoryCapTests(unittest.TestCase):
    """The one infra cap the operator sets: GATEWAY_MEM_LIMIT, by the name compose's
    comment gives it, defaulting to 1280m (DESIGN.md, "Resource limits —
    blast radius, not boundary"). test_a_memory_cap_always_disables_swap holds the two
    keys equal to each other; this holds each to the variable, so both keys at one
    literal, a renamed variable or a changed default fails here though the pair
    still matches."""

    EXPRESSION = "${GATEWAY_MEM_LIMIT:-1280m}"

    def test_both_keys_read_the_one_variable(self):
        # `:-` rather than `-`: an empty value takes the default as an unset one does,
        # so a bare `GATEWAY_MEM_LIMIT=` in .env means 1280m rather than an empty value.
        body = _service("tool-gateway")
        for key in ("mem_limit", "memswap_limit"):
            with self.subTest(key=key):
                self.assertEqual(_scalar(body, key), self.EXPRESSION)


class MemoryCapPlacementTests(unittest.TestCase):
    """Every compose service carries a memory cap, except the llm-* ones, which are
    uncapped by choice and carry none. The blast-radius argument needs every
    infra cap, and a cap on an llm-* service misfires as the comment beside llm-intel
    says. Neither failure shows in review: a lost cap is a missing line, and an added one
    looks like every other service's. The name prefix is the split, so a service
    added to either compose file is held to one side unlisted."""

    def test_only_the_llm_services_are_uncapped(self):
        for svc in _service_names():
            body = _service(svc)
            with self.subTest(service=svc):
                if svc.startswith("llm-"):
                    self.assertEqual(
                        [k for k in ("mem_limit", "memswap_limit") if k in body], [],
                        f"{svc} is uncapped by choice: "
                        'opencode-sandbox/DESIGN.md, "The service is deliberately uncapped"')
                else:
                    self.assertIsNotNone(
                        _scalar(body, "mem_limit"),
                        f"{svc} has no memory cap: "
                        'DESIGN.md, "Resource limits — blast radius, not boundary"')


class EveryServiceHasAHealthcheckTests(unittest.TestCase):
    """Every service in docker-compose.yml declares a healthcheck, the llm-* ones a
    launcher waits on included: DESIGN.md, "Startup ordering — "running" is not
    "ready"". A missing one is silent: `sc_wait_healthy` does not gate a container
    that has none, so a sandbox can start before the service answers."""

    def test_every_service_declares_a_probe(self):
        for service in _file_services("docker-compose.yml"):
            with self.subTest(service=service):
                _probe(service)     # raises, naming the service, when there is no test


class RelayGuardAgreesWithComposeTests(unittest.TestCase):
    """The proxy's relay guard hard-blocks the control subnets by CIDR, and those
    CIDRs are written twice — once as a compose subnet, once as a default in
    ``addon.py``. Renaming or renumbering a network on one side would leave the
    guard pointed at an address range nothing uses, which fails open silently:
    the proxy starts, ``_assert_guard_configured`` passes on a non-empty list, and
    the blocked range is simply the wrong one."""

    def test_the_guard_default_covers_every_control_subnet(self):
        default = re.search(
            r'FORBIDDEN_CIDRS_DEFAULT = "([^"]+)"', ADDON)
        self.assertIsNotNone(default, "could not find the FORBIDDEN_CIDRS default")
        listed = {c.strip() for c in default.group(1).split(",")}
        for network in sorted(_control_networks()):
            with self.subTest(network=network):
                self.assertIn(_subnet_of(network), listed,
                              f"{network}'s subnet is not in the relay guard's default")

    def test_the_tool_bind_guard_names_every_other_enforcers_network(self):
        # The app-side half of the same two-ends problem, and it has to be checked
        # from compose for the same reason: a default pointed at a range nothing
        # uses passes every wildcard test while leaving the claim endpoint bindable
        # on authorize-net. Every other control network is listed; the tool bridge's
        # OWN subnet must not be — that is the address the listener is required to
        # bind.
        default = re.search(
            r'"CONTROL_TOOL_BIND_FORBIDDEN", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the tool bind guard's default")
        listed = {c.strip() for c in default.group(1).split(",")}
        for network in sorted(_control_networks() - {"tool-authorize-net"}):
            with self.subTest(network=network):
                self.assertIn(_subnet_of(network), listed,
                              f"{network}'s subnet is not in the tool bind guard")
        self.assertNotIn(_subnet_of("tool-authorize-net"), listed,
                         "the tool bridge's own subnet is forbidden to the listener "
                         "that is required to bind it")

    def test_the_git_bind_guard_names_every_other_enforcers_network(self):
        default = re.search(
            r'"CONTROL_GIT_BIND_FORBIDDEN", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the git bind guard's default")
        listed = {c.strip() for c in default.group(1).split(",")}
        for network in sorted(_control_networks() - {"git-authorize-net"}):
            with self.subTest(network=network):
                self.assertIn(_subnet_of(network), listed,
                              f"{network}'s subnet is not in the git bind guard")
        self.assertNotIn(_subnet_of("git-authorize-net"), listed,
                         "the git bridge's own subnet is forbidden to the listener "
                         "that is required to bind it")

    def test_the_management_bind_guard_names_every_enforcers_network(self):
        # Same shape for the listener that grants. Every enforcer's network must be
        # listed — the proxy's authorize-net, the gateway's tool-authorize-net, any
        # bridge after them — and control-net must not be, because that is the address
        # the management listener is required to bind.
        default = re.search(
            r'"CONTROL_MANAGE_BIND_FORBIDDEN", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the management bind guard's default")
        listed = {c.strip() for c in default.group(1).split(",")}
        for network in sorted(_control_networks() - {"control-net"}):
            with self.subTest(network=network):
                self.assertIn(_subnet_of(network), listed,
                              f"{network}'s subnet is not in the management bind guard")
        self.assertNotIn(_subnet_of("control-net"), listed,
                         "control-net is forbidden to the listener that is required "
                         "to bind it")

    def test_the_authorize_from_default_is_authorize_net_and_compose_leaves_it_unset(self):
        # Held equal to authorize-net's subnet in compose so renumbering cannot
        # silently lock out the egress proxy (which fails closed with every
        # healthcheck green).
        default = re.search(
            r'"CONTROL_AUTHORIZE_FROM", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the authorize-from default")
        listed = [c.strip() for c in default.group(1).split(",") if c.strip()]
        self.assertEqual(
            listed, [_subnet_of("authorize-net")],
            "CONTROL_AUTHORIZE_FROM default must equal authorize-net's compose subnet")
        self.assertNotIn(
            "CONTROL_AUTHORIZE_FROM", _environment_of("control-plane"),
            "docker-compose.yml must not override CONTROL_AUTHORIZE_FROM")

    def test_no_other_control_network_overlaps_the_authorize_from_default(self):
        # States the allowlist property directly: no other control network overlaps
        # what CONTROL_AUTHORIZE_FROM admits, whether existing or added later.
        default = re.search(
            r'"CONTROL_AUTHORIZE_FROM", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the authorize-from default")
        admitted = [ipaddress.ip_network(c.strip())
                    for c in default.group(1).split(",") if c.strip()]
        overlaps = []
        for network in sorted(_control_networks() - {"authorize-net"}):
            subnet = ipaddress.ip_network(_subnet_of(network))
            for net in admitted:
                if subnet.overlaps(net):
                    overlaps.append(f"{network} ({subnet}) overlaps {net}")
        self.assertEqual(overlaps, [],
                         "CONTROL_AUTHORIZE_FROM overlaps other control network(s): "
                         + "; ".join(overlaps))

    def test_the_manage_from_default_is_the_relays_pin_and_compose_leaves_it_unset(self):
        # Held equal to control-plane-ui's control-net pin, so moving the pin cannot
        # leave every page call refused with every healthcheck green.
        default = re.search(r'"CONTROL_MANAGE_FROM", "([^"]+)"', APP)
        self.assertIsNotNone(default, "could not find the manage-from default")
        listed = [c.strip() for c in default.group(1).split(",") if c.strip()]
        pin = AddressAllocationTests._legs()["control-net"]["control-plane-ui"]
        self.assertEqual(
            listed, [f"{pin}/32"],
            "CONTROL_MANAGE_FROM default must equal control-plane-ui's control-net pin")
        self.assertNotIn(
            "CONTROL_MANAGE_FROM", _environment_of("control-plane"),
            "docker-compose.yml must not override CONTROL_MANAGE_FROM")

    def _assert_from_is_the_enforcers_pin(self, var: str, network: str,
                                          enforcer: str) -> None:
        # Held equal to the enforcer's pin, so moving the pin cannot leave every tool
        # call or fetch refused with every healthcheck green.
        default = re.search(rf'"{var}", "([^"]+)"', APP)
        self.assertIsNotNone(default, f"could not find the {var} default")
        listed = [c.strip() for c in default.group(1).split(",") if c.strip()]
        self.assertEqual(
            listed, [f"{_pin(enforcer, network)}/32"],
            f"{var} default must equal {enforcer}'s {network} pin")
        self.assertNotIn(var, _environment_of("control-plane"),
                         f"docker-compose.yml must not override {var}")

    def test_the_tool_from_default_is_the_gateways_pin_and_compose_leaves_it_unset(self):
        self._assert_from_is_the_enforcers_pin(
            "CONTROL_TOOL_FROM", "tool-authorize-net", "tool-gateway")

    def test_the_git_from_default_is_the_git_services_pin_and_compose_leaves_it_unset(self):
        self._assert_from_is_the_enforcers_pin(
            "CONTROL_GIT_FROM", "git-authorize-net", "git-service")

    def _assert_pool_inside_subnet(self, network: str) -> None:
        subnet = ipaddress.ip_network(_subnet_of(network))
        pool = ipaddress.ip_network(_pool_of(network))
        self.assertTrue(pool.subnet_of(subnet), f"{pool} is not inside {subnet}")
        self.assertNotEqual(pool, subnet,
                            "the pool is the whole subnet, pinned members and all")
        gateway = _ipam_of(network, "gateway")
        self.assertIsNotNone(gateway, f"{network} leaves its gateway to Docker")
        self.assertIn(ipaddress.ip_address(gateway), subnet)
        self.assertNotIn(ipaddress.ip_address(gateway), pool)

    def _assert_no_pin_in_pool(self, network: str) -> None:
        pool = ipaddress.ip_network(_pool_of(network))
        pinned = AddressAllocationTests._legs()[network]
        self.assertTrue(any(pinned.values()), f"found no pin on {network} to check")
        for svc, addr in pinned.items():
            with self.subTest(service=svc):
                self.assertIsNotNone(addr, f"{svc} floats on {network}")
                self.assertNotIn(ipaddress.ip_address(addr), pool,
                                 f"{svc} pins {addr}, inside {network}'s pool {pool}")

    def test_the_agent_network_declares_a_sandbox_pool_inside_its_subnet(self):
        # The pool is what makes "a sandbox" a range: Docker draws dynamic addresses
        # from it alone. The gateway is pinned outside it because an unset one may be
        # taken from the pool, putting the host-side bridge in the agent's class.
        self._assert_pool_inside_subnet("sandbox-net")

    def test_no_pin_on_the_agent_network_is_in_the_sandbox_pool(self):
        # The guard the class and the lifeline rest on: a pinned address is infra (the
        # proxy, the tool gateway, the llm), and one pinned into the pool would be
        # decided as the agent and take its lifeline.
        self._assert_no_pin_in_pool("sandbox-net")

    def test_the_mcp_network_declares_a_pool_inside_its_subnet(self):
        # Dynamic containers on mcp-net (make mcp-tools, extension probes, an
        # out-of-catalogue copy that forgot its pin) draw from ip_range alone, and
        # the gateway is pinned outside it so Docker does not take it from the pool.
        self._assert_pool_inside_subnet("mcp-net")

    def test_no_pin_on_the_mcp_network_is_in_the_pool(self):
        # Keeps a dynamic container from taking a stopped server's pinned address
        # (which would audit its egress under that server's IP or block restart).
        self._assert_no_pin_in_pool("mcp-net")

    def test_the_mcp_pool_is_disjoint_from_the_out_of_catalogue_block(self):
        # Out-of-catalogue servers pin inside RESERVED_BLOCK, which compose tests
        # cannot see; keeping the pool disjoint stops dynamic tenants colliding there.
        pool = ipaddress.ip_network(_pool_of("mcp-net"))
        self.assertFalse(
            pool.overlaps(RESERVED_BLOCK),
            f"mcp-net pool {pool} overlaps RESERVED_BLOCK {RESERVED_BLOCK}")

    def test_the_mcp_pool_is_the_one_the_header_states(self):
        found = _MCP_POOL_LINE.findall(COMPOSE_TEXTS["mcp-servers.yml"])
        self.assertEqual(found, [_pool_of("mcp-net")],
                         "mcp-servers.yml's allocation header states the mcp-net pool "
                         "once, equal to compose's ip_range")

    def test_the_lifeline_range_is_the_sandbox_pool(self):
        # Same two-ends-no-compiler problem as the guard above, opposite sign: this
        # CIDR decides who KEEPS a grant rather than who is refused one. Pointed at
        # a subnet nothing uses it fails safe but silently — the lifeline stops
        # working for the agent and every Anthropic call starts depending on the
        # control plane being up, which looks like an outage, not a config error.
        # Pointed at too WIDE a range it hands the local allow to mcp-net, which is
        # the thing _is_lifeline exists to prevent, and at sandbox-net's whole subnet it
        # hands it to the llm and the tool gateway.
        default = re.search(r'"EGRESS_LIFELINE_CIDRS",\s*\n?\s*"([^"]+)"', ADDON)
        self.assertIsNotNone(default, "could not find the LIFELINE_CIDRS default")
        listed = {c.strip() for c in default.group(1).split(",")}
        self.assertEqual(listed, {_pool_of("sandbox-net")})
        override = _environment_of("egress-proxy").get("EGRESS_LIFELINE_CIDRS")
        if override is not None:
            self.assertEqual({c.strip() for c in override.split(",")},
                             {_pool_of("sandbox-net")},
                             "compose overrides EGRESS_LIFELINE_CIDRS with another range")

    def test_no_other_network_is_inside_the_lifeline_range(self):
        # The assertion the one above cannot make on its own: equality with
        # sandbox-net's pool is only meaningful while no other network is a
        # subnet of it. mcp-net is the one this matters for today.
        default = re.search(r'"EGRESS_LIFELINE_CIDRS",\s*\n?\s*"([^"]+)"', ADDON)
        lifeline = [ipaddress.ip_network(c.strip())
                    for c in default.group(1).split(",")]
        for network in sorted(_control_networks() | {"mcp-net", "git-egress-net"}):
            subnet = ipaddress.ip_network(_subnet_of(network))
            for granted in lifeline:
                self.assertFalse(
                    subnet.subnet_of(granted),
                    f"{network} sits inside the permanent lifeline's client range")

    def test_every_client_class_range_is_a_real_compose_range(self):
        # Third instance of the same two-ends-no-compiler problem, and the one with
        # the quietest failure. A class range that matches no network places nobody:
        # its clients fall through to UNCLASSIFIED, match no rule, and are HELD — so
        # a renumbered subnet does not break governance, it makes every request from
        # that population wait for a human who has no idea why they are being asked.
        default = re.search(
            r'CLIENT_CLASSES_DEFAULT = "([^"]+)"', POLICY)
        self.assertIsNotNone(default, "could not find the CLIENT_CLASSES default")
        subnets = {_subnet_of(n) for n in ("sandbox-net", "mcp-net", "control-net",
                                           "authorize-net", "tool-authorize-net",
                                           "git-egress-net")}
        subnets.add(_pool_of("sandbox-net"))
        mapped = {}
        for entry in default.group(1).split(","):
            name, _, cidr = entry.partition("=")
            self.assertIn(cidr.strip(), subnets,
                          f"client class {name!r} maps to {cidr!r}, which is not a "
                          f"subnet or ip_range any network in compose declares")
            mapped[name.strip()] = cidr.strip()
        # The three populations the egress proxy actually serves, each named. The
        # proxy has a leg on each, so each reaches /authorize and each must be
        # placeable — an unmapped one is the union-of-needs problem returning by
        # omission. The agent's is the pool, not the subnet, so the infra pinned below
        # it is in no class: never decided as the agent. The git service's is
        # the network it dials the proxy over, not its sandbox-net address.
        self.assertEqual(mapped, {"sandbox": _pool_of("sandbox-net"),
                                  "mcp": _subnet_of("mcp-net"),
                                  "git": _subnet_of("git-egress-net")})

    def test_the_class_ranges_do_not_overlap(self):
        # First match wins, so an overlap would silently place one network's clients
        # in another's class and decide their requests under rules written for
        # somebody else — least privilege inverted rather than merely weakened.
        default = re.search(r'CLIENT_CLASSES_DEFAULT = "([^"]+)"', POLICY)
        nets = [(e.split("=")[0], ipaddress.ip_network(e.split("=")[1]))
                for e in default.group(1).split(",")]
        for i, (name_a, a) in enumerate(nets):
            for name_b, b in nets[i + 1:]:
                self.assertFalse(a.overlaps(b),
                                 f"client classes {name_a} and {name_b} overlap")

    def test_the_agents_class_is_the_one_the_lifeline_is_scoped_to(self):
        # Two independent client checks — the proxy's local lifeline allow and the
        # control plane's rule scoping — and they have to be about the same network,
        # because both derive from the same sentence: only sandbox-net runs the agent.
        # Drifting apart would mean the population that keeps the Anthropic lifeline
        # is not the population the agent's own rules were written for.
        classes = re.search(r'CLIENT_CLASSES_DEFAULT = "([^"]+)"', POLICY).group(1)
        lifeline = re.search(
            r'"EGRESS_LIFELINE_CIDRS",\s*\n?\s*"([^"]+)"', ADDON).group(1)
        agent_range = dict(e.split("=") for e in classes.split(","))["sandbox"]
        self.assertEqual({agent_range}, {c.strip() for c in lifeline.split(",")})

    def test_the_networks_the_guard_blocks_are_internal(self):
        # An internal bridge has no route off-box. Every control network must be one,
        # or the control plane itself would gain egress. mcp-net is here for the same
        # reason wearing a different hat: its internal-ness is what makes the egress
        # proxy an MCP server container's only way off-box, so a server that ignores
        # HTTPS_PROXY gets an error instead of quietly going direct (NOTES.md, "An MCP
        # server container really does honour `HTTPS_PROXY`") — from a container
        # holding a write-capable credential. Placement is that boundary;
        # nothing inside those containers enforces it.
        control = _control_networks()
        for network in sorted(control | {"sandbox-net", "mcp-net", "git-egress-net"}):
            with self.subTest(network=network):
                leg = " (a leg of the control plane)" if network in control else ""
                self.assertTrue(_is_internal(network),
                                f"network {network}{leg} is not internal: true")


def _refused_client_pins() -> set[str]:
    """Every address the egress proxy must refuse whatever policy says, from compose:
    each service's pin on each network it shares with the proxy, but the catalogue's
    servers and the legs EGRESS_CLIENT_LEGS names."""
    pins = set()
    for svc in _service_names():
        if svc == "egress-proxy" or svc in _mcp_service_names():
            continue
        for net in _raw_networks(svc) & _networks_of("egress-proxy"):
            if (svc, net) in EGRESS_CLIENT_LEGS:
                continue
            pin = _pin(svc, net)
            if pin is None:
                raise AssertionError(f"{svc} floats on {net}, so no address refuses it")
            pins.add(f"{pin}/32")
    return pins


#: The legs outside the MCP catalogue whose service does need egress, as (service,
#: network). A service newly on one of the proxy's networks belongs here or in the
#: addon's REFUSED_CLIENTS_DEFAULT.
EGRESS_CLIENT_LEGS = {("git-service", "git-egress-net")}


class RefusedClientsAgreeWithComposeTests(unittest.TestCase):
    """The proxy refuses infra by address, and each address is written twice: a pin
    in compose, an entry in the setting in force, ``addon.py``'s default or compose's
    override of it. Renumbering one side alone would put a service that needs no egress
    back to policy."""

    RULE = "test_the_setting_in_force_is_every_infra_pin_on_the_proxys_networks"
    #: An mcp-net address nothing pins.
    MOVED = "172.28.0.9"

    def test_the_setting_in_force_is_every_infra_pin_on_the_proxys_networks(self):
        value = _environment_of("egress-proxy").get("EGRESS_REFUSED_CLIENTS")
        source = "compose's override"
        if value is None:
            default = re.search(r'REFUSED_CLIENTS_DEFAULT = \(([^)]*)\)', ADDON)
            self.assertIsNotNone(default, "could not find REFUSED_CLIENTS_DEFAULT")
            value = "".join(re.findall(r'"([^"]*)"', default.group(1)))
            source = "addon.py's default"
        self.assertEqual({c.strip() for c in value.split(",")}, _refused_client_pins(),
                         f"EGRESS_REFUSED_CLIENTS, from {source}, is not every infra "
                         "pin on the proxy's networks")

    def _failure_with(self, override: str | None, moved: bool) -> str | None:
        """The rule's failure, or None, with ``override`` as compose's only override of
        the setting and, if ``moved``, the task registry's pin at MOVED."""
        name = "docker-compose.yml"
        edits = [lambda text: re.sub(r"      EGRESS_REFUSED_CLIENTS:.*\n", "", text)]
        if moved:
            edits.append(_swap(f"        ipv4_address: {_pin('tasks', 'mcp-net')}\n",
                               f"        ipv4_address: {self.MOVED}\n"))
        if override is not None:
            url = "      EGRESS_CONTROL_PLANE_URL: http://control-plane:8091\n"
            edits.append(_swap(url,
                               f'{url}      EGRESS_REFUSED_CLIENTS: "{override}"\n'))
        text = _edits(*edits)(COMPOSE_TEXTS[name])
        self.assertEqual(_form_violations(name, text), [])
        with mock.patch.dict(COMPOSE_TEXTS, {name: text}):
            return _failure(type(self), self.RULE)

    def test_a_compose_override_is_held_to_the_pins_in_the_defaults_place(self):
        pins = ",".join(sorted(_refused_client_pins()))
        moved = pins.replace(f"{_pin('tasks', 'mcp-net')}/32", f"{self.MOVED}/32")
        self.assertNotEqual(pins, moved)
        self.assertIsNone(self._failure_with(moved, moved=True))
        for case, override, move in (("moved pins, no override", None, True),
                                     ("moved pins, stale override", pins, True),
                                     ("wrong override", moved, False),
                                     ("empty override", "", False)):
            with self.subTest(case=case):
                failure = self._failure_with(override, moved=move)
                self.assertIsNotNone(failure, f"{case} passes")
                self.assertIn("EGRESS_REFUSED_CLIENTS", failure)

    def test_each_named_egress_client_leg_is_one_compose_has(self):
        for svc, net in EGRESS_CLIENT_LEGS:
            with self.subTest(service=svc, network=net):
                self.assertIn(net, _networks_of("egress-proxy"))
                self.assertIsNotNone(_pin(svc, net))


class ControlNetworksAreDerivedTests(unittest.TestCase):
    """The guard tests above read the control networks from compose
    (``_control_networks``), so a network added there fails each guard's test until
    the guard lists it. Held here by mutating compose alone: a guard test that went
    back to a written list would pass the mutant. Each existing control network is
    then moved, and made non-internal, one at a time: a loop that leaves one out
    passes the added network but not those. The networks those tests check beside the
    derived set (sandbox-net, mcp-net) are held by mutating one at a time."""

    #: An invented control network, on a subnet no network uses, with the
    #: control plane pinned on it.
    NETWORK = "widgets-authorize-net"
    TOOL_LEG = "      tool-authorize-net:\n        ipv4_address: 172.27.0.2\n"
    TOOL_SUBNET = "        - subnet: 172.27.0.0/24\n"
    #: The tests that must fail on a control network their guard misses, each by its
    #: class, with the one network the test leaves out, if any.
    GUARDS: ClassVar[tuple[tuple[type[unittest.TestCase], str, str | None], ...]] = (
        (RelayGuardAgreesWithComposeTests,
         "test_the_guard_default_covers_every_control_subnet", None),
        (RelayGuardAgreesWithComposeTests,
         "test_the_tool_bind_guard_names_every_other_enforcers_network",
         "tool-authorize-net"),
        (RelayGuardAgreesWithComposeTests,
         "test_the_git_bind_guard_names_every_other_enforcers_network",
         "git-authorize-net"),
        (RelayGuardAgreesWithComposeTests,
         "test_the_management_bind_guard_names_every_enforcers_network", "control-net"),
        (GatewayPlacementTests,
         "test_the_bind_guard_names_every_network_the_agent_surface_must_not_reach", None),
        (ControlPlaneBindTests,
         "test_every_probed_control_plane_address_is_one_compose_pins", None),
        (ControlPlaneBindTests, "test_every_relay_probe_has_an_ipv4_mapped_twin", None),
        (ControlPlaneBindTests,
         "test_every_control_network_is_relay_probed_as_a_dotted_quad", None),
    )
    #: The boundary-check.sh loops those guards read, each by its variable, with its
    #: guard and the word it probes a network's pin with, as written in the source.
    PROBE_LOOPS: ClassVar[tuple[tuple[str, str, Callable[[str, str], str]], ...]] = (
        ("target", "test_every_probed_control_plane_address_is_one_compose_pins",
         lambda net, pin: f"{pin}:{CONTROL_NETWORK_PORTS[net]}"),
        ("mapped", "test_every_relay_probe_has_an_ipv4_mapped_twin",
         lambda _net, pin: f'"[::ffff:{pin}]"'),
        ("cpip_addr", "test_every_control_network_is_relay_probed_as_a_dotted_quad",
         lambda _net, pin: pin),
    )
    #: Where ``renumbered`` moves a control network: a range no network uses, inside
    #: the lifeline's client range (sandbox-net's pool), so the lifeline-range test
    #: fails on it too.
    SPARE_SUBNET, SPARE_BASE = "172.30.0.192/26", "172.30.0.192"

    def mutant(self, subnet: str = "172.20.0.0/24",
               pin: str = "172.20.0.2") -> Callable[[str], str]:
        return _edits(
            _swap(self.TOOL_SUBNET,
                  f"{self.TOOL_SUBNET}  {self.NETWORK}:\n    name: {self.NETWORK}\n"
                  "    driver: bridge\n    internal: true\n"
                  f"    ipam:\n      config:\n        - subnet: {subnet}\n"),
            _swap(self.TOOL_LEG,
                  f"{self.TOOL_LEG}      {self.NETWORK}:\n        ipv4_address: {pin}\n"))

    def renumbered(self, network: str) -> Callable[[str], str]:
        """An edit moving a /24 control network to the spare range: its subnet, and
        every address in it (pins, binds, URLs), each keeping its host offset."""
        subnet = _subnet_of(network)
        if not subnet.endswith(".0/24"):
            raise AssertionError(f"the mutant no longer applies: {network} is {subnet}")
        prefix = subnet.removesuffix(".0/24")
        base = ipaddress.ip_address(self.SPARE_BASE)

        def edit(text: str) -> str:
            text = _swap(f"        - subnet: {subnet}\n",
                         f"        - subnet: {self.SPARE_SUBNET}\n")(text)
            moved, count = re.subn(rf"(?<![\d.]){re.escape(prefix)}\.(\d+)(?![\d.])",
                                   lambda m: str(base + int(m[1])), text)
            if not count:
                raise AssertionError(f"the mutant no longer applies: no {prefix}.x address")
            return moved
        return edit

    def failure_with(self, edit: Callable[[str], str], cls: type[unittest.TestCase],
                     method: str) -> str | None:
        """The failure message of a test run against an edited docker-compose.yml,
        or None if it passes."""
        name = "docker-compose.yml"
        text = edit((ROOT / name).read_text())
        self.assertEqual(_form_violations(name, text), [])
        with mock.patch.dict(COMPOSE_TEXTS, {name: text}):
            return _failure(cls, method)

    def test_a_new_control_network_fails_every_guard_until_listed(self):
        for cls, method, _excluded in self.GUARDS:
            with self.subTest(test=method):
                failure = self.failure_with(self.mutant(), cls, method)
                self.assertIsNotNone(failure, f"{method} passes a control network "
                                              f"no guard lists")
                self.assertIn(self.NETWORK, failure)

    def test_renumbering_authorize_net_fails_the_authorize_from_guard(self):
        failure = self.failure_with(
            self.renumbered("authorize-net"), RelayGuardAgreesWithComposeTests,
            "test_the_authorize_from_default_is_authorize_net_and_compose_leaves_it_unset")
        self.assertIsNotNone(failure, "renumbered authorize-net passes")
        self.assertIn("authorize-net", failure)

    def test_the_manage_from_guard_fails_on_each_way_to_drift(self):
        cls = RelayGuardAgreesWithComposeTests
        method = ("test_the_manage_from_default_is_the_relays_pin_and_compose_"
                  "leaves_it_unset")
        moved = self.failure_with(self.renumbered("control-net"), cls, method)
        self.assertIsNotNone(moved, "a moved relay pin passes")
        self.assertIn("control-net pin", moved)
        wider = self.failure_in_source(
            "APP", '"CONTROL_MANAGE_FROM", "172.31.0.10/32"',
            '"CONTROL_MANAGE_FROM", "172.31.0.0/24"', cls, method)
        self.assertIsNotNone(wider, "a default of the whole subnet passes")
        self.assertIn("control-net pin", wider)
        overridden = self.failure_with(
            _swap("      CONTROL_MANAGE_BIND: 172.31.0.2\n",
                  "      CONTROL_MANAGE_BIND: 172.31.0.2\n"
                  "      CONTROL_MANAGE_FROM: 172.31.0.0/24\n"), cls, method)
        self.assertIsNotNone(overridden, "a compose override passes")
        self.assertIn("must not override", overridden)

    def test_each_enforcer_from_guard_fails_on_each_way_to_drift(self):
        cls = RelayGuardAgreesWithComposeTests
        cases = (
            ("CONTROL_TOOL", "tool-authorize-net", "172.27.0",
             "test_the_tool_from_default_is_the_gateways_pin_and_compose_leaves_it_unset"),
            ("CONTROL_GIT", "git-authorize-net", "172.23.0",
             "test_the_git_from_default_is_the_git_services_pin_and_compose_"
             "leaves_it_unset"),
        )
        for var, network, prefix, method in cases:
            bind = f"      {var}_BIND: {prefix}.2\n"
            drifts = (
                ("bridge renumbered", f"{network} pin",
                 self.failure_with(self.renumbered(network), cls, method)),
                ("default widened", f"{network} pin",
                 self.failure_in_source(
                     "APP", f'"{var}_FROM", "{prefix}.3/32"',
                     f'"{var}_FROM", "{prefix}.0/24"', cls, method)),
                ("override added", "must not override",
                 self.failure_with(
                     _swap(bind, f"{bind}      {var}_FROM: {prefix}.0/24\n"),
                     cls, method)),
            )
            for drift, says, failure in drifts:
                with self.subTest(variable=f"{var}_FROM", drift=drift):
                    self.assertIsNotNone(failure, f"{drift} passes")
                    self.assertIn(says, failure)

    def test_widening_authorize_from_fails_the_overlap_guard(self):
        failure = self.failure_in_source(
            "APP", '"CONTROL_AUTHORIZE_FROM", "172.29.0.0/24"',
            '"CONTROL_AUTHORIZE_FROM", "172.16.0.0/12"',
            RelayGuardAgreesWithComposeTests,
            "test_no_other_control_network_overlaps_the_authorize_from_default")
        self.assertIsNotNone(failure, "widened CONTROL_AUTHORIZE_FROM passes")
        for network in sorted(_control_networks() - {"authorize-net"}):
            self.assertIn(network, failure)

    def test_a_new_control_network_passes_the_authorize_from_guards(self):
        # CONTROL_AUTHORIZE_FROM is an allowlist, so an invented fourth network is
        # refused by construction and needs no listing in the default.
        for method in (
            "test_the_authorize_from_default_is_authorize_net_and_compose_leaves_it_unset",
            "test_no_other_control_network_overlaps_the_authorize_from_default",
        ):
            with self.subTest(test=method):
                failure = self.failure_with(
                    self.mutant(), RelayGuardAgreesWithComposeTests, method)
                self.assertIsNone(failure, f"{method} failed on an unrelated network: "
                                           f"{failure}")

    def test_a_new_control_network_in_the_lifeline_range_fails_it(self):
        # The lifeline-range test, apart: only a network inside the range can fail
        # it, and the one above is placed where no network is.
        spare = ipaddress.ip_address(self.SPARE_BASE) + 2
        failure = self.failure_with(self.mutant(self.SPARE_SUBNET, str(spare)),
                                    RelayGuardAgreesWithComposeTests,
                                    "test_no_other_network_is_inside_the_lifeline_range")
        self.assertIsNotNone(failure, "a control network in the lifeline range passes")
        self.assertIn(self.NETWORK, failure)

    def test_a_lifeline_override_must_be_the_sandbox_pool(self):
        url = "      EGRESS_CONTROL_PLANE_URL: http://control-plane:8091\n"

        def overridden(cidr: str) -> str | None:
            return self.failure_with(
                _swap(url, f"{url}      EGRESS_LIFELINE_CIDRS: {cidr}\n"),
                RelayGuardAgreesWithComposeTests,
                "test_the_lifeline_range_is_the_sandbox_pool")
        failure = overridden(_subnet_of("sandbox-net"))
        self.assertIsNotNone(failure, "an override of the whole subnet passes")
        self.assertIn("compose overrides EGRESS_LIFELINE_CIDRS", failure)
        self.assertIsNone(overridden(_pool_of("sandbox-net")))

    def test_each_moved_control_network_fails_every_guard_but_its_exclusion(self):
        lifeline = (RelayGuardAgreesWithComposeTests,
                    "test_no_other_network_is_inside_the_lifeline_range", None)
        for network in sorted(_control_networks()):
            for cls, method, excluded in (*self.GUARDS, lifeline):
                with self.subTest(network=network, test=method):
                    failure = self.failure_with(self.renumbered(network), cls, method)
                    if network == excluded:
                        self.assertIsNone(failure, f"{method} fails on the network "
                                                   f"it leaves out")
                    else:
                        self.assertIsNotNone(failure, f"{method} passes {network} moved "
                                                      f"where no guard lists it")
                        self.assertIn(network, failure)

    def test_each_control_network_made_non_internal_fails_the_internal_test(self):
        for network in sorted(_control_networks()):
            with self.subTest(network=network):
                external = _swap(f"    name: {network}\n    driver: bridge\n"
                                 "    internal: true\n",
                                 f"    name: {network}\n    driver: bridge\n")
                failure = self.failure_with(
                    external, RelayGuardAgreesWithComposeTests,
                    "test_the_networks_the_guard_blocks_are_internal")
                self.assertIsNotNone(failure, f"a non-internal {network} passes")
                self.assertIn(f"{network} (a leg of the control plane) is not internal",
                              failure)

    def test_a_listed_port_does_not_stand_in_for_a_probe(self):
        # With the port written in, the network is still unprobed: the probe loop
        # must run over the derived networks, not stop at the port map's equality.
        with mock.patch.dict(CONTROL_NETWORK_PORTS, {self.NETWORK: TOOL_PORT + 1}):
            failure = self.failure_with(
                self.mutant(), ControlPlaneBindTests,
                "test_every_probed_control_plane_address_is_one_compose_pins")
        self.assertIsNotNone(failure, "a control network with a port and no probe passes")
        self.assertIn(f"probe {self.NETWORK}", failure)

    def test_a_non_internal_control_plane_leg_fails_the_internal_test(self):
        egress_leg = _swap(self.TOOL_LEG,
                           f"{self.TOOL_LEG}      egress-net:\n        priority: 100\n")
        failure = self.failure_with(egress_leg, RelayGuardAgreesWithComposeTests,
                                    "test_the_networks_the_guard_blocks_are_internal")
        self.assertIsNotNone(failure, "a control-plane leg off an internal network passes")
        self.assertIn("egress-net (a leg of the control plane) is not internal", failure)

    def test_a_non_internal_agent_network_fails_without_naming_the_control_plane(self):
        # The other half of the message: sandbox-net is checked beside the control
        # networks, and is not one.
        external = _swap("    name: sandbox-net\n    driver: bridge\n    internal: true\n",
                         "    name: sandbox-net\n    driver: bridge\n")
        failure = self.failure_with(external, RelayGuardAgreesWithComposeTests,
                                    "test_the_networks_the_guard_blocks_are_internal")
        self.assertIsNotNone(failure, "a non-internal sandbox-net passes")
        self.assertIn("network sandbox-net is not internal", failure)

    def failure_in_source(self, source: str, old: str, new: str,
                          cls: type[unittest.TestCase], method: str) -> str | None:
        """The failure message of a test run against a guard's source with ``old``
        replaced, or None if it passes."""
        text = _swap(old, new)(globals()[source])
        with mock.patch.dict(globals(), {source: text}):
            return _failure(cls, method)

    def test_a_probe_dropped_from_its_loop_fails_its_guard(self):
        # The loop alone loses the word; a comment line above it names the same
        # literal, so a guard reading the whole file would pass the mutant.
        for var, method, word_of in self.PROBE_LOOPS:
            loop = _boundary_loop_source(var)
            indent = loop[:len(loop) - len(loop.lstrip())]
            for net in sorted(_control_networks()):
                with self.subTest(loop=var, network=net):
                    word = word_of(net, _pin("control-plane", net))
                    dropped, count = re.subn(rf" {re.escape(word)}(?=[ ;\\])", "", loop)
                    if count != 1:
                        raise AssertionError(f"the mutant no longer applies: {word} is "
                                             f"in the {var} loop {count} times")
                    failure = self.failure_in_source(
                        "BOUNDARY", loop, f"{indent}# probes {word}\n{dropped}",
                        ControlPlaneBindTests, method)
                    self.assertIsNotNone(failure, f"{method} passes {net} dropped from "
                                                  f"the {var} loop")
                    self.assertIn(net, failure)

    def test_mcp_net_stays_beside_the_control_networks(self):
        # The two tests that check mcp-net with the derived set: dropping it from
        # their loops would pass every compose mutant above.
        for source, old, new, cls, method in (
                ("GATEWAY_SRC", '"172.28.0.0/24,', '"', GatewayPlacementTests,
                 "test_the_bind_guard_names_every_network_the_agent_surface_must_not_reach"),
                ("ADDON", '"172.30.0.128/25")', '"172.30.0.128/25,172.28.0.0/24")',
                 RelayGuardAgreesWithComposeTests,
                 "test_no_other_network_is_inside_the_lifeline_range")):
            with self.subTest(test=method):
                failure = self.failure_in_source(source, old, new, cls, method)
                self.assertIsNotNone(failure, f"{method} no longer checks mcp-net")
                self.assertIn("mcp-net", failure)

    def test_a_reader_that_sees_no_control_net_raises(self):
        for legs in (set(), {"authorize-net", "tool-authorize-net"}):
            with self.subTest(legs=sorted(legs)), \
                    mock.patch(f"{__name__}._networks_of", return_value=legs), \
                    self.assertRaisesRegex(AssertionError, "no control-net leg"):
                _control_networks()


class ControlPlaneModulesAreShippedTests(unittest.TestCase):
    """Every module ``app.py`` sits beside is COPYed into the image.

    Same shape as the rest of this file — two ends with no compiler between them.
    ``app.py`` imports its siblings by plain name, which the unit suite satisfies
    from the source tree, so a module that no ``COPY`` line mentions passes every
    test here and then raises ``ImportError`` the moment the container starts. The
    build cannot catch it either: a missing COPY is a file that is simply absent,
    not an error.

    Asserted over the DIRECTORY rather than a list, so adding the sixth module is
    what trips it — a list would have to be remembered in the same breath as the
    COPY line it exists to compensate for."""

    CP_DIR: ClassVar[Path] = ROOT / "control-plane"
    DOCKERFILE: ClassVar[str] = (ROOT / "control-plane" / "Dockerfile").read_text()

    def test_every_sibling_module_has_a_copy_line(self):
        for path in sorted(self.CP_DIR.glob("*.py")):
            with self.subTest(module=path.name):
                self.assertIn(f"COPY control-plane/{path.name} ", self.DOCKERFILE,
                              f"{path.name} sits next to app.py but no COPY line "
                              f"puts it in the image — it would ImportError at "
                              f"container start")


class ToolGatewayModulesAreShippedTests(unittest.TestCase):
    """Every module the tool gateway's ``app.py`` sits beside is COPYed into its
    image, for ``ControlPlaneModulesAreShippedTests``'s reason.

    The gateway builds from its own directory, so its COPY sources resolve against
    the context compose names, not the repo root; both come from compose here. The
    Dockerfile is read through ``_copy_sources``, as the builder reads it, so a
    commented-out COPY ships nothing and one split across lines still ships its
    file. It is read in the test rather than on the class: ``CopyFormError`` on a
    form the reader cannot resolve then errors this test, not the module's import."""

    GW_DIR: ClassVar[Path] = ROOT / "tool-gateway"

    def test_every_sibling_module_has_a_copy_line(self):
        build = _build_of("tool-gateway")
        context = posixpath.normpath(build["context"])
        dockerfile = posixpath.normpath(
            posixpath.join(context, build.get("dockerfile", "Dockerfile")))
        shipped = set(_copy_sources((ROOT / dockerfile).read_text(), dockerfile, context))
        modules = [p for p in sorted(self.GW_DIR.glob("*.py"))
                   if not p.name.startswith("test_")]
        self.assertIn("app.py", [p.name for p in modules],
                      f"no app.py in {self.GW_DIR}: the glob would check nothing")
        for path in modules:
            with self.subTest(module=path.name):
                self.assertIn(path.relative_to(ROOT).as_posix(), shipped,
                              f"{path.name} sits next to app.py but no COPY line in "
                              f"{dockerfile} puts it in the image — it would "
                              f"ImportError at container start")


class BackupToolTargetsAgreeTests(unittest.TestCase):
    """`make backup` / `make restore` reach the store through `docker run`, so the
    image, the volume and the mount path are ARGUMENTS rather than things compose
    hands them — three names restated in the Makefile that compose owns.

    They are the only place in the repo where compose's own identifiers are spelled
    out somewhere compose never reads, which is what makes this the file's usual
    shape: two ends, no compiler between them. Renaming the volume in compose leaves
    both targets pointed at a name docker will happily CREATE as an empty volume, so
    the drift does not fail loudly — `backup` reports there is nothing to back up,
    and a `restore` into it succeeds against a store nothing serves."""

    MAKEFILE: ClassVar[str] = (ROOT / "Makefile").read_text()

    def _make_var(self, name: str) -> str:
        m = re.search(rf"^{name}\s*:?=\s*(\S+)", self.MAKEFILE, re.M)
        self.assertIsNotNone(m, f"no {name} in the Makefile — renamed or removed")
        return m.group(1)

    def test_the_image_is_the_one_compose_builds(self):
        self.assertEqual(_scalar(_service("control-plane"), "image"),
                         self._make_var("CONTROL_IMAGE"))

    def test_the_volume_is_the_one_compose_names(self):
        # The top-level volume's `name:`, not its key: `name:` is what docker sees,
        # and it is what `docker run -v` has to be given.
        self.assertEqual(_volume_name("control-state"), self._make_var("CONTROL_VOLUME"))

    def test_the_mount_path_is_where_the_service_mounts_it(self):
        # Where the app looks for the store (store.DB_PATH's default is under it), so
        # a `docker run` that mounts the volume anywhere else backs up an empty
        # directory and reports success.
        mounts = [m for m in _mount_spellings("control-plane")
                  if m.startswith("control-state:")]
        self.assertEqual(len(mounts), 1, "control-plane's control-state mount moved")
        path = mounts[0].split(":", 1)[1]
        self.assertIn(f"-v $(CONTROL_VOLUME):{path}", self.MAKEFILE,
                      f"compose mounts the store at {path}; the Makefile's "
                      f"`docker run` mounts it somewhere else")

    def test_the_run_container_joins_no_network(self):
        # Not a preference. control-plane pins its addresses on both its networks, so
        # a second container that joins them collides with the running one — which is
        # the bug these targets shipped with. The store is reached through the volume;
        # nothing about that needs a route.
        m = re.search(r"^CONTROL_TOOL\s*=\s*(.*(?:\\\n.*)*)", self.MAKEFILE, re.M)
        self.assertIsNotNone(m, "no CONTROL_TOOL in the Makefile — renamed or removed")
        self.assertIn("--network none", m.group(1))


class AppPortDefaultsAgreeTests(unittest.TestCase):
    """Close the third edge of the port triangle. The constants above are checked
    against compose, and compose sets NEITHER ``CONTROL_AUTHORIZE_PORT`` nor
    ``CONTROL_MANAGE_PORT`` — so the APP's own defaults are the deployed ports, yet
    nothing asserted they still match. A drift there would pass every
    compose-vs-literal check here while the healthcheck (which hardcodes 8091) and the
    proxy failed at deploy. Text-parsed, to keep this file free of the app import (see
    the module docstring)."""

    def _default(self, name: str) -> int:
        m = re.search(rf'{name}",\s*"(\d+)"', APP)
        self.assertIsNotNone(m, f"no default for {name} in control-plane/app.py")
        return int(m.group(1))

    def test_authorize_port_default_matches_compose(self):
        self.assertEqual(self._default("CONTROL_AUTHORIZE_PORT"), AUTHORIZE_PORT)

    def test_manage_port_default_matches_compose(self):
        self.assertEqual(self._default("CONTROL_MANAGE_PORT"), MANAGE_PORT)

    def test_tool_port_default_matches_compose(self):
        # Compose sets no port for this listener either, so the app's default is the
        # deployed one — and it is what boundary-check.sh probes by literal.
        self.assertEqual(self._default("CONTROL_TOOL_PORT"), TOOL_PORT)

    def test_git_port_default_matches_compose(self):
        # Compose sets no port for this listener either, so the app's default is the
        # deployed one — and it is what boundary-check.sh probes by literal.
        self.assertEqual(self._default("CONTROL_GIT_PORT"), GIT_PORT)

    def test_the_four_listeners_have_four_distinct_ports(self):
        # ``_assert_listeners_separated`` refuses a shared port at startup; this is
        # the same property read off the shipped defaults, so a collision is a failed
        # test rather than a container that will not boot.
        ports = {self._default(f"CONTROL_{name}_PORT")
                 for name in ("AUTHORIZE", "MANAGE", "TOOL", "GIT")}
        self.assertEqual(len(ports), 4, ports)


class NoAppServesFastApiDocsTests(unittest.TestCase):
    """FastAPI serves ``/openapi.json``, ``/docs`` and ``/redoc`` on every app unless
    each is turned off, and no roster in this suite can see them: the stubs record
    only the routes our code declares. Measured under the pinned FastAPI before this
    guard existed, every app served the schema — both enforcer bridges, the
    browser-facing relay, and the agent-facing gateway, which had turned off the two
    pages but not the schema behind them.

    Read from the source for the reason the module docstring gives, and over every
    ``FastAPI(...)`` call rather than a list, so a new app is held to it too."""

    OFF = ("openapi_url", "docs_url", "redoc_url")

    def _apps(self) -> dict[str, list[str]]:
        """``path:line`` of each ``FastAPI(...)`` call → the routes it leaves on."""
        found = {}
        tops = [d for d in sorted(ROOT.iterdir())
                if d.is_dir() and not d.name.startswith(".") and d.name != "tests"]
        for path in (p for d in tops for p in sorted(d.rglob("*.py"))):
            rel = path.relative_to(ROOT)
            for node in ast.walk(ast.parse(path.read_text())):
                func = getattr(node, "func", None)
                name = getattr(func, "id", None) or getattr(func, "attr", None)
                if isinstance(node, ast.Call) and name == "FastAPI":
                    given = {k.arg: k.value for k in node.keywords}
                    found[f"{rel}:{node.lineno}"] = [
                        n for n in self.OFF
                        if not (isinstance(given.get(n), ast.Constant)
                                and given[n].value is None)]
        return found

    def test_every_service_is_searched(self):
        # A guard that found no apps would pass; name the services it must find.
        files = {site.rsplit(":", 1)[0] for site in self._apps()}
        self.assertLessEqual({"control-plane/app.py", "control-plane-ui/app.py",
                              "tool-gateway/app.py"}, files)

    def test_no_app_serves_the_schema_or_the_docs_pages(self):
        left_on = {site: routes for site, routes in self._apps().items() if routes}
        self.assertEqual(left_on, {}, "pass openapi_url=None, docs_url=None and "
                                      "redoc_url=None, each as a literal")


class ProxyOutlastsTheHoldWindowTests(unittest.TestCase):
    """The proxy must still be waiting when the hold window closes.

    ``/authorize`` blocks for up to ``CONTROL_HOLD_TIMEOUT`` while a human decides, and
    the proxy abandons that call after ``EGRESS_CONTROL_TIMEOUT``. Order them the wrong
    way and the proxy gives up on a request whose card is still on the operator's screen:
    the agent is denied by a race rather than by a decision, and the click that follows
    resolves an approval with nobody left to serve. The gap between the two covers the
    round trip.

    The constants live in DIFFERENT IMAGES and neither process can read the other's — the
    same no-compiler-between-the-ends situation as the rest of this file. Compose
    overrides neither today, so the source defaults are what deploys (the reasoning for
    leaving them in the environment at all is under "Hold bounds are fail-closed, so
    their values stay env vars" in control-plane/DESIGN.md). The override is read
    anyway, so setting one later does not silently retire this guard.
    """

    @staticmethod
    def _default(text: str, name: str, where: str) -> float:
        m = re.search(rf'{re.escape(name)}",\s*"([0-9.]+)"', text)
        if m is None:
            raise AssertionError(f"no default for {name} in {where}")
        return float(m.group(1))

    def _effective(self, service: str, name: str, text: str, where: str) -> float:
        override = _environment_of(service).get(name)
        if override is None:
            return self._default(text, name, where)
        try:
            return float(override)
        except ValueError:
            self.fail(f"{service} sets {name}={override!r} in compose, which this guard "
                      f"cannot compare as a number — so it can no longer tell whether "
                      f"the proxy outlasts the hold window. Inline the value or teach "
                      f"this test the form.")

    def test_the_proxy_waits_longer_than_the_hold_window(self):
        proxy = self._effective("egress-proxy", "EGRESS_CONTROL_TIMEOUT",
                                ADDON, "proxies/egress/addon.py")
        hold = self._effective("control-plane", "CONTROL_HOLD_TIMEOUT",
                               HOLDS, "control-plane/holds.py")
        self.assertGreater(
            proxy, hold,
            f"the proxy gives up on /authorize after {proxy}s but a hold can run "
            f"{hold}s, so a held request dies on the proxy side while its card is "
            f"still pending — raise EGRESS_CONTROL_TIMEOUT or lower "
            f"CONTROL_HOLD_TIMEOUT")


class AuthorizePoolCoversHoldCapsTests(unittest.TestCase):
    """The proxy's authorize pool must stay large enough for the control plane's holds.

    ``_AUTHORIZE_EXECUTOR`` holds up to ``AUTHORIZE_WORKERS`` concurrent ``/authorize``
    calls, and ``CONTROL_MAX_WAITERS`` caps how many requests the control plane holds
    at once across all clients and surfaces. Keeping the pool at least twice the cap
    leaves half of it for fast allows and denies when every hold slot is taken by
    egress requests. The two settings live in different images, so compose and source
    cannot check each other."""

    def _max_waiters(self) -> float:
        override = _environment_of("control-plane").get("CONTROL_MAX_WAITERS")
        if override is None:
            return ProxyOutlastsTheHoldWindowTests._default(
                HOLDS, "CONTROL_MAX_WAITERS", "control-plane/holds.py")
        self.assertRegex(
            override, r"^[0-9]+$",
            f"control-plane sets CONTROL_MAX_WAITERS={override!r} in compose, which "
            f"this guard cannot compare as an integer against AUTHORIZE_WORKERS — "
            f"inline the value or teach this test the form")
        return float(override)

    def test_the_authorize_pool_is_at_least_twice_the_global_waiter_cap(self):
        m = re.search(r"^AUTHORIZE_WORKERS = (\d+)$", ADDON, re.MULTILINE)
        self.assertIsNotNone(m, "no AUTHORIZE_WORKERS in proxies/egress/addon.py")
        workers = int(m[1])
        cap = self._max_waiters()
        self.assertGreaterEqual(
            workers, 2 * cap,
            f"AUTHORIZE_WORKERS ({workers}) is less than twice CONTROL_MAX_WAITERS "
            f"({cap:g}), so held /authorize calls could take more than half the proxy's "
            f"authorize pool — raise AUTHORIZE_WORKERS or lower CONTROL_MAX_WAITERS")


def _addon_limit(name: str) -> int:
    """A limit the egress addon sets as a plain number, read as text."""
    m = re.search(rf"^{name} = (\d+)$", ADDON, re.MULTILINE)
    if not m:
        raise AssertionError(f"no {name} in proxies/egress/addon.py that this can read")
    return int(m[1])


class LongUrlFitsTheAuthorizeBodyCapTests(unittest.TestCase):
    """The longest URL and method the egress proxy sends must fit the control plane's
    body cap together.

    ``REQUEST_URL_MAX`` and ``REQUEST_METHOD_MAX`` are in the proxy's image and the cap in
    the control plane's, so neither can check the other. Past the cap the answer is a 413,
    and a request policy would have decided is refused for the length of its fields."""

    #: The most bytes one character takes in the JSON body: an escaped surrogate pair.
    BYTES_PER_CHARACTER = 12
    #: Room for every other field, the cuts' markers and the JSON around them.
    OTHER_FIELDS = 8 * 1024

    def _cap(self) -> int:
        override = _environment_of("control-plane").get("CONTROL_AUTHORIZE_BODY_MAX")
        if override is not None:
            self.assertRegex(override, r"^[0-9]+$", "compose sets the cap in a form this "
                             "cannot compare: inline the value or teach this the form")
            return int(override)
        source = (ROOT / "control-plane" / "app.py").read_text()
        m = re.search(r'"CONTROL_AUTHORIZE_BODY_MAX",\s*"(\d+)"', source)
        self.assertIsNotNone(m, "no default for the cap in control-plane/app.py")
        return int(m[1])

    def test_the_longest_url_and_method_sent_fit_the_cap(self):
        characters = _addon_limit("REQUEST_URL_MAX") + _addon_limit("REQUEST_METHOD_MAX")
        self.assertLessEqual(characters * self.BYTES_PER_CHARACTER + self.OTHER_FIELDS,
                             self._cap())


class AuditLineFitsTheDrainBlockTests(unittest.TestCase):
    """The longest decision line the egress proxy writes must fit the block the control
    plane's ingest reads.

    ``AUDIT_FIELD_MAX`` is in the proxy's image and the block in the control plane's, so
    neither can check the other. A line longer than the block is skipped, and a decision
    the proxy made alone is then missing from the central audit."""

    #: The string fields of the widest decision line, ``request``'s: decision, stage,
    #: proto, host, client, method, url and reason.
    STRING_FIELDS = 8
    #: Room for the cuts' markers, the keys, the other fields and the newline.
    REST_OF_THE_LINE = 4 * 1024

    def _block(self) -> int:
        override = _environment_of("control-plane").get("CONTROL_AUDIT_DRAIN_BLOCK")
        if override is not None:
            self.assertRegex(override, r"^[0-9]+$", "compose sets the block in a form this "
                             "cannot compare: inline the value or teach this the form")
            return int(override)
        source = (ROOT / "control-plane" / "ingest.py").read_text()
        m = re.search(r'"CONTROL_AUDIT_DRAIN_BLOCK",\s*"(\d+)"', source)
        self.assertIsNotNone(m, "no default for the block in control-plane/ingest.py")
        return int(m[1])

    def test_the_longest_decision_line_fits_the_block(self):
        fields = (self.STRING_FIELDS * _addon_limit("AUDIT_FIELD_MAX")
                  * LongUrlFitsTheAuthorizeBodyCapTests.BYTES_PER_CHARACTER)
        self.assertLessEqual(fields + self.REST_OF_THE_LINE, self._block())

    def test_a_block_compose_sets_is_the_one_compared(self):
        name = "CONTROL_AUDIT_DRAIN_BLOCK"
        with mock.patch(f"{__name__}._environment_of", return_value={name: "65536"}):
            self.assertEqual(self._block(), 65536)
        for value in ("${X:-65536}", "-65536", "65536 "):
            with self.subTest(value=value), \
                 mock.patch(f"{__name__}._environment_of", return_value={name: value}), \
                 self.assertRaisesRegex(AssertionError, "in a form this cannot compare"):
                self._block()


REGISTRY = ROOT / "task-registry"


def _registry_default(module: str, variable: str) -> str:
    """A default the registry's source sets, read as text for the reason
    ``_gateway_forbidden_default`` gives."""
    match = re.search(rf'"{variable}",\s*"([^"]+)"', (REGISTRY / module).read_text())
    if not match:
        raise AssertionError(f"task-registry/{module} no longer has a {variable} default "
                             f"this can read")
    return match.group(1)


def _long_mount(service: str, target: str) -> dict[str, object]:
    """The keys of a long-form bind entry, by its target: its own, and ``bind:``'s
    under them."""
    for item in _volumes_of(service):
        if isinstance(item, dict) and (_scalar(item, "type"), _scalar(item, "target")) \
                == ("bind", target):
            bind = _mapping(item.get("bind", {}), f"{service}'s bind at {target}")
            return {**bind, **{k: v for k, v in item.items() if k != "bind"}}
    raise AssertionError(f"{service} mounts nothing at {target} in the long form")


class TaskRegistryPlacementTests(unittest.TestCase):
    """The task registry: an MCP server on ``mcp-net`` with a second leg for the
    operator, whose listener takes no token. So which networks it joins, and where each
    listener binds, decide who can write as the operator. ``serve.py`` refuses a bind
    off its own network; these hold compose to the same networks."""

    LEGS: ClassVar[dict[str, str]] = {"TASKS_AGENT_BIND": "mcp-net",
                                      "TASKS_OPERATOR_BIND": "tasks-operator-net"}

    def test_it_is_on_exactly_its_two_legs(self):
        # Exhaustive, as the gateway's legs are: a third breaks nothing at runtime. Never
        # sandbox-net or a control network, since it parses agent text.
        self.assertEqual(_networks_of("tasks"), {"mcp-net", "tasks-operator-net"})

    def test_nothing_else_joins_the_operator_network(self):
        # Being on it is the permission to write as the operator. The tasks UI is on it
        # for the registry's page, and serves nothing there (TasksUiBindTests): the
        # registry parses agent text, and a compromised one must not find the page's
        # relay. Anything else is an agent, a server or the gateway acting as the
        # operator, or a container on control-net within the registry's reach.
        members = {svc for svc in _service_names()
                   if "tasks-operator-net" in _raw_networks(svc)}
        self.assertEqual(members, {"tasks", "tasks-ui"})

    def test_the_ui_dials_the_operator_listener_where_it_binds(self):
        # By address: the UI's resolver would ask the host's DNS for a stopped
        # registry's name. The port is the listener's, and the UI's own address on the
        # network is one the listener's peer check admits.
        env = _environment_of("tasks")
        url = _environment_of("tasks-ui")["TASKS_UI_REGISTRY_URL"]
        self.assertEqual(url, f"http://{env['TASKS_OPERATOR_BIND']}:"
                              f"{env['TASKS_OPERATOR_PORT']}")
        self.assertEqual(_ui_default("TASKS_UI_REGISTRY_URL", TASKS_UI_APP), url)
        mine = _pin("tasks-ui", "tasks-operator-net")
        self.assertIn(ipaddress.ip_address(mine),
                      ipaddress.ip_network(_registry_default("serve.py",
                                                             "TASKS_OPERATOR_NET")))

    def test_the_operator_network_is_internal_and_apart(self):
        self.assertTrue(_is_internal("tasks-operator-net"))
        subnet = ipaddress.ip_network(_subnet_of("tasks-operator-net"))
        # Inside the range the relay guard hard-blocks, so the proxy refuses it as a
        # CONNECT target too.
        self.assertTrue(subnet.subnet_of(ipaddress.ip_network("172.16.0.0/12")))
        for net in ("sandbox-net", "control-net", "authorize-net", "tool-authorize-net",
                    "git-authorize-net", "mcp-net"):
            with self.subTest(network=net):
                self.assertFalse(subnet.overlaps(ipaddress.ip_network(_subnet_of(net))))

    def test_serve_reads_the_variables_compose_sets(self):
        # The binds default to "", which check_binds refuses, so a renamed one would
        # fail only at the host's start.
        source = (REGISTRY / "serve.py").read_text()
        for var in (*self.LEGS, "TASKS_AGENT_PORT", "TASKS_OPERATOR_PORT"):
            with self.subTest(variable=var):
                self.assertRegex(source, rf'os\.environ\.get\("{var}",')
                self.assertIn(var, _environment_of("tasks"))

    def test_each_listener_binds_the_leg_compose_pins(self):
        env = _environment_of("tasks")
        for var, net in self.LEGS.items():
            with self.subTest(variable=var):
                pinned = _pin("tasks", net)
                self.assertIsNotNone(pinned, f"the registry's {net} leg is not pinned")
                self.assertEqual(env[var], pinned)

    def test_the_bind_check_allows_exactly_the_compose_subnets(self):
        # serve.py refuses a bind outside these. A default that drifted from compose
        # would refuse the real address, loud, or allow another network's, silent.
        env = _environment_of("tasks")
        for var, net in (("TASKS_AGENT_NET", "mcp-net"),
                         ("TASKS_OPERATOR_NET", "tasks-operator-net")):
            with self.subTest(variable=var):
                self.assertEqual(_registry_default("serve.py", var), _subnet_of(net))
                if var in env:
                    self.assertEqual(env[var], _subnet_of(net))

    def test_its_mcp_net_address_is_its_own(self):
        mine = _pin("tasks", "mcp-net")
        for svc in _service_names():
            if svc == "tasks" or "mcp-net" not in _raw_networks(svc):
                continue
            with self.subTest(service=svc):
                self.assertNotEqual(
                    _pin(svc, "mcp-net"), mine)

    def test_it_publishes_no_port_and_nothing_waits_on_it(self):
        # Optional everywhere: behind its own profile, and nothing outside that profile
        # depends on it, so `make up` never starts it. Its page waits on it, inside.
        self.assertNotIn("ports", _service("tasks"))
        self.assertEqual(_profiles_of("tasks"), ["tasks"])
        for svc in sorted(s for s in _service_names() if "tasks" not in _profiles_of(s)):
            for needed in ("tasks", "tasks-ui"):
                with self.subTest(service=svc, needs=needed):
                    self.assertNotIn(needed, _depends_on(svc))

    def test_the_gateway_dials_it_by_the_name_it_serves_under(self):
        # The gateway dials a server by its registered name, and keys its tools on it.
        name = re.search(r'^SERVER_NAME = "([^"]+)"',
                         (REGISTRY / "agent_api.py").read_text(), re.M).group(1)
        self.assertIn("tasks", _service_names())
        self.assertEqual(name, "tasks")
        for key in ("container_name", "hostname"):
            with self.subTest(key=key):
                self.assertEqual(_scalar(_service("tasks"), key), name)

    def test_it_is_given_its_own_secret_file_alone_read_only(self):
        # Never the directory, which holds the other servers' tokens; and a missing file
        # must fail its start rather than become a directory beside them.
        target = _registry_default("agent_api.py", "TASKS_SECRET_FILE")
        mount = _long_mount("tasks", target)
        self.assertEqual(mount["source"], "${MCP_SECRETS:-./secrets}/tasks.json")
        self.assertEqual(mount["read_only"], "true")
        self.assertEqual(mount["create_host_path"], "false")
        named = [s for s in _strings(_service("tasks"))
                 if "MCP_SECRETS" in s or "/run/dockade/secrets" in s]
        self.assertEqual(named, [mount["source"], target])

    def test_tasks_up_writes_the_file_compose_mounts(self):
        makefile = (ROOT / "Makefile").read_text()
        recipe = re.search(r"^tasks-up:.*?(?=\n\S)", makefile, re.M | re.S)
        self.assertIsNotNone(recipe, "no tasks-up target in the Makefile")
        self.assertIn('secret="$(MCP_SECRETS)/tasks.json"', recipe.group(0))
        self.assertIn("--profile tasks", recipe.group(0))

    def test_it_runs_as_a_user_that_can_read_its_secret(self):
        # For the gateway's reason (test_the_gateway_runs_as_a_user_that_can_read_...).
        user = _scalar(_service("tasks"), "user")
        self.assertIsNotNone(user)
        self.assertRegex(user, _INVOKING_UID)
        self.assertNotIn("root", user)

    def test_its_store_is_a_volume_of_its_own_where_the_store_looks(self):
        where = _registry_default("taskdb.py", "TASKS_DB").rsplit("/", 1)[0]
        for svc in _service_names():
            mounts = [m for m in _mount_spellings(svc) if m.startswith("tasks-state:")]
            with self.subTest(service=svc):
                self.assertEqual(mounts, [f"tasks-state:{where}"] if svc == "tasks" else [])

    def test_the_healthcheck_dials_the_agent_listener_where_it_binds(self):
        # The listener binds no loopback, so a probe of 127.0.0.1 would never pass.
        probe = _probe("tasks")
        for var in ("TASKS_AGENT_BIND", "TASKS_AGENT_PORT"):
            self.assertIn(f"os.environ['{var}']", probe)
        self.assertIn("/healthz", probe)

    def test_its_pins_are_the_control_planes(self):
        # One Python service shape, as the gateway's: pydantic is a direct pin here for
        # operator_api.Body, and in the control plane's closure at the same version.
        pins = lambda path: {  # noqa: E731
            line.strip() for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")}
        self.assertEqual(pins(REGISTRY / "requirements.txt"),
                         pins(ROOT / "control-plane" / "requirements.txt"))
        self.assertTrue(any(p.startswith("pydantic==")
                            for p in pins(REGISTRY / "requirements.txt")),
                        "the registry does not pin pydantic, which operator_api.Body relies on")

    def test_every_module_is_shipped_and_the_entry_is_serve(self):
        # As ControlPlaneModulesAreShippedTests: a module with no COPY line passes every
        # test here and fails the container's start.
        dockerfile = (REGISTRY / "Dockerfile").read_text()
        for path in sorted(REGISTRY.glob("*.py")):
            with self.subTest(module=path.name):
                self.assertIn(f"COPY {path.name} ./{path.name}", dockerfile)
        self.assertIn('ENTRYPOINT ["python", "serve.py"]', dockerfile)


class NoServiceSharesANetworkNamespaceTests(unittest.TestCase):
    """``network_mode: service:<name>`` gives a service another's legs with no
    ``networks:`` block, so every roster here would miss it, and its connections to a
    listener in that namespace come from the listener's own address, which a peer check
    on the network admits; ``host`` reaches every bridge through the host's address.
    A sidecar of the task registry would write as the operator."""

    def test_no_service_sets_a_network_mode(self):
        for svc in _service_names():
            with self.subTest(service=svc):
                self.assertNotIn("network_mode", _service(svc))


class NoServiceSharesAnotherNamespaceTests(unittest.TestCase):
    """The other namespaces, and another container's mounts. Each key is refused
    outright, as ``network_mode`` and ``cap_add`` are: the values that matter join the
    host's or another container's, and a harmless one (``ipc: private``) is a test edit
    with its reason.

    ``pid: host`` shows a service the host's processes, and tool-gateway and tasks run
    as the operator's uid and gid. With those matching, a service can read
    ``/proc/<pid>/environ`` and ``/proc/<pid>/root`` of the operator's processes: the
    host filesystem as the operator, with every capability dropped. Docker's AppArmor
    profile blocks that where AppArmor runs, which WSL2 does not by default. Reasoned,
    not run; and it assumes an engine sharing the operator's PID namespace, where
    Docker Desktop's would show its VM's processes instead. ``volumes_from`` would hand
    an MCP server the gateway's secrets mount, or a socket bound in a container outside
    compose."""

    KEYS = ("pid", "ipc", "userns_mode", "uts", "cgroup", "volumes_from")

    def test_no_service_sets_a_namespace_or_takes_anothers_mounts(self):
        for svc in _service_names():
            with self.subTest(service=svc):
                self.assertEqual([k for k in self.KEYS if k in _service(svc)], [])


def _host_path_refusal(source: str) -> str | None:
    """Why a host path a container is given is refused, or None.

    ``source`` is as ``_host_sources`` reads it, a variable as its default, so one
    without a default cannot be judged, nor can a leading ``~``, which Compose reads
    as the home directory."""
    if not source:
        return "is empty"
    if "$" in source or source.startswith("~"):
        return "cannot be read without the environment"
    path = posixpath.normpath(re.sub(r"/+", "/", source))
    if path == ".." or path.startswith("../"):
        return "climbs out of the repo"
    if path in ("/", "/var") or any(path == top or path.startswith(top + "/")
                                    for top in ("/run", "/var/run")):
        return "is where a container runtime keeps its socket, or holds it"
    return None


def _plain_value(value: str) -> str:
    """``${VAR:-d}`` or ``${VAR-d}`` read as ``d``, which a short form must be before it
    is split, since ``:-`` is itself a colon."""
    return re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}", r"\1", value)


def _host_sources() -> list[tuple[str, str]]:
    """Every host path a container is given, with where it is given: a service
    volume's short-form source (a one-field item is an anonymous volume's target) or
    its long-form ``source``; a ``device`` anywhere below a top-level volume. A named
    volume reads as a relative path inside the repo, which passes. Top-level
    ``secrets`` and ``configs``, whose ``file`` Compose bind-mounts, the form gate
    refuses (``_TOP_LEVEL_KEYS``)."""
    found = []
    for svc in _service_names():
        for item in _volumes_of(svc):
            if isinstance(item, dict):
                if "source" in item:
                    found.append((svc, _plain_value(_scalar(item, "source"))))
            elif len(fields := _plain_value(item).split(":")) > 1:
                found.append((svc, fields[0]))
    for name, body in _top("volumes").items():
        found.extend(("top-level volumes", _plain_value(_string(value, f"{name}'s device")))
                     for key, value in _pairs(body) if key == "device")
    return found


class NoServiceHoldsTheRuntimeSocketTests(unittest.TestCase):
    """The container runtime's socket is root on the host, and DESIGN.md's "MCP gateway
    — governed tool capability" makes it what nothing in this design may hold. The
    likeliest way it arrives is the one that section names: a stdio-only MCP server,
    which would need it to be spawned.

    Two rules, because neither covers the other. The paths are where Linux runtimes
    keep their sockets, rootless ones included; Docker Desktop keeps its socket under
    the home directory, which only the name scan sees, and only by name."""

    SOCKETS = ("docker.sock", "containerd.sock", "podman.sock")

    def test_no_line_names_a_runtime_socket(self):
        self.assertEqual([value for name in COMPOSE_FILES for value in _strings(_tree(name))
                          if any(s in value for s in self.SOCKETS)], [])

    def test_no_host_path_is_a_runtime_socket_or_holds_one(self):
        sources = _host_sources()
        self.assertTrue(sources, "no host path read: the reader no longer parses")
        for where, source in sources:
            with self.subTest(given_to=where, source=source):
                self.assertIsNone(_host_path_refusal(source))


class EachServiceIsDeclaredOnceTests(unittest.TestCase):
    """Compose merges every declaration of a name across the ``-f`` files, but every
    per-service rule here reads its first, so a catalogue server also declared in
    docker-compose.yml is read only from that copy, and its declaration in
    mcp-servers.yml could weaken it unseen. Whole-file scans read every copy."""

    def test_no_service_name_repeats_across_the_compose_files(self):
        names = _service_names()
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])


class PublishedPortTests(unittest.TestCase):
    """DESIGN.md says the two UIs' pages are the only ports the stack publishes, and only
    on host loopback: every other listener is on a network the host does not join."""

    def test_only_the_two_uis_publish_and_only_on_loopback(self):
        published = {svc: _ports_of(svc) for svc in _service_names()
                     if "ports" in _service(svc)}
        self.assertEqual(set(published), {"control-plane-ui", "tasks-ui"})
        for svc, ports in published.items():
            with self.subTest(service=svc):
                self.assertTrue(ports)
                for port in ports:
                    self.assertTrue(port.startswith("127.0.0.1:"), port)


class EveryServiceDropsEveryCapabilityTests(unittest.TestCase):
    """What keeps a single-address bind on its own leg. Linux takes a packet for any of
    its addresses on any interface, so a neighbour that could route or forge one would
    reach a listener bound to another network's address through the leg they share: an
    MCP server reaching the task registry's operator listener or the gateway's agent
    listener, the egress proxy the control plane's management listener, the control
    plane the UI's page. The control plane's listeners and the registry's also refuse
    a routed packet by its source address (``OnlyFrom``), but not one forged with the
    address they admit. Routing takes
    NET_ADMIN and forging takes NET_RAW, which Docker grants by default. So every
    service drops them all, and none adds one back or runs privileged."""

    def test_every_service_drops_all_and_adds_none(self):
        for svc in _service_names():
            body = _service(svc)
            with self.subTest(service=svc):
                self.assertEqual(_strings_of(body.get("cap_drop", []), "cap_drop"),
                                 ["ALL"])
                self.assertNotIn("cap_add", body)
                # The key, as cap_add's: a "true" or a "yes" is refused without deciding
                # how Compose reads it.
                self.assertNotIn("privileged", body)

    def test_every_service_sets_no_new_privileges(self):
        # Dropping every capability empties the bounding set, but a setuid or setgid
        # binary still changes uid or gid on exec: a setuid-root one runs as euid 0,
        # the owner of root's files. `no-new-privileges` stops that, and keeps an LSM
        # from relaxing confinement on exec. Exact, as `cap_drop` is: a
        # `no-new-privileges:false` beside it fails, and so does a new option until
        # this list names it.
        for svc in _service_names():
            body = _service(svc)
            with self.subTest(service=svc):
                self.assertEqual(_strings_of(body.get("security_opt", []), "security_opt"),
                                 ["no-new-privileges:true"])


class EveryMultiHomedServiceForwardsNothingTests(unittest.TestCase):
    """Every service compose attaches to more than one network turns IPv4 forwarding
    off, and no network enables IPv6. Why: DESIGN.md, ``## Networks``."""

    SYSCTLS: ClassVar[dict[str, str]] = {"net.ipv4.ip_forward": "0"}

    def test_every_multi_homed_service_turns_forwarding_off(self):
        multi_homed = [svc for svc in _service_names() if len(_raw_networks(svc)) > 1]
        if not multi_homed:
            raise AssertionError("no service is on two networks: the reader saw nothing")
        for svc in multi_homed:
            with self.subTest(service=svc):
                # Exact: a per-interface key beside it (net.ipv4.conf.eth1.forwarding)
                # turns forwarding back on for one leg.
                self.assertEqual(_sysctls_of(svc), self.SYSCTLS)

    def test_no_network_enables_ipv6(self):
        # The key, as `privileged`'s: refused without deciding how Compose reads it.
        for name in COMPOSE_FILES:
            networks = _mapping(_tree(name).get("networks", {}), f"{name}'s networks")
            for net, body in networks.items():
                with self.subTest(file=name, network=net):
                    self.assertNotIn("enable_ipv6",
                                     _mapping(body, f"network {net}"))

    def holds_with(self, name: str, edit: Callable[[str], str], method: str) -> bool:
        text = edit((ROOT / name).read_text())
        self.assertEqual(_form_violations(name, text), [])
        with mock.patch.dict(COMPOSE_TEXTS, {name: text}):
            return _rule(type(self), method)()

    def test_the_rule_is_derived_from_the_legs_not_a_list(self):
        second_leg = _swap(_GITHUB_NETWORKS,
                           _GITHUB_NETWORKS + "      tasks-operator-net:\n"
                           "        ipv4_address: 172.26.0.9\n")
        self.assertFalse(self.holds_with(
            "mcp-servers.yml", second_leg,
            "test_every_multi_homed_service_turns_forwarding_off"))

    def test_a_per_interface_key_beside_it_fails(self):
        extra = _swap('    sysctls:\n      net.ipv4.ip_forward: "0"\n    healthcheck:',
                      '    sysctls:\n      net.ipv4.ip_forward: "0"\n'
                      '      net.ipv4.conf.all.forwarding: "1"\n    healthcheck:')
        self.assertFalse(self.holds_with(
            "docker-compose.yml", extra,
            "test_every_multi_homed_service_turns_forwarding_off"))

    def test_a_network_enabling_ipv6_fails(self):
        ipv6 = _swap("    name: sandbox-net\n    driver: bridge\n",
                     "    name: sandbox-net\n    driver: bridge\n    enable_ipv6: true\n")
        self.assertFalse(self.holds_with("docker-compose.yml", ipv6,
                                         "test_no_network_enables_ipv6"))

    def test_a_reader_that_sees_no_multi_homed_service_raises(self):
        with mock.patch(f"{__name__}._raw_networks", return_value=set()), \
                self.assertRaisesRegex(AssertionError, "the reader saw nothing"):
            self.test_every_multi_homed_service_turns_forwarding_off()


class SandboxToolchainPinsAgreeTests(unittest.TestCase):
    """Each sandbox image that copies claude-sandbox/Dockerfile's toolchain copies its
    pins too: the hadolint, gitleaks, ruff and yamllint ARGs, which CI reads from
    Claude's file alone, and the NodeSource major. Both tier-1 images also share the
    ``chromium-headless-shell`` ``RUN`` layer (package, flags and build-time render
    check), so a copy left behind or edited alone would build with another render
    check, silently. The baseline apt set is unpinned in every image, so there is
    nothing in it to hold equal."""

    CLAUDE = "claude-sandbox/Dockerfile"
    TIER_1 = (CLAUDE, "antigravity-sandbox/Dockerfile")
    HADOLINT = re.compile(r"^ARG (HADOLINT_[A-Z0-9_]+)=(\S+)$", re.M)
    GITLEAKS = re.compile(r"^ARG (GITLEAKS_[A-Z0-9_]+)=(\S+)$", re.M)
    PIPX_PINS: ClassVar = {"ruff": "RUFF_VERSION", "yamllint": "YAMLLINT_VERSION"}
    PLAIN_VERSION = re.compile(r"\d+(?:\.\d+)+(?:(?:a|b|rc)\d+)?")
    NODESOURCE = re.compile(r"deb\.nodesource\.com/setup_(\d+)\.x")

    def _dockerfiles(self) -> dict[str, str]:
        found = {p.relative_to(ROOT).as_posix(): p.read_text()
                 for p in sorted(ROOT.glob("*-sandbox/Dockerfile"))}
        self.assertIn(self.CLAUDE, found)
        self.assertIn("antigravity-sandbox/Dockerfile", found)
        return found

    @classmethod
    def _pipx_pin_lines(cls, text: str) -> dict[str, list[str]]:
        """Every ``ARG <name>=...`` line for each pipx linter ARG, with its raw RHS."""
        names = "|".join(cls.PIPX_PINS.values())
        found: dict[str, list[str]] = {arg: [] for arg in cls.PIPX_PINS.values()}
        for name, value in re.findall(rf"^ARG ({names})=(.*)$", text, re.M):
            found[name].append(value)
        return found

    @classmethod
    def _pipx_install_specs(cls, text: str) -> list[tuple[int, str]]:
        """Each ``(line, spec)`` passed to ``pipx install`` in ``RUN`` instructions
        that names one of ``PIPX_PINS``' tools."""
        names = "|".join(cls.PIPX_PINS)
        spec_re = re.compile(rf"""\A['"]?(?:{names})(?:[^A-Za-z0-9_-]|\Z)""", re.I)
        specs: list[tuple[int, str]] = []
        for lineno, instr in _dockerfile_instructions(text):
            if instr.split(None, 1)[0].upper() != "RUN":
                continue
            for seg in re.split(r"&&|\|\||[;|&()]", instr):
                words = seg.split()
                for idx, word in enumerate(words):
                    if word != "pipx":
                        continue
                    pos = idx + 1
                    while pos < len(words) and words[pos].startswith("-"):
                        pos += 1
                    if pos < len(words) and words[pos] == "install":
                        for arg in words[pos + 1:]:
                            if arg == "--" or arg.startswith("-"):
                                continue
                            if spec_re.match(arg):
                                specs.append((lineno, arg))
                    break
        return specs

    def test_every_pipx_linter_copy_carries_the_pins_ci_reads(self):
        files = self._dockerfiles()
        claude_lines = self._pipx_pin_lines(files[self.CLAUDE])
        expected: dict[str, str] = {}
        for tool, arg in self.PIPX_PINS.items():
            values = claude_lines[arg]
            with self.subTest(dockerfile=self.CLAUDE, arg=arg):
                self.assertEqual(len(values), 1, f"{self.CLAUDE}: expected one ARG {arg}")
                self.assertRegex(
                    values[0], rf"\A{self.PLAIN_VERSION.pattern}\Z",
                    f"{self.CLAUDE}: ARG {arg}={values[0]!r} is not a plain version")
                expected[tool] = values[0]
        if len(expected) != len(self.PIPX_PINS):
            return
        want_lines = {arg: [expected[tool]] for tool, arg in self.PIPX_PINS.items()}
        want_specs = sorted(f'"{tool}==${{{arg}}}"' for tool, arg in self.PIPX_PINS.items())
        copies = 0
        for name, text in files.items():
            lines = self._pipx_pin_lines(text)
            specs = self._pipx_install_specs(text)
            if not any(lines.values()) and not specs:
                continue
            copies += 1
            arg_lines = {
                arg: [lineno for lineno, instr in _dockerfile_instructions(text)
                      if re.match(rf"\AARG\s+{arg}=", instr)]
                for arg in self.PIPX_PINS.values()
            }
            with self.subTest(dockerfile=name):
                self.assertEqual(lines, want_lines)
                self.assertEqual(sorted(spec for _, spec in specs), want_specs)
                for tool, arg in self.PIPX_PINS.items():
                    want = f'"{tool}==${{{arg}}}"'
                    self.assertEqual(len(arg_lines[arg]), 1)
                    for lineno, spec in specs:
                        if spec == want:
                            self.assertLess(
                                arg_lines[arg][0], lineno,
                                f"{name}: ARG {arg} (line {arg_lines[arg][0]}) must "
                                f"precede pipx RUN (line {lineno})")
        self.assertGreaterEqual(copies, 2)

    def test_every_hadolint_copy_carries_the_pins_ci_reads(self):
        files = self._dockerfiles()
        pins = dict(self.HADOLINT.findall(files[self.CLAUDE]))
        self.assertEqual(set(pins), {"HADOLINT_VERSION", "HADOLINT_SHA256_X86_64",
                                     "HADOLINT_SHA256_ARM64"})
        copies = 0
        for name, text in files.items():
            found = self.HADOLINT.findall(text)
            if not found and "hadolint/releases/download" not in text:
                continue
            copies += 1
            with self.subTest(dockerfile=name):
                self.assertEqual(sorted(found), sorted(pins.items()))
        self.assertGreaterEqual(copies, 2)

    def test_the_tier_1_images_carry_the_gitleaks_pins_ci_reads(self):
        files = self._dockerfiles()
        pins = dict(self.GITLEAKS.findall(files[self.CLAUDE]))
        self.assertEqual(set(pins), {"GITLEAKS_VERSION", "GITLEAKS_SHA256_X86_64",
                                     "GITLEAKS_SHA256_ARM64"})
        for name in self.TIER_1:
            with self.subTest(dockerfile=name):
                self.assertEqual(sorted(self.GITLEAKS.findall(files[name])),
                                 sorted(pins.items()))
                runs = [instr for _, instr in _dockerfile_instructions(files[name])
                        if "gitleaks/releases/download" in instr]
                self.assertEqual(len(runs), 1)
                # The release is an archive: nothing unpacks it before its digest passes,
                # and `&&` straight after the check, so an `|| true` cannot waive it.
                checked = re.search(
                    r'echo "\$\{sha\}  /tmp/gitleaks\.tar\.gz" \| sha256sum -c -\s+&& ', runs[0])
                self.assertIsNotNone(checked)
                self.assertLess(checked.end(), runs[0].index("tar -x"))

    def test_every_image_installs_one_nodesource_major(self):
        majors = {name: self.NODESOURCE.findall(text)
                  for name, text in self._dockerfiles().items()}
        self.assertEqual(len(majors[self.CLAUDE]), 1)
        for name, found in majors.items():
            with self.subTest(dockerfile=name):
                self.assertEqual(found, majors[self.CLAUDE])

    def test_tier_1_images_share_chromium_headless_shell_layer(self):
        files = self._dockerfiles()
        layers = {}
        for name in self.TIER_1:
            found = [
                instr for _, instr in _dockerfile_instructions(files[name])
                if instr.split(None, 1)[0].upper() == "RUN"
                and "chromium-headless-shell" in instr
            ]
            self.assertEqual(
                len(found), 1,
                f"{name} should have one chromium-headless-shell RUN layer",
            )
            layers[name] = found[0]
        self.assertEqual(layers["antigravity-sandbox/Dockerfile"], layers[self.CLAUDE])

    def test_tier_1_images_install_age(self):
        """tests/test_secrets_store.py's RealAgeRoundTripTests fails under
        DOCKADE_REQUIRE_TOOLS without ``age`` and ``age-keygen``, and both tier-1
        tiers promise to run this repo's ``make test``. Read from the instructions,
        so a comment naming age cannot satisfy it, and as an argument equal to
        ``age``, so ``age-plugin-yubikey`` cannot either."""
        files = self._dockerfiles()
        for name in self.TIER_1:
            with self.subTest(dockerfile=name):
                self.assertIn("age", _apt_installed_packages(files[name]))


class AptInstalledPackagesTests(unittest.TestCase):
    """``_apt_installed_packages`` reads only an ``apt-get install``'s own package
    arguments, so a guard on it cannot pass on a word elsewhere in the layer."""

    def test_reads_the_package_arguments_of_each_install(self):
        text = ("RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install"
                " -y --no-install-recommends \\\n    curl \\\n    age \\\n"
                "    && apt-get clean\n"
                "RUN apt-get install -y jq\n")
        self.assertEqual(_apt_installed_packages(text), {"curl", "age", "jq"})

    def test_a_word_outside_an_install_is_not_a_package(self):
        for text in (
            "# apt-get install age\nRUN apt-get install curl\n",
            "CMD apt-get install age\n",
            "RUN apt-get install curl && echo age\n",
            "RUN apt-get install curl || echo age\n",
            "RUN apt-get install curl; echo age\n",
            "RUN apt-get install curl | tee age\n",
            "RUN apt-get remove age\n",
            "RUN pipx install age\n",
            "RUN apt-get install age-plugin-yubikey\n",
            "RUN echo apt-get\n",
        ):
            with self.subTest(text=text):
                self.assertNotIn("age", _apt_installed_packages(text))


def _launcher_image_tags() -> dict[str, tuple[str, str]]:
    """Each sandbox launcher's ``(image_env_var, default_tag)``, derived from its
    ``${NAME:-default}`` expansion rather than hardcoded."""
    launchers = sorted(ROOT.glob("run-*-sandbox.sh"))
    if not launchers:
        raise AssertionError("no run-*-sandbox.sh launcher found")
    tags: dict[str, tuple[str, str]] = {}
    for launcher in launchers:
        matches = re.findall(
            r'^(?:IMAGE_NAME=|sc_jdk_variant )"\$\{([A-Z0-9_]+):-([^}]+)\}"$',
            launcher.read_text(), re.M)
        if len(matches) != 1:
            raise AssertionError(
                f"{launcher.name} should read its image tag once as ${{NAME:-default}}, "
                f"got {matches!r}")
        var, default = matches[0]
        tags[launcher.name] = (var, default)
    return tags


class EveryImageIsBuiltTests(unittest.TestCase):
    """`make verify-build` is the one check that a Dockerfile still builds, and compose
    builds only the services its active profiles enable. So a profile-gated service
    built from a Dockerfile is built there only if its profile is named."""

    def test_verify_build_names_every_profile_with_a_build(self):
        makefile = (ROOT / "Makefile").read_text()
        recipe = re.search(r"^verify-build:.*?(?=\n\S)", makefile, re.M | re.S).group(0)
        gated = {}
        for svc in _service_names():
            if {"build", "profiles"} <= set(_service(svc)):
                gated[svc] = _profiles_of(svc)
        self.assertEqual(set(gated), {"tasks", "tasks-ui"})
        for svc, profiles in gated.items():
            for profile in profiles:
                with self.subTest(service=svc, profile=profile):
                    self.assertIn(f"--profile {profile} build", recipe)

    def test_the_sandbox_builds_are_the_default_images(self):
        # Neither target builds the JDK variant or a derived tag, so an exported
        # SANDBOX_JDK or tier image variable must not reach a launcher there.
        makefile = (ROOT / "Makefile").read_text()
        tags = _launcher_image_tags()
        expected = {var for var, _ in tags.values()} | {"SANDBOX_JDK"}
        env_def = re.search(r"^DEFAULT_IMAGE_ENV\s*:=\s*(.*)$", makefile, re.M)
        for target in ("verify-build", "rebuild"):
            recipe = re.search(rf"^{target}:.*?(?=\n\S)", makefile, re.M | re.S).group(0)
            runs = [line for line in recipe.splitlines()
                    if '"./$$launcher"' in line and not line.lstrip().startswith("#")]
            with self.subTest(target=target):
                self.assertTrue(runs, f"{target} no longer runs the launchers")
                for line in runs:
                    if "$(DEFAULT_IMAGE_ENV)" in line:
                        self.assertIsNotNone(env_def, "DEFAULT_IMAGE_ENV is not defined")
                        line = line.replace("$(DEFAULT_IMAGE_ENV)", env_def.group(1))
                    m = re.search(r'(?:^.*\bdo\s+|^\s*)([^"]*?)\s*"./\$\$launcher" --build-only', line)
                    self.assertIsNotNone(m, f"launcher line does not run --build-only: {line}")
                    cleared = set(m.group(1).split())
                    for var in sorted(expected):
                        self.assertIn(f"{var}=", cleared,
                                      f"{target} does not clear {var}: {line}")


class _MakeRun(unittest.TestCase):
    """Runs a target of the Makefile, rather than parsing it, under a temp
    ``DOCKADE_CONFIG_HOME`` and a cleared environment, so neither a caller's
    ``MCP_SECRETS``, ``XDG_CONFIG_HOME`` or ``BACKUP_DIR`` nor the ``make test`` it runs
    under (``-n``, ``-j``) decides what this one does. Stdin is closed."""

    CLEARED = ("MCP_SECRETS", "GIT_SECRETS", "XDG_CONFIG_HOME", "DOCKADE_CONFIG_HOME",
               "BACKUP_DIR",
               "DOCKADE_SECRETS_EPOCH",
               "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKELEVEL", "MAKEOVERRIDES",
               "MAKEFILES")
    DEFAULT_TARGET = "secrets-dir"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.use(self.tmp / "absent" / "dockade")

    def use(self, config: Path) -> None:
        self.config, self.secrets = config, config / "secrets"

    def make_command(self, *args: str, path: str | None = None,
                     env: dict[str, str] | None = None,
                     unset: tuple[str, ...] = ()) -> tuple[list[str], dict[str, str]]:
        # Absolute, so not resolved through PATH; a failure without make, not a skip,
        # since this suite runs under it.
        make = shutil.which("make")
        self.assertIsNotNone(make, "make is not installed")
        run_env = {k: v for k, v in os.environ.items() if k not in self.CLEARED}
        run_env["DOCKADE_CONFIG_HOME"] = str(self.config)
        if path is not None:
            run_env["PATH"] = path
        run_env.update(env or {})
        for name in unset:
            run_env.pop(name, None)
        return [make, "-s", "-C", str(ROOT), *(args or (self.DEFAULT_TARGET,))], run_env

    def make(self, *args: str, path: str | None = None,
             env: dict[str, str] | None = None,
             unset: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
        command, run_env = self.make_command(*args, path=path, env=env, unset=unset)
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            command, env=run_env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=60, check=False)


class CopyFormError(Exception):
    """A COPY or ADD line ``_copy_sources`` cannot resolve to repo files."""


# BuildKit's continuation match for the default escape: a backslash not itself
# escaped, or alone on the line, then only spaces or tabs.
_CONTINUATION = re.compile(r"([^\\])\\[ \t]*\Z|^\\[ \t]*\Z")


def _dockerfile_instructions(text: str) -> list[tuple[int, str]]:
    """Each instruction with the number of its first line, its continuation lines
    joined and the comment and blank lines among them dropped, as the builder reads
    them: moby/buildkit's frontend/dockerfile/parser/parser.go (``Parse``,
    ``processLine``, ``trimContinuationCharacter``, the regex ``setEscapeToken``
    builds) and ``splitCommand``'s ``TrimSpace``. Only the backslash and what
    follows it go, so a continuation line runs on with no separator and its own
    leading whitespace: ``a\\`` then ``.py`` is ``a.py``."""
    instructions: list[tuple[int, str]] = []
    start, joined = 0, None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if joined is None:
            start, joined = number, ""
        line, continued = _CONTINUATION.subn(lambda m: m.group(1) or "", line)
        joined += line
        if not continued:
            instructions.append((start, joined.strip()))
            joined = None
    if joined is not None:
        instructions.append((start, joined.strip()))
    return instructions


def _apt_installed_packages(text: str) -> set[str]:
    """Every argument of every ``apt-get install`` in a Dockerfile's ``RUN``
    instructions that is not an option: each command of the instruction split at
    ``&&``, ``||``, ``;`` and ``|``, its words split on whitespace."""
    packages: set[str] = set()
    for _, instr in _dockerfile_instructions(text):
        if instr.split(None, 1)[0].upper() != "RUN":
            continue
        for command in re.split(r"&&|;|\|", instr):
            words = command.split()
            for i in range(len(words) - 1):
                if words[i] == "apt-get" and words[i + 1] == "install":
                    packages.update(w for w in words[i + 2:] if not w.startswith("-"))
    return packages


def _copy_sources(text: str, where: str, context: str) -> list[str]:
    """Every repo file a Dockerfile's COPY lines read, as a path from the repo root:
    each source joined to ``context``, the build context's path from the root.

    A ``--from=`` copy reads a stage, not the context, and yields nothing. Raises
    ``CopyFormError`` naming the line on any form it cannot resolve to files, rather
    than reading it as nothing."""
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.strip() and not raw.lstrip().startswith("#"):
            break
        if re.match(r"(?i)\s*#\s*escape\s*=", raw):
            raise CopyFormError(f"an escape directive: {where}:{number}: {raw.strip()}")
    sources: list[str] = []
    for number, instruction in _dockerfile_instructions(text):
        keyword, rest = [*instruction.split(None, 1), "", ""][:2]
        line = f"{where}:{number}: {instruction}"
        if "<<" in instruction:
            raise CopyFormError(f"a heredoc: {line}")
        if keyword.upper() == "ADD":
            raise CopyFormError(f"ADD, not read: {line}")
        if keyword.upper() != "COPY":
            continue
        words = rest.split()
        flags = list(itertools.takewhile(lambda w: w.startswith("--"), words))
        words = words[len(flags):]
        if any(f.startswith("--from=") for f in flags):
            continue
        if len(words) < 2:
            raise CopyFormError(f"no source and destination: {line}")
        if any(w.startswith("--") for w in words):
            raise CopyFormError(f"a flag after a source: {line}")
        for source in words[:-1]:
            if any(c in source for c in "*?[$\"'"):
                raise CopyFormError(f"a wildcard, variable or quote in source "
                                    f"{source!r}: {line}")
            if source.startswith("/"):
                raise CopyFormError(f"an absolute source {source!r}: {line}")
            path = posixpath.normpath(posixpath.join(context, source))
            if path == ".." or path.startswith("../"):
                raise CopyFormError(f"outside the repo, source {source!r}: {line}")
            if source.endswith("/") or (ROOT / path).is_dir():
                raise CopyFormError(f"a directory source {source!r}: {line}")
            sources.append(path)
    return sources


class ReffilesCoverCopySourcesTests(_MakeRun):
    """The Makefile's ``REFFILES`` holds every file an image build COPYs.

    ``make consistency`` asserts each REFFILES path exists so a rename cannot silently
    break the build; a COPY source missing from the list escapes that, and the rename
    then breaks only the image build, a host check. The list stays hand-kept and this
    holds it complete, one direction only: it also holds the launchers, which no image
    COPYs.

    A COPY source is relative to the build context, which is not always the repo root,
    so each Dockerfile is read with the context of what builds it: compose for the
    services, ``sc_build_image`` for the sandbox tiers. That function's context, the
    repo root, is held by ``JdkVariantTests`` in tests/test_launcher_lib.py; here only
    that each launcher builds through it, with its ``IMAGE_DIR``."""

    def reffiles(self) -> set[str]:
        run = self.make("--no-print-directory",
                        "--eval", "print-reffiles: ; @echo $(REFFILES)", "print-reffiles")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return set(run.stdout.split())

    def compose_builds(self) -> list[tuple[str, str]]:
        """(Dockerfile, context) of each compose service that builds, as compose
        resolves them: the Dockerfile from the context, ``Dockerfile`` if unnamed."""
        builds = []
        for service in dict.fromkeys(_service_names()):
            if "build" not in _service(service):
                continue
            build = _build_of(service)
            context = posixpath.normpath(build["context"])
            builds.append((posixpath.normpath(posixpath.join(
                context, build.get("dockerfile", "Dockerfile"))), context))
        self.assertTrue(builds, "no compose service builds an image")
        return builds

    def launcher_builds(self) -> list[tuple[str, str]]:
        """(Dockerfile, context) of each sandbox tier: its IMAGE_DIR's Dockerfile,
        from the repo root."""
        builds = []
        launchers = sorted(ROOT.glob("run-*-sandbox.sh"))
        self.assertTrue(launchers, "no run-*-sandbox.sh launcher found")
        for launcher in launchers:
            text = launcher.read_text()
            image_dir = re.search(r'(?m)^IMAGE_DIR="([^"$]+)"$', text)
            self.assertIsNotNone(image_dir, f"{launcher.name} sets no IMAGE_DIR")
            calls = re.findall(r"(?m)^\s*sc_build_image (.*)$", text)
            self.assertTrue(calls, f"{launcher.name} never calls sc_build_image")
            for call in calls:
                self.assertEqual(shlex.split(call)[1:2], ["$IMAGE_DIR"],
                                 f"{launcher.name} builds other than its IMAGE_DIR: {call}")
            self.assertNotRegex(text, r"docker\s+(buildx\s+)?build",
                                f"{launcher.name} builds other than through sc_build_image")
            builds.append((f"{image_dir.group(1)}/Dockerfile", "."))
        return builds

    def test_every_copy_source_is_in_reffiles(self):
        reffiles = self.reffiles()
        missing = []
        for dockerfile, context in sorted(set(self.compose_builds() + self.launcher_builds())):
            sources = _copy_sources((ROOT / dockerfile).read_text(), dockerfile, context)
            self.assertTrue(sources, f"{dockerfile} yields no COPY source")
            missing += [f"{source} (COPYed by {dockerfile})"
                        for source in sources if source not in reffiles]
        self.assertEqual(missing, [], "add each to REFFILES in the Makefile, so make "
                                      "consistency asserts it exists")

    def test_the_copy_reader_resolves_what_it_can_and_refuses_the_rest(self):
        text = ("# a comment\n"
                "FROM python:3 AS base\n"
                "COPY --chown=1000:1000 a.py \\\n"
                "     # dropped, as the builder drops it\n"
                "     b.py /home/$USERNAME/\n"
                "COPY --from=base /src /dst\n"
                "RUN true\n")
        self.assertEqual(_copy_sources(text, "fixture", "tool-gateway"),
                         ["tool-gateway/a.py", "tool-gateway/b.py"])
        wildcard = "a wildcard, variable or quote in source"
        refused = {'COPY ["a.py", "/dst/"]': wildcard,
                   "COPY *.py /dst/": wildcard,
                   "COPY $FILE /dst/": wildcard,
                   'COPY "a.py" /d/': wildcard,
                   "COPY a.py": "no source and destination",
                   "COPY a.py --chmod=644 /d/": "a flag after a source",
                   "COPY /a.py /d/": "an absolute source",
                   "COPY sandbox-common /dst/": "a directory source",
                   "COPY dotfiles/ /dst/": "a directory source",
                   "COPY ../x /dst/": "outside the repo",
                   "COPY <<EOF /dst/x": "a heredoc",
                   "RUN <<EOF": "a heredoc",
                   "ADD a.py /dst/": "ADD, not read"}
        for line, reason in refused.items():
            with self.subTest(line=line), self.assertRaisesRegex(
                    CopyFormError, rf"^{re.escape(reason)}.*: fixture:2: {re.escape(line)}$"):
                _copy_sources(f"FROM scratch\n{line}\n", "fixture", ".")
        with self.assertRaisesRegex(CopyFormError,
                                    r"^an escape directive: fixture:2: # escape=`$"):
            _copy_sources("# syntax=docker/dockerfile:1\n# escape=`\nFROM scratch\n",
                          "fixture", ".")

    def test_the_copy_reader_joins_lines_as_the_builder_does(self):
        read = {"COPY a\\\n.py /dst/": ["a.py"],
                "COPY\ta.py /dst/": ["a.py"],
                "COPY\\\n\ta.py /dst/": ["a.py"],
                "\\\n  COPY a.py /dst/": ["a.py"],
                "RUN echo a\\\\\nCOPY b.py /dst/": ["b.py"],
                "COPY a.py \\ \t\nb.py /dst/": ["a.py", "b.py"],
                "COPY a.py \\\n   \n  b.py /dst/": ["a.py", "b.py"],
                "COPY a.py /dst/\n\\": ["a.py"]}
        for text, sources in read.items():
            with self.subTest(text=text):
                self.assertEqual(_copy_sources(text, "fixture", "."), sources)
        refused = {"COPY a.py \\\n  --chmod=644 /d/":
                       "a flag after a source: fixture:2: COPY a.py   --chmod=644 /d/",
                   "\\\n  COPY a.py": "no source and destination: fixture:2: COPY a.py",
                   "COPY a.py \\": "no source and destination: fixture:2: COPY a.py",
                   "COPY a.py   ": "no source and destination: fixture:2: COPY a.py"}
        for text, message in refused.items():
            with self.subTest(text=text), self.assertRaisesRegex(
                    CopyFormError, rf"^{re.escape(message)}$"):
                _copy_sources(f"FROM scratch\n{text}\n", "fixture", ".")


class EgressProxyStdoutUnbufferedTests(unittest.TestCase):
    """The egress proxy's image sets ``PYTHONUNBUFFERED=1``, the reason beside it in
    proxies/egress/Dockerfile. Asserted rather than left to review because losing it
    is invisible: ``make logs-ep`` goes silent, and silence reads as no traffic."""

    def test_the_egress_proxy_image_sets_pythonunbuffered(self):
        dockerfile = "proxies/egress/Dockerfile"
        instructions = [instruction for _, instruction in
                        _dockerfile_instructions((ROOT / dockerfile).read_text())]
        self.assertIn("ENV PYTHONUNBUFFERED=1", instructions,
                      f"{dockerfile} no longer has the instruction ENV PYTHONUNBUFFERED=1")


class SecretsDirTests(_MakeRun):
    """``make secrets-dir`` makes ``MCP_SECRETS`` as the invoking user when no
    encrypted store is initialized, and gates on an unlocked tmpfs when
    ``secrets-store/`` exists (since the gateway's mount will not have dockerd make
    it, ``create_host_path: false``).
    What matters is who owns what after it, so it is run."""

    def unwritable(self, path: Path) -> None:
        if os.geteuid() == 0:
            self.skipTest("root writes past any mode")
        path.chmod(0o500)
        self.addCleanup(path.chmod, 0o700)

    def test_a_fresh_host_gets_both_directories_as_its_user(self):
        run = self.make()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        for path in (self.config, self.secrets):
            with self.subTest(path=path.name):
                self.assertEqual(path.stat().st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(self.secrets.stat().st_mode), 0o700)
        again = self.make()
        self.assertEqual((again.returncode, again.stdout + again.stderr), (0, ""))

    def test_an_existing_directory_it_cannot_write_is_a_warning(self):
        # The gateway only reads it. The advice is for its owner, here the user.
        self.secrets.mkdir(parents=True)
        self.unwritable(self.secrets)
        run = self.make()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"WARNING: {self.secrets} is not writable by you", run.stdout)
        self.assertIn(f'chmod u+w "{self.secrets}"', run.stdout)

    def test_an_ancestor_it_cannot_write_fails_with_the_advice(self):
        # Compose would fail next on the missing directory, so this fails first. Named
        # from levels up, as the nearest directory that exists.
        locked = self.tmp / "locked"
        locked.mkdir()
        self.use(locked / "absent" / "dockade")
        self.unwritable(locked)
        run = self.make()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(f"cannot make {self.secrets}: {locked} is not writable", run.stdout)
        self.assertIn(f'chmod u+w "{locked}"', run.stdout)
        self.assertFalse((locked / "absent").exists())

    def test_another_owners_ancestor_is_advice_to_chown(self):
        # chmod cannot help with a directory someone else owns.
        usr = Path("/usr")
        if os.geteuid() == 0 or usr.stat().st_uid == os.getuid() or os.access(usr, os.W_OK):
            self.skipTest("needs a directory owned by another user that this one cannot write")
        self.use(usr / f"dockade-test-{os.getpid()}" / "dockade")
        run = self.make()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(f"cannot make {self.secrets}: {usr} is not writable", run.stdout)
        self.assertIn(f'sudo chown {os.getuid()}:{os.getgid()} "{usr}"', run.stdout)
        self.assertNotIn("chmod", run.stdout)

    def test_a_file_in_its_place_is_named_as_one(self):
        self.config.mkdir(parents=True)
        self.secrets.write_text("")
        run = self.make()
        self.assertNotEqual(run.returncode, 0)
        self.assertIn(f"cannot make {self.secrets}: {self.secrets} is not a directory",
                      run.stdout)

    def test_a_dry_run_of_up_runs_nothing(self):
        # `make -n` must stay a dry run. A recursive `$(MAKE)` line in a recipe makes
        # GNU make run that whole recipe under -n, compose included, under .ONESHELL.
        stub = self.tmp / "bin"
        stub.mkdir()
        calls = self.tmp / "docker-calls"
        (stub / "docker").write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\n')
        (stub / "docker").chmod(0o755)
        run = self.make("-n", "up", path=f"{stub}{os.pathsep}{os.environ['PATH']}")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertFalse(calls.exists(), calls.read_text() if calls.exists() else "")
        self.assertFalse(self.config.exists())

    def test_every_target_that_can_start_the_gateway_makes_it_first(self):
        # A bare `$(COMPOSE) up` (re)creates the gateway, whose mount needs the
        # directory; `tasks-up` writes its secret there. In the graph, not in a recipe
        # (MakeDryRunTests says why), with the mode check after it.
        makefile = (ROOT / "Makefile").read_text()

        def prereqs(target: str) -> list[str]:
            # Not a target-specific variable's line, `target: VAR := value`.
            rule = re.search(rf"^{re.escape(target)}:(?![^#\n]*=)([^#\n]*)", makefile,
                             re.M)
            return rule.group(1).split() if rule else []

        def reaches(target: str, goal: str, seen: frozenset[str] = frozenset()) -> bool:
            return any(dep == goal or (dep not in seen and
                                       reaches(dep, goal, seen | {target}))
                       for dep in prereqs(target))
        self.assertIn("secrets-dir", prereqs("secrets-perm-check"))
        self.assertIn("up", prereqs("check-boundary"))
        # consistency's first line is its PROBE_MAKE variable, not its rule.
        self.assertEqual(prereqs("consistency"), [])
        for target in ("up", "rebuild", "restore", "tasks-up", "mcp-up", "check-boundary"):
            with self.subTest(target=target):
                self.assertTrue(reaches(target, "secrets-dir"))
        # And the git service's token directory, which compose will not make either.
        for target in ("up", "rebuild", "restore", "check-boundary", "secrets-perm-check"):
            with self.subTest(target=target, goal="git-secrets-dir"):
                self.assertTrue(reaches(target, "git-secrets-dir"))
        # Every start of a server that reads the directory checks its mode, too.
        for target in ("up", "tasks-up", "mcp-up"):
            with self.subTest(target=target, goal="secrets-perm-check"):
                self.assertTrue(reaches(target, "secrets-perm-check"))

    def test_the_git_token_directory_is_made_without_an_age_store(self):
        git_secrets = self.config / "git-secrets"
        run = self.make("git-secrets-dir")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(git_secrets.stat().st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(git_secrets.stat().st_mode), 0o700)

    def test_under_a_store_each_directory_is_gated_on_its_own_unlock(self):
        stub, _ = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        (self.config / "secrets-store").mkdir(parents=True)
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime)}
        mcp, git = (runtime / "dockade" / name for name in ("secrets", "git-secrets"))

        def unlock(*dirs: Path) -> None:
            shutil.rmtree(runtime / "dockade", ignore_errors=True)
            for unlocked in dirs:
                unlocked.mkdir(parents=True)
                (unlocked / ".dockade-epoch").write_text("ep\n")
        for dirs, passes in (((), ()), ((mcp,), ("secrets-dir",)),
                             ((git,), ("git-secrets-dir",)),
                             ((mcp, git), ("secrets-dir", "git-secrets-dir"))):
            unlock(*dirs)
            for target in ("secrets-dir", "git-secrets-dir"):
                with self.subTest(unlocked=[d.name for d in dirs], target=target):
                    run = self.make(target, path=path, env=env)
                    self.assertEqual(run.returncode == 0, target in passes, run.stderr)
                    if target not in passes:
                        self.assertIn("make secrets-unlock", run.stderr)
                    self.assertEqual([d for d in (mcp, git) if d.exists()], list(dirs))
                    self.assertFalse((self.config / "git-secrets").exists())

    def test_a_git_token_directory_it_cannot_make_fails(self):
        self.config.mkdir(parents=True)
        (self.config / "git-secrets").write_text("")
        run = self.make("git-secrets-dir")
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("cannot make", run.stdout)

    def test_the_secrets_paths_reach_recipes_and_compose(self):
        # compose reads both from the environment make runs it in, so each is exported.
        for name, expected in (("GIT_SECRETS", self.config / "git-secrets"),
                               ("MCP_SECRETS", self.secrets)):
            with self.subTest(name=name):
                run = self.make("--eval", f"p: ; @printenv {name}", "p")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(run.stdout.strip(), str(expected))

    def test_the_mode_check_warns_on_a_readable_git_token(self):
        git_secrets = self.config / "git-secrets"
        git_secrets.mkdir(parents=True, mode=0o700)
        for name in ("acme.read", "acme.write"):
            with self.subTest(name=name):
                token = git_secrets / name
                token.write_text("invented-token\n")
                token.chmod(0o600)
                run = self.make("secrets-perm-check")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertNotIn(str(token), run.stdout)
                token.chmod(0o640)
                run = self.make("secrets-perm-check")
                self.assertIn(f"WARNING: {token} is group/world-readable", run.stdout)
                token.chmod(0o600)
        git_secrets.chmod(0o750)
        self.addCleanup(git_secrets.chmod, 0o700)
        run = self.make("secrets-perm-check")
        self.assertIn(f"WARNING: {git_secrets} is group/world-readable", run.stdout)

    def _stub_bin(self) -> tuple[Path, Path]:
        stub = self.tmp / "stub-bin"
        stub.mkdir(exist_ok=True)
        logs = self.tmp / "stub-logs"
        logs.mkdir(exist_ok=True)
        (stub / "stat").write_text(
            '#!/usr/bin/env python3\nimport os, sys\na = sys.argv[1:]\n'
            'if "-f" in a and "-c" in a and "%T" in a:\n'
            '    t = a[-1]; nt = os.environ.get("STUB_NON_TMPFS", "")\n'
            '    print("ext4" if nt and t.startswith(nt) else "tmpfs"); sys.exit(0)\n'
            'os.execv("/usr/bin/stat", ["stat", *a])\n'
        )
        (stub / "age").write_text(
            '#!/usr/bin/env python3\nimport json, os, pathlib, sys\nargs = sys.argv[1:]\n'
            'data = sys.stdin.read()\n'
            'if os.environ.get("STUB_LOG"):\n'
            '    logs = pathlib.Path(os.environ["STUB_LOG"])\n'
            '    idx = len(list(logs.glob("age-*.json")))\n'
            '    (logs / f"age-{idx:03d}.json").write_text(json.dumps({"args": args}))\n'
            'if "-p" in args:\n'
            '    pathlib.Path(args[args.index("-o") + 1]).write_text("ENC-ID\\n" + data)\n'
            'elif "-r" in args:\n'
            '    rec = args[args.index("-r") + 1]\n'
            '    pathlib.Path(args[args.index("-o") + 1]).write_text(\n'
            '        f"age-encryption.org/v1\\n-> X25519 {rec}\\n--- mac\\n" + data)\n'
            'elif "-d" in args and "-i" in args:\n'
            '    body = pathlib.Path(args[-1]).read_text().split("--- mac\\n", 1)[-1]\n'
            '    pathlib.Path(args[args.index("-o") + 1]).write_text(body)\n'
            'elif "-d" in args:\n'
            '    sys.stdout.write(pathlib.Path(args[-1]).read_text().split("ENC-ID\\n", 1)[-1])\n'
        )
        (stub / "age-keygen").write_text(
            '#!/bin/sh\necho "# public key: age1stub000"\necho "AGE-SECRET-KEY-1STUB"\n'
        )
        (stub / "docker").write_text(
            '#!/usr/bin/env python3\nimport json, os, pathlib, sys\n'
            'logs = pathlib.Path(os.environ["STUB_LOG"])\n'
            'idx = len(list(logs.glob("docker-*.json")))\n'
            '(logs / f"docker-{idx:03d}.json").write_text(json.dumps({\n'
            '    "args": sys.argv[1:],\n'
            '    "epoch": os.environ.get("DOCKADE_SECRETS_EPOCH"),\n'
            '    "mcp_secrets": os.environ.get("MCP_SECRETS"),\n'
            '}))\n'
        )
        for name in ("stat", "age", "age-keygen", "docker"):
            (stub / name).chmod(0o755)
        return stub, logs

    def _shim(self, name: str, script: str) -> str:
        """A PATH whose ``name`` is ``script``, in ``_stub_bin``'s directory."""
        stub = self.tmp / "stub-bin"
        stub.mkdir(exist_ok=True)
        (stub / name).write_text(f"#!/bin/sh\n{script}")
        (stub / name).chmod(0o755)
        return f"{stub}{os.pathsep}{os.environ['PATH']}"

    def _posix_find(self) -> str:
        """No BSD userland is here, so a ``find`` that refuses GNU's ``-perm /mode``."""
        return self._shim("find", (
            'prev=\nfor a in "$@"; do\n  case "$prev $a" in "-perm /"*)\n'
            '    echo "find: -perm: $a: illegal mode string" >&2; exit 1;; esac\n'
            f'  prev=$a\ndone\nexec {shutil.which("find")} "$@"\n'))

    def _secret_paths(self, store: bool) -> tuple[list[Path], dict[str, str]]:
        """Every kind of path the two mode checks read, each at a clean mode, and the
        environment to check them under."""
        self.use(self.tmp / ("store" if store else "plain") / "dockade")
        if store:
            stub, logs = self._stub_bin()
            runtime = self.tmp / "runtime"
            runtime.mkdir()
            env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
            path = f"{stub}{os.pathsep}{os.environ['PATH']}"
            for target in ("secrets-init", "secrets-unlock"):
                run = self.make(target, path=path, env=env)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            kept, secrets = self.config / "secrets-store", runtime / "dockade" / "secrets"
            paths = [secrets, secrets / "acme.json", kept, kept / "recipient",
                     kept / "identity.age", kept / "acme.json.age", kept / "git",
                     kept / "git" / "acme.read.age", kept / "git" / "acme.write.age"]
            git = runtime / "dockade" / "git-secrets"
        else:
            env, secrets = {}, self.secrets
            secrets.mkdir(parents=True)
            paths = [secrets, secrets / "acme.json"]
            git = self.config / "git-secrets"
            git.mkdir(parents=True)
        paths += [git, git / "acme.read", git / "acme.write"]
        for path in paths:
            if not path.is_dir():
                path.touch()
            path.chmod(self._clean_mode(path))
        return paths, env

    @staticmethod
    def _clean_mode(path: Path) -> int:
        return 0o700 if path.is_dir() else 0o600

    def _mode_warnings(self, path: str | None, env: dict[str, str],
                       stderr: str = "") -> list[str]:
        run = self.make("secrets-perm-check", path=path, env=env)
        self.assertEqual((run.returncode, run.stderr), (0, stderr), run.stdout)
        return sorted(run.stdout.splitlines())

    @staticmethod
    def _loose(*paths: Path) -> list[str]:
        return sorted(f"WARNING: {path} is group/world-readable — chmod 600 (700 for the "
                      "dir)." for path in paths)

    def test_the_mode_check_warns_on_each_group_or_other_bit_without_gnu_find(self):
        # With a store, so both checks run: the recipe's and secrets-store.sh's.
        paths, env = self._secret_paths(store=True)
        posix = self._posix_find()
        for bit in (0o040, 0o020, 0o010, 0o004, 0o002, 0o001):
            for path in paths:
                path.chmod(self._clean_mode(path) | bit)
            with self.subTest(bit=oct(bit)):
                self.assertEqual(self._mode_warnings(posix, env), self._loose(*paths))

    def test_the_mode_check_warns_on_the_loose_path_alone(self):
        # A loose file in a clean directory is not the directory's warning, and clean
        # modes are nobody's.
        for store in (False, True):
            with self.subTest(store=store):
                paths, env = self._secret_paths(store)
                stubs = f"{self.tmp / 'stub-bin'}{os.pathsep}{os.environ['PATH']}"
                # Its target's mode counts, not the link's own: one link for each check,
                # secrets-store.sh's and the recipe's.
                link = (self.config / "secrets-store" / "recipient" if store
                        else self.secrets / "acme.json")
                link.rename(self.tmp / link.name)
                link.symlink_to(self.tmp / link.name)
                (self.tmp / "stub-bin" / "find").unlink(missing_ok=True)
                files = [path for path in paths if not path.is_dir()]
                for shim in (False, True):
                    with self.subTest(shim=shim):
                        path = self._posix_find() if shim else stubs
                        self.assertEqual(self._mode_warnings(path, env), [])
                        for file in files:
                            file.chmod(0o640)
                        self.assertEqual(self._mode_warnings(path, env),
                                         self._loose(*files))
                        for file in files:
                            file.chmod(0o600)

    def test_a_mode_find_cannot_check_is_said(self):
        for store in (False, True):
            with self.subTest(store=store):
                paths, env = self._secret_paths(store)
                failing = self._shim("find", 'echo "find: refused" >&2\nexit 1\n')
                self.assertEqual(
                    self._mode_warnings(failing, env, "find: refused\n" * len(paths)),
                    sorted(f"WARNING: the mode of {path} was not checked — find failed "
                           "on it." for path in paths))
                (self.tmp / "stub-bin" / "find").unlink()

    def test_the_mode_check_is_silent_where_no_file_matches(self):
        # An unmatched glob stays literal, a path find would fail on.
        for store in (False, True):
            with self.subTest(store=store):
                paths, env = self._secret_paths(store)
                for path in paths:
                    if path.suffix in (".json", ".age", ".read", ".write"):
                        path.unlink()
                stubs = f"{self.tmp / 'stub-bin'}{os.pathsep}{os.environ['PATH']}"
                self.assertEqual(self._mode_warnings(stubs, env), [])

    def _bsd_stat(self) -> str:
        return self._shim("stat", (
            'case " $* " in *" -c "*) echo "stat: illegal option -- c" >&2; exit 1;; esac\n'
            f'exec {shutil.which("stat")} "$@"\n'))

    def test_the_ownership_advice_needs_no_gnu_stat(self):
        me = pwd.getpwuid(os.getuid()).pw_name
        path = self._bsd_stat()
        self.secrets.mkdir(parents=True)
        self.unwritable(self.secrets)
        run = self.make(path=path)
        self.assertEqual((run.returncode, run.stdout.splitlines()), (0, [
            f"WARNING: {self.secrets} is not writable by you (owner: {me}).",
            f'  It is yours but not writable: chmod u+w "{self.secrets}" (700 for secrets/).',
        ]), run.stderr)
        locked = self.tmp / "locked"
        locked.mkdir()
        self.use(locked / "absent" / "dockade")
        self.unwritable(locked)
        run = self.make(path=path)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout.splitlines(), [
            f"ERROR: cannot make {self.secrets}: {locked} is not writable by you "
            f"(owner: {me}).",
            f'  It is yours but not writable: chmod u+w "{locked}" (700 for secrets/).'])

    def test_another_owners_directory_is_named_without_gnu_stat(self):
        usr = Path("/usr")
        if os.geteuid() == 0 or usr.stat().st_uid != 0 or os.access(usr, os.W_OK):
            self.skipTest("needs a root-owned directory this user cannot write")
        path = self._bsd_stat()

        def advice(at: Path) -> list[str]:
            return ["  It is owned by root: have it chowned to you, mode 700",
                    f'  (sudo chown {os.getuid()}:{os.getgid()} "{at}").']
        self.use(usr / f"dockade-test-{os.getpid()}" / "dockade")
        run = self.make(path=path)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout.splitlines(), [
            f"ERROR: cannot make {self.secrets}: {usr} is not writable by you "
            "(owner: root).", *advice(usr)])
        # The user's own link to one: the directory's owner decides, not the link's. One
        # whose group is not root's too, where there is one, so the owner is what is read.
        other = next((d for d in map(Path, ("/var/local", "/var/mail"))
                      if d.is_dir() and d.stat().st_uid == 0 and d.stat().st_gid != 0
                      and not os.access(d, os.W_OK)), usr)
        self.use(self.tmp / "linked")
        self.config.mkdir()
        self.secrets.symlink_to(other)
        run = self.make(path=path)
        self.assertEqual((run.returncode, run.stdout.splitlines()), (0, [
            f"WARNING: {self.secrets} is not writable by you (owner: root).",
            *advice(self.secrets)]), run.stderr)

    def _print_var(self, name: str, **kwargs) -> str:
        run = self.make("--eval", f"print-var: ; @printf '%s\\n' \"$({name})\"",
                        "print-var", **kwargs)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout.strip()

    def test_the_secrets_paths_default_with_and_without_store(self):
        runtime = self.tmp / "run"
        dirs = {"MCP_SECRETS": "secrets", "GIT_SECRETS": "git-secrets"}
        for name, leaf in dirs.items():
            with self.subTest(name=name, store=False):
                self.assertEqual(self._print_var(name, unset=("XDG_RUNTIME_DIR",)),
                                 str(self.config / leaf))
                self.assertEqual(
                    self._print_var(name, env={"XDG_RUNTIME_DIR": str(runtime)}),
                    str(self.config / leaf))
        (self.config / "secrets-store").mkdir(parents=True)
        for name, leaf in dirs.items():
            with self.subTest(name=name, store=True):
                self.assertEqual(
                    self._print_var(name, env={"XDG_RUNTIME_DIR": str(runtime)}),
                    str(runtime / "dockade" / leaf))
                # The plaintext directory beside a store is never the answer.
                (self.config / leaf).mkdir(mode=0o700)
                locked = self._print_var(name, unset=("XDG_RUNTIME_DIR",))
                self.assertRegex(locked, r"^/nonexistent/[a-z-]+-locked$")

    def test_store_present_secrets_dir_refuses_locked_non_tmpfs_and_missing_marker(self):
        stub, _ = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        (self.config / "secrets-store").mkdir(parents=True)
        runtime = self.tmp / "runtime"
        runtime.mkdir()

        # Locked (no directory yet): refuses naming secrets-unlock and makes nothing.
        res = self.make("secrets-dir", path=path, env={"XDG_RUNTIME_DIR": str(runtime)})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("secrets-unlock", res.stderr)
        self.assertFalse((runtime / "dockade").exists())

        # Override to a non-tmpfs directory: refuses.
        plain_dir = self.tmp / "not-tmpfs"
        plain_dir.mkdir()
        (plain_dir / ".dockade-epoch").write_text("ep1\n")
        res = self.make("secrets-dir", f"MCP_SECRETS={plain_dir}", path=path,
                        env={"XDG_RUNTIME_DIR": str(runtime),
                             "STUB_NON_TMPFS": str(plain_dir)})
        self.assertNotEqual(res.returncode, 0)

        # Missing epoch marker on tmpfs: refuses.
        unlocked = runtime / "dockade" / "secrets"
        unlocked.mkdir(parents=True, mode=0o700)
        res = self.make("secrets-dir", path=path, env={"XDG_RUNTIME_DIR": str(runtime)})
        self.assertNotEqual(res.returncode, 0)

        # Marker present on tmpfs: passes.
        (unlocked / ".dockade-epoch").write_text("ep1\n")
        res = self.make("secrets-dir", path=path, env={"XDG_RUNTIME_DIR": str(runtime)})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_one_make_call_secrets_unlock_then_up_labels_with_new_epoch(self):
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        self.assertEqual(self.make("secrets-init", path=path, env=env).returncode, 0)
        res = self.make("secrets-unlock", "up", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        epoch = (runtime / "dockade" / "secrets" / ".dockade-epoch").read_text().strip()
        self.assertTrue(epoch)
        calls = [json.loads(p.read_text()) for p in sorted(logs.glob("docker-*.json"))]
        up_calls = [c for c in calls if "compose" in c["args"] and "up" in c["args"]]
        self.assertTrue(up_calls)
        self.assertEqual(up_calls[-1]["epoch"], epoch)

    def test_compose_labels_each_secrets_holder_with_the_epoch(self):
        for svc in ("tool-gateway", "tasks", "git-service"):
            with self.subTest(service=svc):
                labels = _key_values(_service(svc).get("labels"), f"{svc}.labels")
                self.assertEqual(labels.get("dockade.secrets-epoch"),
                                 "${DOCKADE_SECRETS_EPOCH:-}")

    def test_secrets_perm_check_warns_on_store_modes_leftover_and_stray_tmpfs(self):
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        self.assertEqual(self.make("secrets-init", path=path, env=env).returncode, 0)
        self.assertEqual(self.make("secrets-unlock", path=path, env=env).returncode, 0)
        store = self.config / "secrets-store"
        store.chmod(0o755)
        (store / "identity.age").chmod(0o644)
        self.secrets.mkdir(parents=True, mode=0o700)
        (self.secrets / "old.json").write_text("{}\n")
        (runtime / "dockade" / "secrets" / "stray.json").write_text("{}\n")
        res = self.make("secrets-perm-check", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(str(store), res.stdout)
        self.assertIn(str(store / "identity.age"), res.stdout)
        self.assertIn("old.json", res.stdout)
        self.assertIn("stray.json", res.stdout)

    def test_tasks_up_with_store_writes_tasks_json_age_once_and_keeps_tmpfs_copy(self):
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        self.assertEqual(self.make("secrets-init", path=path, env=env).returncode, 0)
        self.assertEqual(self.make("secrets-unlock", path=path, env=env).returncode, 0)
        res = self.make("tasks-up", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        age_file = self.config / "secrets-store" / "tasks.json.age"
        plain_file = runtime / "dockade" / "secrets" / "tasks.json"
        self.assertTrue(age_file.exists())
        first_token = json.loads(plain_file.read_text())["token"]
        first_inode = plain_file.stat().st_ino
        age_calls_before = len(list(logs.glob("age-*.json")))
        # Second run does not overwrite it or recreate its inode.
        self.assertEqual(self.make("tasks-up", path=path, env=env).returncode, 0)
        self.assertEqual(json.loads(plain_file.read_text())["token"], first_token)
        self.assertEqual(plain_file.stat().st_ino, first_inode)
        self.assertEqual(len(list(logs.glob("age-*.json"))), age_calls_before)
        # If tasks.json already sits in tmpfs without tasks.json.age, tasks-up stores it.
        age_file.unlink()
        plain_file.write_text('{"token":"existing-token"}\n')
        self.assertEqual(self.make("tasks-up", path=path, env=env).returncode, 0)
        self.assertTrue(age_file.exists())
        self.assertEqual(json.loads(plain_file.read_text())["token"], "existing-token")

    def test_make_credential_expiry_plaintext_and_locked_store(self):
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        # Plaintext directory must exist first.
        res = self.make("credential-expiry", "SERVER=mcp-acme", "IN=1h", path=path, env=env)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("make secrets-dir", res.stderr)
        self.secrets.mkdir(parents=True, mode=0o700)
        res = self.make("credential-expiry", "SERVER=mcp-acme",
                        "EXPIRES=2099-01-01T00:00:00Z", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(json.loads((self.secrets / "mcp-acme.expiry").read_text()),
                         {"expires_at": "2099-01-01T00:00:00Z"})
        res = self.make("credential-expiry", "SERVER=mcp-acme", "IN=30m", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((self.secrets / "mcp-acme.expiry").exists())
        res = self.make("credential-expiry", "SERVER=mcp-acme", "CLEAR=1", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse((self.secrets / "mcp-acme.expiry").exists())
        # Locked store: records in store without touching tmpfs.
        self.assertEqual(self.make("secrets-init", path=path, env=env).returncode, 0)
        res = self.make("credential-expiry", "SERVER=mcp-acme",
                        "EXPIRES=2099-02-01T00:00:00Z", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        store_rec = self.config / "secrets-store" / "mcp-acme.expiry"
        self.assertEqual(json.loads(store_rec.read_text()),
                         {"expires_at": "2099-02-01T00:00:00Z"})
        self.assertFalse((runtime / "dockade" / "secrets" / "mcp-acme.expiry").exists())
        res = self.make("credential-expiry", "SERVER=mcp-acme", "CLEAR=1", path=path, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(store_rec.exists())

    def test_make_secrets_set_with_expiry_pipes_json_secret(self):
        # `_MakeRun.make` uses stdin=DEVNULL, which cmd_set refuses before expiry
        # handling; pipe a valid JSON secret via make_command + subprocess.run.
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        self.assertEqual(self.make("secrets-init", path=path, env=env).returncode, 0)
        store = self.config / "secrets-store"
        # Bad EXPIRES stores nothing.
        cmd, run_env = self.make_command("secrets-set", "SERVER=mcp-acme",
                                         "EXPIRES=2020-01-01T00:00:00Z", path=path, env=env)
        res = subprocess.run(  # noqa: S603 (command from make_command)
            cmd, env=run_env, input='{"token":"tok"}\n',
            capture_output=True, text=True, timeout=60, check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((store / "mcp-acme.json.age").exists())
        self.assertFalse((store / "mcp-acme.expiry").exists())
        # Good EXPIRES stores both.
        cmd, run_env = self.make_command("secrets-set", "SERVER=mcp-acme",
                                         "EXPIRES=2099-03-01T00:00:00Z", path=path, env=env)
        res = subprocess.run(  # noqa: S603 (command from make_command)
            cmd, env=run_env, input='{"token":"tok"}\n',
            capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((store / "mcp-acme.json.age").exists())
        self.assertEqual(json.loads((store / "mcp-acme.expiry").read_text()),
                         {"expires_at": "2099-03-01T00:00:00Z"})
        # Without EXPIRES/IN leaves the recorded expiry alone.
        cmd, run_env = self.make_command("secrets-set", "SERVER=mcp-acme",
                                         path=path, env=env)
        res = subprocess.run(  # noqa: S603 (command from make_command)
            cmd, env=run_env, input='{"token":"tok2"}\n',
            capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(json.loads((store / "mcp-acme.expiry").read_text()),
                         {"expires_at": "2099-03-01T00:00:00Z"})

    def test_make_git_token_set_stores_a_piped_token(self):
        stub, logs = self._stub_bin()
        path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        runtime = self.tmp / "runtime"
        runtime.mkdir()
        env = {"XDG_RUNTIME_DIR": str(runtime), "STUB_LOG": str(logs)}
        for target in ("secrets-init", "secrets-unlock"):
            self.assertEqual(self.make(target, path=path, env=env).returncode, 0)
        git_store = self.config / "secrets-store" / "git"

        def pipe(*args: str) -> subprocess.CompletedProcess[str]:
            command, run_env = self.make_command(
                "git-token-set", *args, path=path, env=env, unset=("OWNER", "KIND"))
            return subprocess.run(  # noqa: S603 (command from make_command)
                command, env=run_env, input="invented-token\n", capture_output=True,
                text=True, timeout=60, check=False)
        for args in ((), ("OWNER=acme",), ("KIND=read",)):
            with self.subTest(args=args):
                res = pipe(*args)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("usage: make git-token-set", res.stdout)
                self.assertEqual(list(git_store.iterdir()), [])
        for kind in ("read", "write"):
            with self.subTest(kind=kind):
                res = pipe("OWNER=acme", f"KIND={kind}")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertTrue((git_store / f"acme.{kind}.age").read_text()
                                .endswith("invented-token\n"))
                self.assertEqual((runtime / "dockade" / "git-secrets" /
                                  f"acme.{kind}").read_text(), "invented-token\n")


#: A recipe that names MAKE directly. GNU make runs such a line even under `make -n`,
#: and under .ONESHELL the line is the whole recipe. `$(MAKEFILE_LIST)` is not one.
_RECURSIVE_MAKE = re.compile(r"\$(?:\(MAKE\)|\{MAKE\})")
#: A rule's line in make's database, not a target-specific variable's
#: (`target: VAR := value`), which prints above it.
_DATABASE_RULE = re.compile(r"([^\s:#=]+):([^=]*)")


class _MakeDatabase(_MakeRun):
    """Reads the Makefile's own rule database via ``make -r -p -n``."""

    #: The targets whose recipes named MAKE, or reach one that did; a database that
    #: lacks them is being read wrong.
    EXPECTED = ("tasks-up", "mcp-up", "check-boundary", "consistency", "check-strict")
    #: A goal with no recipe, so asking make for its database builds nothing.
    PROBE_GOAL = "dockade-database"

    def rules(self) -> dict[str, tuple[list[str], list[str]]]:
        """Each plain target's prerequisites and recipe lines, from make's own
        database rather than the Makefile's text: its file section only, since a
        `define` body elsewhere in it has lines that look like rules."""
        run = self.make("-r", "-p", "-n", "--eval", f"{self.PROBE_GOAL}:", self.PROBE_GOAL)
        self.assertEqual(run.returncode, 0, run.stderr)
        # Both markers or a failure, so a make that renamed one cannot widen the parse.
        start, end = "\n# Files\n", "\n# files hash-table stats"
        self.assertIn(start, run.stdout)
        files = run.stdout.split(start, 1)[1]
        self.assertIn(end, files)
        files = files.split(end, 1)[0]
        rules = {}
        for block in files.split("\n\n"):
            lines = block.splitlines()
            if not lines or lines[0] == "# Not a target:":
                continue
            heads = [m for line in lines if (m := _DATABASE_RULE.fullmatch(line))]
            if not heads:
                continue
            target = heads[-1].group(1)
            if target.startswith(".") or "%" in target or target == self.PROBE_GOAL:
                continue
            rules[target] = (heads[-1].group(2).split(),
                             [line[1:] for line in lines if line.startswith("\t")])
        for target in self.EXPECTED:
            self.assertIn(target, rules)
        return rules


class MakeDryRunTests(_MakeDatabase):
    """``make -n`` is a dry run for every target: it calls no docker and writes
    nothing. The Makefile's .ONESHELL makes that a rule about recipes (its comment
    there): MAKE named in a recipe only as the recipe's one command, and an order
    between targets in the graph."""

    def test_no_target_runs_anything_under_a_dry_run(self):
        # Each target under conditions that let its write path run: SERVER set past
        # mcp-up's usage guard, an existing secrets dir for tasks-up to write in, and
        # home, temp and bytecode moved into the test's directory so a write shows.
        # The repo tree is not watched, being a live checkout; under -n only a line
        # that names MAKE, or a `+` one, can run, and the test below holds those.
        for target in sorted(self.rules()):
            with self.subTest(target=target):
                tmp = self.tmp / target
                stub = tmp / "bin"
                stub.mkdir(parents=True)
                calls = self.tmp / f"{target}.docker-calls"
                (stub / "docker").write_text(f'#!/bin/sh\necho "$*" >> "{calls}"\n')
                (stub / "docker").chmod(0o755)
                self.use(tmp / "config")
                self.secrets.mkdir(parents=True)
                for name in ("home", "tmp"):
                    (tmp / name).mkdir()
                before = sorted(tmp.rglob("*"))
                run = self.make(
                    "-n", target, path=f"{stub}{os.pathsep}{os.environ['PATH']}",
                    env={"SERVER": "github", "HOME": str(tmp / "home"),
                         "TMPDIR": str(tmp / "tmp"),
                         "PYTHONPYCACHEPREFIX": str(tmp / "pycache")},
                    unset=("PYTHONDONTWRITEBYTECODE",))
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertFalse(calls.exists(),
                                 calls.read_text() if calls.exists() else "")
                self.assertEqual(sorted(tmp.rglob("*")), before)

    def test_a_recipe_names_make_only_as_its_one_command(self):
        # What the sweep's conditions cannot reach: a branch it does not take still
        # runs under -n once its recipe names MAKE. So does a recipe whose first line
        # has a `+` prefix, which .ONESHELL applies to the whole recipe.
        for target, (_, recipe) in self.rules().items():
            with self.subTest(target=target):
                if any(_RECURSIVE_MAKE.search(line) for line in recipe):
                    self.assertEqual(len(recipe), 1, "\n".join(recipe))
                if recipe:
                    self.assertNotIn("+", re.match(r"[@+-]*", recipe[0]).group())

    def test_the_config_home_probe_ignores_this_makes_variables(self):
        # The drift guard's child make answers from its environment, as sandbox-lib.sh
        # does, so a command-line XDG_CONFIG_HOME passed down to it would fail the
        # guard falsely.
        xdg = self.tmp / "xdg"
        run = self.make("consistency", f"XDG_CONFIG_HOME={xdg}",
                        env={"HOME": str(self.tmp / "home"),
                             "PYTHONPYCACHEPREFIX": str(self.tmp / "pycache")},
                        unset=("DOCKADE_CONFIG_HOME",))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"  ok — both resolve to {xdg}/dockade (and honour XDG_CONFIG_HOME)",
                      run.stdout)


def _logical_recipe_lines(recipe: list[str]) -> list[str]:
    """Join GNU make backslash-continued recipe lines into logical lines."""
    logical: list[str] = []
    buf: str | None = None
    for line in recipe:
        buf = line if buf is None else f"{buf}\n{line}"
        trailing = len(line) - len(line.rstrip("\\"))
        if trailing % 2 == 0:
            logical.append(buf)
            buf = None
    if buf is not None:
        logical.append(buf)
    return logical


class MakeVersionGuardTests(_MakeDatabase):
    """The Makefile refuses GNU make older than 3.82 up front, except for the
    one-line launcher goals in ``MAKE_381_GOALS``.

    No GNU make 3.81 is available here, so this simulates one by overriding
    ``.FEATURES`` on the make command line with only ``undefine`` removed from the
    running make's own list (GNU make 3.82 added ``undefine``, not ``oneshell``;
    see the comment beside the guard in ``Makefile``)."""

    def _var(self, name: str) -> list[str]:
        run = self.make("--no-print-directory", "--eval",
                        f"{self.PROBE_GOAL}: ; @echo $({name})", self.PROBE_GOAL)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout.split()

    def _features_without_undefine(self) -> str:
        features = self._var(".FEATURES")
        self.assertIn("undefine", features,
                      "running make lacks undefine in .FEATURES; cannot simulate 3.81")
        return " ".join(f for f in features if f != "undefine")

    def test_refuses_non_launcher_and_bare_make_without_undefine(self):
        features = self._features_without_undefine()
        allowed = self._var("MAKE_381_GOALS")
        self.assertTrue(allowed, "MAKE_381_GOALS is empty or undefined")
        versions = self._var("MAKE_VERSION")
        self.assertEqual(len(versions), 1, f"unexpected MAKE_VERSION: {versions}")
        needles = (
            "3.82",
            f"found {versions[0]}",
            "CONTRIBUTING.md",
            '"Setting up"',
            "./run-claude-sandbox.sh",
            f"make {'|'.join(allowed)}",
        )
        for goals in (("up",), ("check",), ("claude", "up"), ("help",), ()):
            with self.subTest(goals=goals or ("<bare>",)):
                run = self.make("-n", f".FEATURES={features}", *goals)
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                lines = run.stderr.splitlines()
                self.assertEqual(len(lines), 1, run.stderr)
                for needle in needles:
                    self.assertIn(needle, lines[0])

    def test_allows_launcher_goals_without_undefine(self):
        features = self._features_without_undefine()
        expected = {
            "claude": "./run-claude-sandbox.sh",
            "opencode": "./run-opencode-sandbox.sh",
            "agy": "./run-antigravity-sandbox.sh",
        }
        self.assertEqual(set(expected), set(self._var("MAKE_381_GOALS")))
        for goal, launcher in expected.items():
            with self.subTest(goal=goal):
                run = self.make("-n", f".FEATURES={features}", goal)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(run.stderr, "")
                self.assertIn(launcher, run.stdout)

    def test_every_allowed_goal_has_no_prerequisites_and_one_logical_recipe_line(self):
        goals = self._var("MAKE_381_GOALS")
        self.assertTrue(goals, "MAKE_381_GOALS is empty or undefined")
        rules = self.rules()
        for goal in goals:
            with self.subTest(goal=goal):
                self.assertIn(goal, rules)
                prereqs, recipe = rules[goal]
                self.assertEqual(prereqs, [], f"{goal} has prerequisites: {prereqs}")
                logical = _logical_recipe_lines(recipe)
                self.assertEqual(len(logical), 1,
                                 f"{goal} has {len(logical)} logical recipe lines: {logical}")

    def test_logical_recipe_line_joiner_handles_continuations_and_escaped_backslashes(self):
        self.assertEqual(_logical_recipe_lines(["a \\", "  b \\", "  c"]),
                         ["a \\\n  b \\\n  c"])
        self.assertEqual(_logical_recipe_lines(["a \\\\", "b"]), ["a \\\\", "b"])
        self.assertEqual(_logical_recipe_lines(["a \\\\\\", "b"]), ["a \\\\\\\nb"])
        self.assertEqual(_logical_recipe_lines(["a \\\\\\\\", "b"]), ["a \\\\\\\\", "b"])
        self.assertEqual(_logical_recipe_lines(["a", "b"]), ["a", "b"])
        self.assertEqual(_logical_recipe_lines(["a \\"]), ["a \\"])


#: Any Makefile line that gives COMPOSE a value: every assignment operator, with
#: `override`/`export`, as a target-specific variable, in `$(eval ...)`, or `define`.
_MAKE_SETS_COMPOSE = re.compile(r"\bCOMPOSE\s*(?::{1,3}|[?+!])?=|\bdefine\s+COMPOSE\b")
#: An included makefile could carry its own `COMPOSE +=`.
_MAKE_INCLUDES = re.compile(r"\s*[-s]?include\s")


def _makefile_compose_violations(makefile: str) -> list[str]:
    """Why the Makefile's COMPOSE might not merge exactly COMPOSE_FILES, in order."""
    includes = [f"Makefile:{n}: an include" for n, line in enumerate(makefile.splitlines(), 1)
                if _MAKE_INCLUDES.match(line)]
    if includes:
        return includes
    sets = [(n, line) for n, line in enumerate(makefile.splitlines(), 1)
            if not line.lstrip().startswith("#") and _MAKE_SETS_COMPOSE.search(line)]
    if len(sets) != 1:
        return [f"Makefile:{n}: one of {len(sets)} COMPOSE assignments"
                for n, _ in sets] or ["Makefile: no COMPOSE assignment"]
    n, line = sets[0]
    want = "COMPOSE := docker compose" + "".join(f" -f {f}" for f in COMPOSE_FILES)
    if line != want:
        return [f"Makefile:{n}: {line!r} is not exactly {want!r}"]
    return []


def _swap(old: str, new: str) -> Callable[[str], str]:
    """An edit replacing the first ``old``, which must be there: a mutant that no
    longer applies would pass by testing the real file."""
    def edit(text: str) -> str:
        if old not in text:
            raise AssertionError(f"the mutant no longer applies: {old!r} is gone")
        return text.replace(old, new, 1)
    return edit


def _edits(*edits: Callable[[str], str]) -> Callable[[str], str]:
    def edit(text: str) -> str:
        for one in edits:
            text = one(text)
        return text
    return edit


def _failure(cls: type[unittest.TestCase], method: str) -> str | None:
    """A rule's own test run as ``_rule`` runs it: its failure message, or None if it
    passes."""
    try:
        getattr(cls(method), method)()
    except AssertionError as failure:
        return str(failure)
    return None


def _rule(cls: type[unittest.TestCase], method: str) -> Callable[[], bool]:
    """Whether a rule's own test passes, run outside the runner (``subTest`` then
    just yields), so a mutant is judged by the rule rather than a copy of it."""
    def holds() -> bool:
        try:
            getattr(cls(method), method)()
        except AssertionError:
            return False
        return True
    return holds


_TASKS_PROBE = ("        - python3\n        - -c\n        - >-\n"
                "          import os, urllib.request as u;\n"
                "          u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' %\n"
                "          (os.environ['TASKS_AGENT_BIND'], os.environ['TASKS_AGENT_PORT']),"
                " timeout=3)\n")


def _probe_in_a_comment_after(item: str) -> Callable[[str], str]:
    """The tasks probe dialling nothing, the real one kept in a comment after an item."""
    was = (" # u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' % "
           "(os.environ['TASKS_AGENT_BIND'], os.environ['TASKS_AGENT_PORT']))")
    broken = ("        - python3\n        - -c\n        - >-\n"
              "          import socket; socket.create_connection(('127.0.0.1', 1), 3)\n")
    return _swap(_TASKS_PROBE, broken.replace(f"{item}\n", f"{item}{was}\n", 1))


#: The tasks probe's folded block, its header and first two lines.
_TASKS_PROBE_HEAD = ("        - >-\n          import os, urllib.request as u;\n"
                     "          u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' %\n")


def _in_tasks_probe(new_head: str) -> Callable[[str], str]:
    return _swap(_TASKS_PROBE_HEAD, new_head)


#: mcp-github's networks, as written.
_GITHUB_NETWORKS = (
    "    networks:\n      mcp-net:\n"
    "        # First server address. See the allocation note in the file header for why\n"
    "        # this is pinned rather than left to Docker.\n"
    "        ipv4_address: 172.28.0.11\n")


def _environment_as_list(text: str) -> str:
    """mcp-github's environment as Compose's list of ``KEY=VALUE``."""
    head, sep, rest = text.partition("    environment:\n")
    if not sep or "    depends_on:\n" not in rest:
        raise AssertionError("the mutant no longer applies: no environment block")
    env, sep, tail = rest.partition("    depends_on:\n")
    env = re.sub(r'(?m)^      ([A-Z_]+): "?([^"\n]*?)"?$', r"      - \1=\2", env)
    return head + "    environment:\n" + env + sep + tail


_tasks_probe_as_a_string = _swap(
    "      test:\n        - CMD\n" + _TASKS_PROBE,
    "      test: >-\n        python3 -c \"import os, urllib.request as u;\n"
    "        u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' %\n"
    "        (os.environ['TASKS_AGENT_BIND'], os.environ['TASKS_AGENT_PORT']),"
    " timeout=3)\"\n")


_LABEL_BLOCK_SCALAR = _swap("    name: sandbox-net\n    driver: bridge\n    internal: true\n",
                            "    name: sandbox-net\n    driver: bridge\n    labels:\n"
                            "      note: |\n        internal: true\n")


class ComposeFormTests(unittest.TestCase):
    """``_compose_tree`` reads a subset of YAML; Compose reads all of it. Where the
    two would differ a rule reads one service and Compose runs another: ``networks:
    !reset`` makes Compose drop the block every placement rule still reads, and
    ``"privileged": true`` is a key a reader of plain keys does not see. So both files,
    and ``EXAMPLE``, are held to the subset, and a form outside it fails here rather than every rule
    having to consider it:

    - one document, its top-level keys from ``_TOP_LEVEL_KEYS``, each once;
    - every key plain and unquoted, ``key:`` with no space before the colon, never
      ``extends`` or ``include``; no tags, anchors, aliases or merge keys;
    - indentation in steps of two, a key's block opening exactly two deeper;
    - block style, the exception a one-line list of double-quoted strings under
      ``command``/``entrypoint``; every scalar on one line, with no backslash escape
      in a double-quoted one (``"/\\x72un"`` is ``/run``);
    - a ``|``/``>`` block only under ``command``, ``entrypoint`` or a healthcheck's
      ``test``, where the files have them today; its header with no indentation
      indicator or ``+``, no blank line before or between its lines, and in a ``>``
      one no line deeper than its first, since YAML keeps those line breaks;
    - no key twice in one mapping, which YAML readers disagree on (PyYAML keeps the
      last);
    - a key with no value has a block under it, and nothing after its colon, not
      even a comment;
    - the Makefile's COMPOSE merges exactly ``COMPOSE_FILES``, in order, is assigned
      once, and no makefile is included. A computed variable name (``$(X)SE +=``)
      is not looked for.

    Every rule reads the tree, so it reads a key at its own depth, where Compose
    does. Three tables hold the readers to that. ``READER_MUTANTS`` hides a key a rule
    reads and leaves a decoy where a reader searching a block by its lines would find
    it: in a label, an ``x-`` key, a long-form mount or a block scalar's text.
    ``SHAPE_MUTANTS`` restates a field in another shape Compose takes, which its reader
    reads alike or refuses. ``REACH_MUTANTS`` moves what a refusing rule looks for to
    where only a scan of every key and scalar finds it, the reach those rules keep.

    A rule that needs a form outside this subset widens it here first, with a
    mutant showing the readers follow it.
    """

    #: (what, file, edit of the real text, the form the gate must name)
    MUTANTS: ClassVar[list[tuple[str, str, Callable[[str], str], str]]] = [
        ("networks reset", "mcp-servers.yml",
         _swap("    networks:\n      mcp-net:", "    networks: !reset\n      mcp-net:"),
         _TAG_ANCHOR_ALIAS),
        ("networks reset, two spaces", "mcp-servers.yml",
         _swap("    networks:\n      mcp-net:", "    networks:  !reset\n      mcp-net:"),
         _TAG_ANCHOR_ALIAS),
        ("cap_drop reset", "mcp-servers.yml",
         _swap("    cap_drop:\n", "    cap_drop: !reset\n"), _TAG_ANCHOR_ALIAS),
        ("security_opt reset", "mcp-servers.yml",
         _swap("    security_opt:\n", "    security_opt: !reset\n"), _TAG_ANCHOR_ALIAS),
        ("quoted cap_add", "mcp-servers.yml",
         _swap("    read_only: true\n", '    "cap_add": [NET_ADMIN]\n    read_only: true\n'),
         _NOT_A_KEY_LINE),
        ("quoted network_mode", "mcp-servers.yml",
         _swap("    read_only: true\n", '    "network_mode": host\n    read_only: true\n'),
         _NOT_A_KEY_LINE),
        ("quoted privileged", "mcp-servers.yml",
         _swap("    read_only: true\n", '    "privileged": true\n    read_only: true\n'),
         _NOT_A_KEY_LINE),
        ("? key", "mcp-servers.yml",
         _swap("    read_only: true\n", "    ? privileged\n    : true\n    read_only: true\n"),
         _NOT_A_KEY_LINE),
        ("space before the colon", "mcp-servers.yml",
         _swap("    read_only: true\n", "    pid : host\n    read_only: true\n"),
         _NOT_A_KEY_LINE),
        ("networks redeclared", "mcp-servers.yml",
         _swap("services:\n", "networks:\n  mcp-net:\n    internal: false\nservices:\n"),
         "top-level `networks`"),
        ("service key comment", "mcp-servers.yml",
         _swap("  mcp-github:\n", "  mcp-github: # the first server\n"),
         "a comment where a value belongs"),
        ("second document", "mcp-servers.yml",
         lambda t: t + "---\nservices:\n  mcp-x:\n    privileged: true\n",
         "a document marker"),
        ("anchor", "mcp-servers.yml",
         _swap("    cap_drop:\n", "    cap_drop: &drops\n"), _TAG_ANCHOR_ALIAS),
        ("alias", "mcp-servers.yml",
         _swap("    read_only: true\n", "    cap_add: *drops\n    read_only: true\n"),
         _TAG_ANCHOR_ALIAS),
        ("x- key", "mcp-servers.yml",
         _swap("services:\n", "x-base: &base\n  privileged: true\nservices:\n"),
         "top-level `x-base`"),
        ("merge key", "mcp-servers.yml",
         _swap("    read_only: true\n", "    <<: *base\n    read_only: true\n"),
         _NOT_A_KEY_LINE),
        ("extends", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    extends:\n      file: other.yml\n      service: base\n"
               "    read_only: true\n"),
         "`extends`"),
        ("include", "docker-compose.yml",
         _swap("\nservices:\n", "\ninclude:\n  - other.yml\nservices:\n"), "`include`"),
        ("flow volumes", "mcp-servers.yml",
         _swap("    read_only: true\n", '    volumes: ["/run:/x"]\n    read_only: true\n'),
         "a flow collection"),
        ("flow volume item", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - {type: bind, source: /run, target: /x}\n"
               "    read_only: true\n"),
         "a flow collection"),
        ("compact volumes", "mcp-servers.yml",
         _swap("    read_only: true\n", "    volumes:\n    - /run:/x\n    read_only: true\n"),
         "under a key with no value"),
        ("nested sequence item", "mcp-servers.yml",
         _swap("      - ALL\n", "      - - ALL\n"), "a value starting with an indicator"),
        ("? item", "mcp-servers.yml",
         _swap("      - ALL\n", "      - ? ALL\n"), "a value starting with an indicator"),
        ("service at indent 4", "mcp-servers.yml",
         lambda t: t.replace("\n  ", "\n    "), "under a key with no value"),
        # A block scalar must not swallow the key after it, whether its key is a
        # mapping's or an item's (its lines lie deeper than the key, not the dash).
        ("tag after a folded entrypoint", "docker-compose.yml",
         _swap("        --reasoning ${DOCKADE_LLM_REASONING:-off}\n",
               "        --reasoning ${DOCKADE_LLM_REASONING:-off}\n    cap_drop: !reset\n"),
         _TAG_ANCHOR_ALIAS),
        ("tag after a block scalar in an item", "docker-compose.yml",
         _swap("      - type: bind\n        source:",
               "      - type: >-\n          bind\n        read_only: !reset\n        source:"),
         _TAG_ANCHOR_ALIAS),
        ("tagged item after an item's block scalar", "docker-compose.yml",
         _swap("        --reasoning ${DOCKADE_LLM_REASONING:-off}\n",
               "        --reasoning ${DOCKADE_LLM_REASONING:-off}\n      - !reset x\n"),
         _TAG_ANCHOR_ALIAS),
        ("block scalar in a label", "docker-compose.yml", _LABEL_BLOCK_SCALAR,
         _BLOCK_SCALAR_ELSEWHERE),
        ("escape in a short volume", "mcp-servers.yml",
         _swap("    read_only: true\n",
               '    volumes:\n      - "/\\x72un:/host-run"\n    read_only: true\n'),
         "a backslash escape"),
        ("escape in a long volume", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - type: bind\n"
               '        source: "/var/\\x72un"\n        target: /x\n    read_only: true\n'),
         "a backslash escape"),
        ("tab", "mcp-servers.yml",
         _swap("    read_only: true\n", "  \tprivileged: true\n    read_only: true\n"),
         "a tab"),
        ("plain scalar continued", "mcp-servers.yml",
         _swap("    hostname: mcp-github\n", "    hostname: mcp-github\n      privileged\n"),
         "an indent no open block has"),
        ("odd indent", "mcp-servers.yml",
         _swap("    read_only: true\n", "     privileged: true\n    read_only: true\n"),
         "an odd indent"),
        ("two spaces after a dash", "mcp-servers.yml",
         _swap("      - ALL\n", "      -   ALL\n"), "not one space after its dash"),
        ("quoted scalar on two lines", "mcp-servers.yml",
         _swap("      - ALL\n", '      - "AL\n        L"\n'), "not closed on its line"),
        ("quoted key in an item", "mcp-servers.yml",
         _swap("      - ALL\n", '      - "cap_add": x\n'), "text after a quoted scalar"),
        ("spaced key in an item", "mcp-servers.yml",
         _swap("      - ALL\n", "      - cap add: x\n"), "a mapping inside a plain scalar"),
        ("top-level key twice", "docker-compose.yml",
         lambda t: t + "volumes:\n  x:\n    name: y\n", "top-level `volumes` again"),
        ("key with nothing under it", "mcp-servers.yml",
         lambda t: t + "    privileged:\n", "a key with nothing under it"),
        ("keep chomping", "docker-compose.yml",
         _swap("      - >\n        export LD", "      - >+\n        export LD"),
         "a block scalar header"),
        ("indentation indicator", "docker-compose.yml",
         _swap("      - >\n        export LD", "      - >2\n        export LD"),
         "a block scalar header"),
        ("blank line between a block's lines", "docker-compose.yml",
         _in_tasks_probe(_TASKS_PROBE_HEAD.replace(";\n", ";\n\n", 1)),
         _BLANK_IN_BLOCK_SCALAR),
        ("blank line before a block's first", "docker-compose.yml",
         _in_tasks_probe(_TASKS_PROBE_HEAD.replace(">-\n", ">-\n\n", 1)),
         _BLANK_IN_BLOCK_SCALAR),
        ("folded line deeper than its first", "docker-compose.yml",
         _in_tasks_probe(_TASKS_PROBE_HEAD.replace(";\n", ";\n            pass;\n", 1)),
         _FOLDED_DEEPER),
        ("key twice in a service", "mcp-servers.yml",
         _swap("    read_only: true\n", "    read_only: true\n    read_only: false\n"),
         _KEY_TWICE),
        ("key twice in an environment", "mcp-servers.yml",
         _swap("      HTTPS_PROXY: http://egress-proxy:8080\n",
               "      HTTPS_PROXY: http://egress-proxy:8080\n"
               "      HTTPS_PROXY: http://203.0.113.9:3128\n"),
         _KEY_TWICE),
    ]

    #: (what, file, edit of the real text) the gate accepts, each a form at the edge
    #: of the subset, so the parity tests read them too.
    ACCEPTED: ClassVar[list[tuple[str, str, Callable[[str], str]]]] = [
        ("blank line after a block's last", "docker-compose.yml",
         _swap(_TASKS_PROBE, f"{_TASKS_PROBE}\n")),
        ("blank line after a literal block's last, at the end", "mcp-servers.yml",
         _swap('    command: ["http", "--listen-host", "0.0.0.0", "--port", "8082"]\n',
               "    command: |\n      http\n        --port 8082\n\n")),
    ]

    #: (what, file, edit of the real text, a rule's reading that holds on the real
    #: files and must not on the edit). Each edit hides the real key and leaves a
    #: decoy deeper down, where a reader that searches a block would find it.
    READER_MUTANTS: ClassVar[list[tuple[str, str, Callable[[str], str],
                                         Callable[[], bool]]]] = [
        ("block scalar label", "docker-compose.yml", _LABEL_BLOCK_SCALAR,
         lambda: _is_internal("sandbox-net")),
        ("boolean label", "docker-compose.yml",
         _swap("    driver: bridge\n    internal: true\n",
               "    driver: bridge\n    labels:\n      internal: true\n"),
         lambda: _is_internal("sandbox-net")),
        ("read_only in a long tmpfs mount", "docker-compose.yml",
         _swap("    pids_limit: 128\n    read_only: true\n    tmpfs:\n      - /tmp\n"
               "    cap_drop:",
               "    pids_limit: 128\n    volumes:\n      - type: tmpfs\n        target: /tmp\n"
               "        read_only: true\n    read_only: false\n    tmpfs:\n      - /tmp\n"
               "    cap_drop:"),
         lambda: _scalar(_service("tasks-ui"), "read_only") == "true"),
        ("ipam in a label", "docker-compose.yml",
         _swap("    internal: true\n    ipam:\n      config:\n"
               "        - subnet: 172.30.0.0/24\n"
               "          ip_range: 172.30.0.128/25\n          gateway: 172.30.0.1\n",
               "    internal: true\n    labels:\n      subnet: 172.30.0.0/24\n"
               "      ip_range: 172.30.0.128/25\n      gateway: 172.30.0.1\n"
               "    ipam:\n      config:\n        - subnet: 10.30.0.0/24\n"
               "          ip_range: 10.30.0.0/24\n          gateway: 10.30.0.1\n"),
         lambda: (_subnet_of("sandbox-net"), _ipam_of("sandbox-net", "ip_range"),
                  _ipam_of("sandbox-net", "gateway"))
         == ("172.30.0.0/24", "172.30.0.128/25", "172.30.0.1")),
        ("restart in a label", "docker-compose.yml",
         _swap("    restart: always\n",
               '    labels:\n      restart: always\n    restart: "no"\n'),
         lambda: _restart_of("egress-proxy") == "always"),
        ("masquerade in a label", "docker-compose.yml",
         _swap("    driver_opts:\n      com.docker.network.bridge.enable_ip_masquerade",
               "    labels:\n      com.docker.network.bridge.enable_ip_masquerade"),
         lambda: _masquerade_off("control-ui-net")),
        ("user in a label", "docker-compose.yml",
         _edits(_swap('    labels:\n      dockade.secrets-epoch: "${DOCKADE_SECRETS_EPOCH:-}"\n',
                      '    labels:\n      dockade.secrets-epoch: "${DOCKADE_SECRETS_EPOCH:-}"\n'
                      '      user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n'),
                _swap('    user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n',
                      '    user: "0"\n')),
         _rule(GatewayPlacementTests,
               "test_the_gateway_runs_as_a_user_that_can_read_the_secrets_mount")),
        ("image in a label", "docker-compose.yml",
         _swap("    image: dockade-control-plane\n",
               "    labels:\n      image: dockade-control-plane\n    image: other\n"),
         _rule(BackupToolTargetsAgreeTests, "test_the_image_is_the_one_compose_builds")),
        ("read_only under bind", "docker-compose.yml",
         _swap("        read_only: true\n        bind:\n          create_host_path: false\n",
               "        read_only: false\n        bind:\n          create_host_path: false\n"
               "          x-was:\n            read_only: true\n"),
         _rule(GatewayPlacementTests,
               "test_the_secrets_mount_is_read_only_and_never_made_by_docker")),
        ("writable long-form tool-audit, :ro in a label", "docker-compose.yml",
         _edits(_swap("      - tool-audit:/var/log/tool-gateway:ro\n",
                      "      - type: volume\n        source: tool-audit\n"
                      "        target: /var/log/tool-gateway\n"),
                _swap("    volumes:\n      - control-state:",
                      "    labels:\n      - tool-audit:/var/log/tool-gateway:ro\n"
                      "    volumes:\n      - control-state:")),
         _rule(OutcomeStreamWiringTests, "test_the_control_plane_mounts_it_read_only")),
        ("long-form tool-audit on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - type: volume\n        source: tool-audit\n"
               "        target: /x\n    read_only: true\n"),
         _rule(OutcomeStreamWiringTests, "test_nothing_else_touches_it")),
        ("writable long-form egress-audit, :ro in a label", "docker-compose.yml",
         _edits(_swap("      - egress-audit:/var/log/egress:ro\n",
                      "      - type: volume\n        source: egress-audit\n"
                      "        target: /var/log/egress\n"),
                _swap("    volumes:\n      - control-state:",
                      "    labels:\n      - egress-audit:/var/log/egress:ro\n"
                      "    volumes:\n      - control-state:")),
         _rule(AuditStoreVolumeTests,
               "test_the_proxy_writes_its_stream_and_the_control_plane_reads_it")),
        ("quoted egress-audit on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               '    volumes:\n      - type: volume\n        source: "egress-audit"\n'
               "        target: /x\n    read_only: true\n"),
         _rule(AuditStoreVolumeTests,
               "test_the_proxy_writes_its_stream_and_the_control_plane_reads_it")),
        ("long-form control-state, read-only, on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - type: volume\n        source: control-state\n"
               "        target: /x\n        read_only: true\n    read_only: true\n"),
         _rule(AuditStoreVolumeTests, "test_the_control_plane_alone_mounts_the_store")),
        ("long-form tool-content on the control plane", "docker-compose.yml",
         _swap("      - tool-audit:/var/log/tool-gateway:ro\n",
               "      - tool-audit:/var/log/tool-gateway:ro\n"
               "      - type: volume\n        source: tool-content\n"
               "        target: /var/log/tool-content\n        read_only: true\n"),
         _rule(ContentVolumeWiringTests, "test_nothing_else_touches_it")),
        ("quoted tool-content on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               '    volumes:\n      - type: volume\n        source: "tool-content"\n'
               "        target: /x\n    read_only: true\n"),
         _rule(ContentVolumeWiringTests, "test_nothing_else_touches_it")),
        ("tasks-state in a label, mounted elsewhere", "docker-compose.yml",
         _edits(_swap("      - tasks-state:/var/lib/task-registry\n",
                      "      - type: volume\n        source: tasks-state\n"
                      "        target: /elsewhere\n"),
                _swap('    restart: unless-stopped\n'
                      '    # Which unlocked tmpfs generation this container holds (see tool-gateway above).\n'
                      '    labels:\n      dockade.secrets-epoch: "${DOCKADE_SECRETS_EPOCH:-}"\n',
                      "    restart: unless-stopped\n    labels:\n"
                      "      - tasks-state:/var/lib/task-registry\n")),
         _rule(TaskRegistryPlacementTests,
               "test_its_store_is_a_volume_of_its_own_where_the_store_looks")),
        ("pin in an x- key", "mcp-servers.yml",
         _edits(_swap("    networks:\n      mcp-net:\n",
                      "    x-plan:\n      mcp-net:\n        ipv4_address: 172.28.0.11\n"
                      "    networks:\n      mcp-net:\n"),
                _swap("        ipv4_address: 172.28.0.11\n    environment:",
                      "        priority: 1\n    environment:")),
         _rule(McpServerPlacementTests, "test_every_mcp_server_pins_its_address")),
        ("pin in a command block", "mcp-servers.yml",
         _edits(_swap('    command: ["http", "--listen-host", "0.0.0.0", "--port", "8082"]\n',
                      "    command: |\n      http\n      mcp-net:\n"
                      "        ipv4_address: 172.28.0.11\n"),
                _swap("        ipv4_address: 172.28.0.11\n    environment:",
                      "        priority: 1\n    environment:")),
         _rule(McpServerPlacementTests, "test_every_mcp_server_pins_its_address")),
        ("old probe in a comment", "docker-compose.yml",
         _swap("          import os, urllib.request as u;\n"
               "          u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' %\n"
               "          (os.environ['TASKS_AGENT_BIND'], os.environ['TASKS_AGENT_PORT']),"
               " timeout=3)\n",
               "          import socket; socket.create_connection(('127.0.0.1', 1), 3)\n"
               "        # was: u.build_opener(u.ProxyHandler({})).open('http://%s:%s/healthz' %"
               " (os.environ['TASKS_AGENT_BIND'], os.environ['TASKS_AGENT_PORT']))\n"),
         _rule(TaskRegistryPlacementTests,
               "test_the_healthcheck_dials_the_agent_listener_where_it_binds")),
        ("quoted tool-audit on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               '    volumes:\n      - type: volume\n        source: "tool-audit"\n'
               "        target: /x\n    read_only: true\n"),
         _rule(OutcomeStreamWiringTests, "test_nothing_else_touches_it")),
        ("quoted tasks-state on a server", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - type: volume\n        source: 'tasks-state'\n"
               "        target: /var/lib/task-registry\n    read_only: true\n"),
         _rule(TaskRegistryPlacementTests,
               "test_its_store_is_a_volume_of_its_own_where_the_store_looks")),
        ("read_only under bind over the item's", "docker-compose.yml",
         _swap("        read_only: true\n        bind:\n          create_host_path: false\n",
               "        read_only: false\n        bind:\n          create_host_path: false\n"
               "          read_only: true\n"),
         _rule(GatewayPlacementTests,
               "test_the_secrets_mount_is_read_only_and_never_made_by_docker")),
        ("old probe after an item", "docker-compose.yml",
         _probe_in_a_comment_after("        - python3"),
         _rule(TaskRegistryPlacementTests,
               "test_the_healthcheck_dials_the_agent_listener_where_it_binds")),
        ("old probe after the -c item", "docker-compose.yml",
         _probe_in_a_comment_after("        - -c"),
         _rule(TaskRegistryPlacementTests,
               "test_the_healthcheck_dials_the_agent_listener_where_it_binds")),
        ("proxy in a comment", "mcp-servers.yml",
         _swap("      HTTPS_PROXY: http://egress-proxy:8080\n",
               "      HTTPS_PROXY: http://203.0.113.9:3128 # was egress-proxy\n"),
         _rule(McpServerPlacementTests, "test_mcp_servers_are_told_to_use_the_proxy")),
        ("volume name in a label", "docker-compose.yml",
         _swap("    name: dockade-control-state\n",
               "    name: dockade-other\n    labels:\n      name: dockade-control-state\n"),
         _rule(BackupToolTargetsAgreeTests, "test_the_volume_is_the_one_compose_names")),
        # Root, unquoted, which a check for `"0:` passes.
        ("gateway root, unquoted", "docker-compose.yml",
         _swap('    # and write nothing.\n    user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n',
               "    # and write nothing.\n    user: 0:${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}\n"),
         _rule(GatewayPlacementTests,
               "test_the_gateway_runs_as_a_user_that_can_read_the_secrets_mount")),
        ("registry root, unquoted", "docker-compose.yml",
         _swap('exports both.\n    user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n',
               "exports both.\n    user: 0:${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}\n"),
         _rule(TaskRegistryPlacementTests, "test_it_runs_as_a_user_that_can_read_its_secret")),
        ("gateway root by default", "docker-compose.yml",
         _swap('    # and write nothing.\n    user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n',
               '    # and write nothing.\n    user: "${DOCKADE_UID:-0}:${DOCKADE_GID:-0}"\n'),
         _rule(GatewayPlacementTests,
               "test_the_gateway_runs_as_a_user_that_can_read_the_secrets_mount")),
        ("registry root by default", "docker-compose.yml",
         _swap('exports both.\n    user: "${DOCKADE_UID:-1000}:${DOCKADE_GID:-1000}"\n',
               'exports both.\n    user: "${DOCKADE_UID:-0}:${DOCKADE_GID:-0}"\n'),
         _rule(TaskRegistryPlacementTests, "test_it_runs_as_a_user_that_can_read_its_secret")),
        ("cap_drop in an x- key", "mcp-servers.yml",
         _swap("    cap_drop:\n      - ALL\n", "    x-was:\n      cap_drop:\n        - ALL\n"),
         _rule(EveryServiceDropsEveryCapabilityTests,
               "test_every_service_drops_all_and_adds_none")),
        ("security_opt in an x- key", "mcp-servers.yml",
         _swap("    security_opt:\n      - no-new-privileges:true\n",
               "    x-was:\n      security_opt:\n        - no-new-privileges:true\n"),
         _rule(EveryServiceDropsEveryCapabilityTests,
               "test_every_service_sets_no_new_privileges")),
        ("profiles in an x- key", "docker-compose.yml",
         _swap("    profiles:\n      - tasks\n    build:\n      context: ./task-registry\n",
               "    x-was:\n      profiles:\n        - tasks\n"
               "    build:\n      context: ./task-registry\n"),
         _rule(TaskRegistryPlacementTests,
               "test_it_publishes_no_port_and_nothing_waits_on_it")),
        ("depends_on in an x- key", "docker-compose.yml",
         _swap("    depends_on:\n      tasks:\n        condition: service_healthy\n",
               "    x-was:\n      depends_on:\n        tasks:\n"
               "          condition: service_healthy\n"),
         _rule(TasksUiBindTests, "test_it_runs_with_the_registry_and_waits_for_it")),
        ("loopback publish in an x- key", "docker-compose.yml",
         _swap('    ports:\n      - "127.0.0.1:${DOCKADE_UI_PORT:-28090}:8090"\n',
               '    ports:\n      - "0.0.0.0:${DOCKADE_UI_PORT:-28090}:8090"\n'
               '    x-was:\n      ports:\n        - "127.0.0.1:${DOCKADE_UI_PORT:-28090}:8090"\n'),
         _rule(PublishedPortTests, "test_only_the_two_uis_publish_and_only_on_loopback")),
        ("sysctls in an x- key", "docker-compose.yml",
         _swap('    sysctls:\n      net.ipv4.ip_forward: "0"\n    healthcheck:',
               '    sysctls:\n      net.ipv4.ip_forward: "1"\n'
               '    x-was:\n      sysctls:\n        net.ipv4.ip_forward: "0"\n    healthcheck:'),
         _rule(EveryMultiHomedServiceForwardsNothingTests,
               "test_every_multi_homed_service_turns_forwarding_off")),
        ("networks in an x- key", "mcp-servers.yml",
         _swap(_GITHUB_NETWORKS,
               "    networks:\n      sandbox-net:\n        ipv4_address: 172.30.0.12\n"
               "    x-was:\n      networks:\n        mcp-net:\n"
               "          ipv4_address: 172.28.0.11\n"),
         _rule(McpServerPlacementTests, "test_mcp_servers_never_join_the_agent_network")),
    ]

    #: (what, file, edit of the real text, a rule's reading, what it must do on the
    #: edit: ``holds``, ``fails`` or ``raises``). Each restates a field in another
    #: shape Compose takes; a reader reads it alike, or raises ComposeShapeError.
    SHAPE_MUTANTS: ClassVar[list[tuple[str, str, Callable[[str], str],
                                       Callable[[], bool], str]]] = [
        ("networks as a list, the agent's among them", "mcp-servers.yml",
         _swap(_GITHUB_NETWORKS, "    networks:\n      - mcp-net\n      - sandbox-net\n"),
         _rule(McpServerPlacementTests, "test_mcp_servers_never_join_the_agent_network"),
         "fails"),
        ("networks as a list, names alone read", "mcp-servers.yml",
         _swap(_GITHUB_NETWORKS, "    networks:\n      - mcp-net\n"),
         _rule(McpServerPlacementTests, "test_mcp_servers_never_join_the_agent_network"),
         "holds"),
        ("environment as a list", "mcp-servers.yml", _environment_as_list,
         _rule(McpServerPlacementTests, "test_mcp_servers_are_told_to_use_the_proxy"),
         "holds"),
        ("environment as a list, a proxy from the host", "mcp-servers.yml",
         _edits(_environment_as_list,
                _swap("      - HTTPS_PROXY=http://egress-proxy:8080\n", "      - HTTPS_PROXY\n")),
         _rule(McpServerPlacementTests, "test_mcp_servers_are_told_to_use_the_proxy"),
         "raises"),
        ("depends_on as a list", "docker-compose.yml",
         _swap("      control-plane:\n        condition: service_healthy\n"
               "    # The proxy resolves",
               "      - control-plane\n    # The proxy resolves"),
         _rule(TaskRegistryPlacementTests,
               "test_it_publishes_no_port_and_nothing_waits_on_it"), "holds"),
        ("depends_on as a list, on the registry", "mcp-servers.yml",
         _swap("    depends_on:\n      egress-proxy:\n        condition: service_healthy\n",
               "    depends_on:\n      - egress-proxy\n      - tasks\n"),
         _rule(TaskRegistryPlacementTests,
               "test_it_publishes_no_port_and_nothing_waits_on_it"), "fails"),
        ("depends_on as a list, so only started", "docker-compose.yml",
         _swap("    depends_on:\n      tasks:\n        condition: service_healthy\n",
               "    depends_on:\n      - tasks\n"),
         _rule(TasksUiBindTests, "test_it_runs_with_the_registry_and_waits_for_it"), "fails"),
        ("depends_on with no condition, so only started", "docker-compose.yml",
         _swap("    depends_on:\n      tasks:\n        condition: service_healthy\n",
               "    depends_on:\n      tasks:\n        required: true\n"),
         _rule(TasksUiBindTests, "test_it_runs_with_the_registry_and_waits_for_it"), "fails"),
        ("a long-form port", "docker-compose.yml",
         _swap('      - "127.0.0.1:${DOCKADE_UI_PORT:-28090}:8090"\n',
               '      - target: "8090"\n        published: ${DOCKADE_UI_PORT:-28090}\n'
               "        host_ip: 127.0.0.1\n"),
         _rule(ControlPlaneUiBindTests,
               "test_the_publish_and_the_healthcheck_reach_the_port_it_serves"), "holds"),
        ("a long-form port on every address", "docker-compose.yml",
         _swap('      - "127.0.0.1:${DOCKADE_UI_PORT:-28090}:8090"\n',
               '      - target: "8090"\n        published: ${DOCKADE_UI_PORT:-28090}\n'),
         _rule(PublishedPortTests, "test_only_the_two_uis_publish_and_only_on_loopback"),
         "fails"),
        ("a long-form port in host mode", "docker-compose.yml",
         _swap('      - "127.0.0.1:${DOCKADE_UI_PORT:-28090}:8090"\n',
               '      - target: "8090"\n        published: ${DOCKADE_UI_PORT:-28090}\n'
               "        host_ip: 127.0.0.1\n        mode: host\n"),
         _rule(PublishedPortTests, "test_only_the_two_uis_publish_and_only_on_loopback"),
         "raises"),
        ("a healthcheck test as a string", "docker-compose.yml", _tasks_probe_as_a_string,
         _rule(TaskRegistryPlacementTests,
               "test_the_healthcheck_dials_the_agent_listener_where_it_binds"), "holds"),
        ("tmpfs as a string", "docker-compose.yml",
         _swap("    read_only: true\n    tmpfs:\n      - /tmp\n    cap_drop:",
               "    read_only: true\n    tmpfs: /tmp\n    cap_drop:"),
         _rule(TasksUiBindTests, "test_it_writes_nothing_but_a_tmpfs"), "holds"),
        ("build as a string", "docker-compose.yml",
         _swap("    build:\n      # Repo root, to COPY ui-common/ beside the UI's own files.\n"
               "      context: .\n      dockerfile: control-plane-ui/Dockerfile\n",
               "    build: .\n"),
         _rule(ControlPlaneUiBindTests,
               "test_the_image_is_built_from_the_root_to_reach_ui_common"), "fails"),
        # A shape no reader takes, read by a rule that reads absent networks as none.
        ("networks as a scalar", "mcp-servers.yml",
         _swap(_GITHUB_NETWORKS, "    networks: tasks-operator-net\n"),
         _rule(TaskRegistryPlacementTests, "test_nothing_else_joins_the_operator_network"),
         "raises"),
        ("sysctls as a list", "docker-compose.yml",
         _swap('    sysctls:\n      net.ipv4.ip_forward: "0"\n    healthcheck:',
               "    sysctls:\n      - net.ipv4.ip_forward=0\n    healthcheck:"),
         _rule(EveryMultiHomedServiceForwardsNothingTests,
               "test_every_multi_homed_service_turns_forwarding_off"),
         "holds"),
    ]

    #: (what, file, edit of the real text, a refusing rule's reading that holds on the
    #: real files and must not on the edit). Each puts what the rule refuses where only
    #: a scan of every key and scalar of the service or file finds it.
    REACH_MUTANTS: ClassVar[list[tuple[str, str, Callable[[str], str],
                                       Callable[[], bool]]]] = [
        ("a socket in a label", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    labels:\n      note: /var/run/docker.sock\n    read_only: true\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests, "test_no_line_names_a_runtime_socket")),
        ("a socket as a label's key", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    labels:\n      docker.sock: mounted\n    read_only: true\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests, "test_no_line_names_a_runtime_socket")),
        ("the secrets in a label", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    labels:\n      note: ${MCP_SECRETS:-./secrets}\n    read_only: true\n"),
         _rule(GatewayPlacementTests, "test_no_other_service_is_given_the_secrets")),
        ("the secrets, short form, in a label list", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    labels:\n      - ${MCP_SECRETS:-./secrets}:/x\n    read_only: true\n"),
         _rule(GatewayPlacementTests, "test_no_service_mounts_the_secrets_in_the_short_form")),
        ("the secrets directory named to the registry in a label", "docker-compose.yml",
         _swap('    labels:\n      dockade.secrets-epoch: "${DOCKADE_SECRETS_EPOCH:-}"\n'
               '    networks:\n      # The agent listener',
               '    labels:\n      dockade.secrets-epoch: "${DOCKADE_SECRETS_EPOCH:-}"\n'
               '      note: /run/dockade/secrets\n'
               '    networks:\n      # The agent listener'),
         _rule(TaskRegistryPlacementTests, "test_it_is_given_its_own_secret_file_alone_read_only")),
        ("a required variable in a label", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    labels:\n      note: ${X:?}\n    read_only: true\n"),
         _rule(McpServerPlacementTests, "test_no_variable_is_required_at_interpolation_time")),
        ("a runtime path, short form", "mcp-servers.yml",
         _swap("    read_only: true\n", "    volumes:\n      - /var/run:/x\n    read_only: true\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests,
               "test_no_host_path_is_a_runtime_socket_or_holds_one")),
        ("a runtime path, long form", "mcp-servers.yml",
         _swap("    read_only: true\n",
               "    volumes:\n      - type: bind\n        source: /var/run\n"
               "        target: /x\n    read_only: true\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests,
               "test_no_host_path_is_a_runtime_socket_or_holds_one")),
        ("a path only the environment names", "mcp-servers.yml",
         _swap("    read_only: true\n", "    volumes:\n      - ${SOCK}:/x:ro\n    read_only: true\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests,
               "test_no_host_path_is_a_runtime_socket_or_holds_one")),
        ("a volume's device under driver_opts", "docker-compose.yml",
         _swap("    name: dockade-egress-audit\n",
               "    name: dockade-egress-audit\n    driver_opts:\n      type: none\n"
               "      o: bind\n      device: /var/run\n"),
         _rule(NoServiceHoldsTheRuntimeSocketTests,
               "test_no_host_path_is_a_runtime_socket_or_holds_one")),
    ]

    #: (what, edit of the real Makefile)
    MAKEFILE_MUTANTS: ClassVar[list[tuple[str, Callable[[str], str]]]] = [
        ("a second assignment", lambda t: t + "COMPOSE += -f x.yml\n"),
        ("target-specific", lambda t: t + "up: COMPOSE += -f x.yml\n"),
        ("in a recipe's eval", lambda t: t + "x:\n\t$(eval COMPOSE += -f x.yml)\n"),
        ("define", lambda t: t + "define COMPOSE\ndocker compose\nendef\n"),
        ("override", _swap("COMPOSE :=", "override COMPOSE :=")),
        ("reordered", _swap("-f docker-compose.yml -f mcp-servers.yml",
                            "-f mcp-servers.yml -f docker-compose.yml")),
        ("an extra file", _swap("-f mcp-servers.yml", "-f mcp-servers.yml -f x.yml")),
        ("an include", lambda t: t + "-include local.mk\n"),
    ]

    def test_each_compose_file_is_in_the_form_the_readers_read(self):
        for name in (*COMPOSE_FILES, EXAMPLE):
            with self.subTest(file=name):
                self.assertEqual(_form_violations(name, (ROOT / name).read_text()), [])

    def test_every_form_outside_it_is_named(self):
        for what, name, edit, form in self.MUTANTS:
            with self.subTest(mutant=what):
                found = _form_violations(name, edit((ROOT / name).read_text()))
                self.assertTrue([v for v in found if form in v], found)

    def test_a_refused_file_is_never_read_as_a_tree(self):
        for what, name, edit, form in self.MUTANTS:
            with self.subTest(mutant=what):
                with self.assertRaises(ComposeFormError) as refused:
                    _compose_tree(name, edit((ROOT / name).read_text()))
                self.assertIn(form, str(refused.exception))

    def test_each_accepted_edit_is_accepted(self):
        for what, name, edit in self.ACCEPTED:
            with self.subTest(edit=what):
                self.assertEqual(_form_violations(name, edit((ROOT / name).read_text())), [])

    def outcome(self, name: str, edit: Callable[[str], str],
                reading: Callable[[], bool]) -> str:
        """``holds``, ``fails`` or ``raises`` (ComposeShapeError): a reading on the
        real files, then with one file edited, which the gate must accept."""
        self.assertTrue(reading())
        text = edit((ROOT / name).read_text())
        self.assertEqual(_form_violations(name, text), [])
        with mock.patch.dict(COMPOSE_TEXTS, {name: text}):
            try:
                return "holds" if reading() else "fails"
            except AssertionError:  # the reader found no key: also a failing rule
                return "fails"
            except ComposeShapeError:
                return "raises"

    def test_each_anchored_reader_reads_a_key_at_its_own_depth(self):
        for what, name, edit, reading in self.READER_MUTANTS:
            with self.subTest(mutant=what):
                if edit is _LABEL_BLOCK_SCALAR:
                    # Refused before any rule reads it: a MUTANTS row too.
                    found = _form_violations(name, edit((ROOT / name).read_text()))
                    self.assertTrue([v for v in found if _BLOCK_SCALAR_ELSEWHERE in v])
                    continue
                self.assertEqual(self.outcome(name, edit, reading), "fails")

    def test_each_shape_compose_takes_is_read_alike_or_refused(self):
        for what, name, edit, reading, want in self.SHAPE_MUTANTS:
            with self.subTest(mutant=what):
                self.assertEqual(self.outcome(name, edit, reading), want)
        self.assertIn("raises", {want for *_, want in self.SHAPE_MUTANTS})

    def test_each_refusing_rule_reads_every_key_and_scalar(self):
        for what, name, edit, reading in self.REACH_MUTANTS:
            with self.subTest(mutant=what):
                self.assertEqual(self.outcome(name, edit, reading), "fails")

    def test_the_makefile_merges_exactly_the_files_read_here(self):
        self.assertEqual(_makefile_compose_violations((ROOT / "Makefile").read_text()), [])

    def test_every_other_compose_assignment_fails_the_pin(self):
        makefile = (ROOT / "Makefile").read_text()
        for what, edit in self.MAKEFILE_MUTANTS:
            with self.subTest(mutant=what):
                self.assertNotEqual(_makefile_compose_violations(edit(makefile)), [])


#: Same arrangement as ``test_control_plane_ui_js.py``: without PyYAML the parity
#: tests skip, and DOCKADE_REQUIRE_TOOLS turns the skip into a failure.
_STRICT = bool(os.environ.get("DOCKADE_REQUIRE_TOOLS"))
#: Reads a JSON list of texts on stdin, writes their trees.
_PYYAML_TREES = ("import json, sys, yaml\n"
                 "json.dump([yaml.load(t, Loader=yaml.BaseLoader)"
                 " for t in json.load(sys.stdin)], sys.stdout)\n")


def _shebang_python(script: str) -> list[str] | None:
    """The command a script's ``#!`` line names, if it runs a Python: an interpreter
    named ``python...``, given or found by ``env``. Anything else, a ``/bin/sh``
    wrapper say, would be run with Python's arguments."""
    with open(script, encoding="utf-8", errors="replace") as text:
        first = text.readline()
    command = shlex.split(first[2:]) if first.startswith("#!") else []
    if command and os.path.basename(command[0]) == "env":
        interpreter = command[1] if len(command) > 1 else ""
    else:
        interpreter = command[0] if command else ""
    return command if os.path.basename(interpreter).startswith("python") else None


def _pyyaml_command() -> list[str] | None:
    """A Python that imports PyYAML: this one, else the one yamllint's shebang names,
    since yamllint needs PyYAML; or None. Run, not imported, so the unit suite itself
    still needs no package."""
    commands = [[sys.executable]]
    yamllint = shutil.which("yamllint")
    if yamllint is not None and (command := _shebang_python(yamllint)):
        commands.append(command)
    for command in commands:
        try:
            found = subprocess.run(  # noqa: S603 (an interpreter path, fixed arguments)
                [*command, "-I", "-c", "import yaml"], stdin=subprocess.DEVNULL,
                capture_output=True, timeout=60, check=False)
        except OSError:
            continue
        if found.returncode == 0:
            return command
    return None


class PyyamlLookupTests(unittest.TestCase):
    """Which ``#!`` lines ``_pyyaml_command`` will run as a Python."""

    CASES: ClassVar[list[tuple[str, list[str] | None]]] = [
        ("#!/home/u/.local/share/pipx/venvs/yamllint/bin/python\n",
         ["/home/u/.local/share/pipx/venvs/yamllint/bin/python"]),
        ("#!/usr/bin/env python3\n", ["/usr/bin/env", "python3"]),
        ("#!/bin/sh\n", None),
        ("#!/usr/bin/env sh\n", None),
        ("#!/usr/bin/env\n", None),
        ("import yamllint\n", None),
    ]

    def test_only_a_python_shebang_is_taken(self):
        with tempfile.TemporaryDirectory() as tmp:
            for first, want in self.CASES:
                with self.subTest(shebang=first):
                    script = Path(tmp) / "yamllint"
                    script.write_text(first + "rest\n")
                    self.assertEqual(_shebang_python(str(script)), want)


class ComposeTreeParityTests(unittest.TestCase):
    """``_compose_tree`` reads what PyYAML's ``BaseLoader`` reads, on every file the
    gate accepts that this suite has: the real ones, each table's edits, and the forms
    the subset allows that the real files lack."""

    #: (what, text), each read as mcp-servers.yml.
    SYNTHETIC: ClassVar[list[tuple[str, str]]] = [
        ("quoted scalars",
         "services:\n  x:\n    image: 'it''s'\n    hostname: \"a 'b' # c\"\n"
         "    environment:\n      A: 'x # not a comment'\n      B: plain # a comment\n"
         "      C: \"1\"  # after a quote\n      D: a#b\n"),
        ("literal and folded blocks",
         "services:\n  x:\n    command: |\n      run  \n      # a line of text\n"
         "        deeper\n    entrypoint: |-\n      one\n      two\n"
         "    healthcheck:\n      test:\n        - CMD\n        - >\n"
         "          folded  \n          text\n\n    restart: always\n"),
        ("a line of spaces past a literal block's indent",
         "services:\n  x:\n    command: |\n      a\n" + " " * 9 + "\n    restart: x\n"),
        ("a block with no lines, and one at the end of the text",
         "services:\n  x:\n    command: |\n    entrypoint: >\n      a\n      b"),
        ("a block, then a line of spaces, at the end of the text",
         "services:\n  x:\n    command: |\n      a\n  "),
        ("a quoted list and a sequence of mappings",
         "services:\n  x:\n    command: [\"a b\", \"c\"]\n    volumes:\n"
         "      - type: bind\n        bind:\n          create_host_path: false\n"
         "      - a:/b\n"),
    ]

    command: ClassVar[list[str]]

    @classmethod
    def setUpClass(cls) -> None:
        command = _pyyaml_command()
        if command is not None:
            cls.command = command
            return
        if _STRICT:
            raise AssertionError(
                "no Python here imports PyYAML and DOCKADE_REQUIRE_TOOLS is set — "
                "refusing to report success for the compose tree's parity tests. "
                "Install yamllint, or drop strict mode to skip them knowingly.")
        raise unittest.SkipTest("no Python here imports PyYAML")

    def assert_parity(self, docs: list[tuple[str, str, str]]) -> None:
        """Each (what, file, text) read alike by the tree and by PyYAML."""
        self.assertTrue(docs)
        run = subprocess.run(  # noqa: S603 (an interpreter path, fixed arguments)
            [*self.command, "-I", "-c", _PYYAML_TREES],
            input=json.dumps([text for _, _, text in docs]),
            capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        for (what, name, text), want in zip(docs, json.loads(run.stdout), strict=True):
            with self.subTest(what=what):
                self.assertEqual(_compose_tree(name, text), want)

    def test_the_real_files(self):
        self.assert_parity([(name, name, (ROOT / name).read_text())
                            for name in (*COMPOSE_FILES, EXAMPLE)])

    def test_every_edit_the_gate_accepts(self):
        tables = ComposeFormTests
        edits = [(what, name, edit) for what, name, edit, *_ in
                 (*tables.MUTANTS, *tables.READER_MUTANTS, *tables.ACCEPTED,
                  *tables.SHAPE_MUTANTS, *tables.REACH_MUTANTS)]
        docs = [(what, name, text) for what, name, edit in edits
                if not _form_violations(name, text := edit((ROOT / name).read_text()))]
        # Every MUTANTS edit is refused, and so is the one READER_MUTANTS row that is
        # also a MUTANTS row.
        self.assertEqual(len(docs), len(edits) - len(tables.MUTANTS) - 1)
        self.assert_parity(docs)

    def test_the_forms_the_files_lack(self):
        docs = [(what, "mcp-servers.yml", text) for what, text in self.SYNTHETIC]
        for what, name, text in docs:
            with self.subTest(what=what):
                self.assertEqual(_form_violations(name, text), [])
        self.assert_parity(docs)


class BackupRestoreRecipeTests(_MakeRun):
    """``backup``, ``restore`` and ``restore-tasks`` run against a stub ``docker`` that
    logs each call, answers every inspect, says the registry is running when asked, and
    has the store's tool (the ``python3`` entrypoint) exit with the status a test sets,
    as it does the preflights' ``test`` that the image has the tool's file. What is
    checked is which calls the recipe makes after the tool: a restart on every status
    but the sidecar one.

    A test that sets an export status instead routes the tool's calls apart: both
    snapshots stream a SQLite header and succeed, and only ``export.py`` exits with
    that status, so ``backup`` reaches its export."""

    SIDECAR_LEFT = "3"

    def setUp(self):
        super().setUp()
        self.backups = self.tmp / "backups"
        self.calls = self.tmp / "docker-calls"
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(f"""#!/bin/sh
# One line a call, whatever newlines an argument holds.
printf '%s\\n' "$*" | tr '\\n' ' ' >> "{self.calls}"; echo >> "{self.calls}"
case " $* " in
  *" --entrypoint python3 "*" export.py "*) if [ -n "$EXPORT_STATUS" ]; then
      cat > /dev/null; echo "# Tasks"; exit "$EXPORT_STATUS"; fi;;
  *" --entrypoint test "*) exit "${{PREFLIGHT_STATUS:-0}}";;
esac
case " $* " in
  *" --entrypoint python3 "*) cat > /dev/null
    if [ -n "$EXPORT_STATUS" ]; then printf 'SQLite format 3\\000rest'; exit 0; fi
    exit "$TOOL_STATUS";;
  " compose "*" ps "*) if [ -z "$STOPPED" ]; then echo 0123456789ab; fi;;
esac
""")
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def run_target(self, *args: str, tool_status: str, stopped: bool = False,
                   export_status: str = "", preflight_status: str = "0",
                   ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        run = self.make(*args, path=self.path,
                        env={"TOOL_STATUS": tool_status, "BACKUP_DIR": str(self.backups),
                             "STOPPED": "1" if stopped else "",
                             "EXPORT_STATUS": export_status,
                             "PREFLIGHT_STATUS": preflight_status})
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return run, calls

    def after_tool(self, calls: list[str]) -> list[str]:
        tool = [i for i, c in enumerate(calls) if "--entrypoint python3" in c]
        self.assertEqual(len(tool), 1, calls)
        return calls[tool[0] + 1:]

    def backup_file(self, name: str) -> str:
        path = self.tmp / name
        path.write_bytes(b"SQLite format 3\0" + b"\0" * 100)
        return str(path)

    def restore(self, target: str, prefix: str, tool_status: str, stopped: bool = False):
        return self.run_target(target, f"FILE={self.backup_file(prefix + '-x.db')}",
                               "FORCE=1", tool_status=tool_status, stopped=stopped)

    def test_an_image_without_the_store_tool_stops_both_before_anything_runs(self):
        for args in (("backup",),
                     ("restore", f"FILE={self.backup_file('dockade-control-x.db')}",
                      "FORCE=1")):
            with self.subTest(target=args[0]):
                self.calls.unlink(missing_ok=True)
                run, calls = self.run_target(*args, tool_status="0", preflight_status="1")
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertIn("image predates store_backup.py — make up rebuilds it",
                              run.stdout)
                self.assertTrue([c for c in calls if "--entrypoint test " in c
                                 and " -f store_backup.py " in f"{c} "], calls)
                self.assertFalse([c for c in calls if "--entrypoint python3" in c
                                  or c.startswith("compose ")], calls)

    def test_a_restore_that_left_a_sidecar_does_not_start_the_stack(self):
        for target, prefix in (("restore", "dockade-control"),
                               ("restore-tasks", "dockade-tasks")):
            with self.subTest(target=target):
                self.calls.unlink(missing_ok=True)
                run, calls = self.restore(target, prefix, self.SIDECAR_LEFT)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertIn(f"{target}: ", run.stdout)
                self.assertIn("stopped while that file is there", run.stdout)
                self.assertEqual(self.after_tool(calls), [])

    def test_a_stopped_registry_left_with_a_sidecar_is_told_so(self):
        run, calls = self.restore("restore-tasks", "dockade-tasks", self.SIDECAR_LEFT,
                                  stopped=True)
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("stays stopped while that file is there", run.stdout)
        self.assertFalse([c for c in calls if " up " in f"{c} "], calls)

    def test_a_refused_restore_starts_the_stack_again(self):
        for target, prefix, started in (("restore", "dockade-control", " up "),
                                        ("restore-tasks", "dockade-tasks",
                                         " up -d --wait --wait-timeout 120 tasks tasks-ui")):
            with self.subTest(target=target):
                self.calls.unlink(missing_ok=True)
                run, calls = self.restore(target, prefix, "1")
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertNotIn("stays stopped", run.stdout)
                [after] = self.after_tool(calls)
                self.assertTrue(after.startswith("compose "), after)
                self.assertIn(started, f"{after} ")

    def test_a_restore_that_ran_starts_the_stack_again(self):
        run, calls = self.restore("restore", "dockade-control", "0")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        [after] = self.after_tool(calls)
        self.assertIn(" up ", after)

    def test_a_failed_control_plane_snapshot_says_so_and_leaves_no_partial(self):
        run, calls = self.run_target("backup", tool_status="1")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("backup: FAILED — the control plane's snapshot did not run", run.stdout)
        self.assertNotIn("Left at", run.stdout)
        self.assertEqual(list(self.backups.iterdir()), [])
        # It stops there: the task registry's half is not tried.
        self.assertEqual(self.after_tool(calls), [])

    def backup_names(self) -> list[str]:
        return sorted(p.name for p in self.backups.iterdir())

    def test_a_failed_export_says_so_and_leaves_no_partial(self):
        run, calls = self.run_target("backup", tool_status="0", export_status="1")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertTrue([c for c in calls if " export.py" in c], calls)
        names = self.backup_names()
        self.assertEqual(len(names), 2, names)
        control, tasks = names
        self.assertRegex(control, r"^dockade-control-\d{8}T\d{6}Z\.db$")
        self.assertRegex(tasks, r"^dockade-tasks-\d{8}T\d{6}Z\.db$")
        self.assertEqual(run.stdout.splitlines()[-1],
                         f"backup: FAILED — the task registry's export failed, and "
                         f"{self.backups / tasks} is whole")
        self.assertNotIn("Left at", run.stdout)
        # Its own exit, not a `mv` of the removed partial stopping the recipe.
        self.assertNotIn("mv:", run.stderr)

    def test_an_export_that_ran_is_renamed(self):
        run, calls = self.run_target("backup", tool_status="0", export_status="0")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertTrue([c for c in calls if " export.py" in c], calls)
        names = self.backup_names()
        self.assertEqual(len(names), 3, names)
        self.assertRegex(names[0], r"^dockade-control-\d{8}T\d{6}Z\.db$")
        self.assertRegex(names[1], r"^dockade-tasks-\d{8}T\d{6}Z\.db$")
        self.assertEqual(names[2], names[1].removesuffix(".db") + ".md")


class AuditPruneRecipeTests(_MakeRun):
    """``audit-prune`` against a stub ``docker`` that logs each call and has the
    preflight's ``test`` and the program each exit with the status a test sets. The
    preflight checks the running container, since exec runs its filesystem rather than
    the image's."""

    PREFLIGHT = "exec control-plane test -f audit_prune.py"

    def setUp(self):
        super().setUp()
        self.calls = self.tmp / "docker-calls"
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(f"""#!/bin/sh
printf '%s\\n' "$*" >> "{self.calls}"
case " $* " in
  *" test -f "*) exit "$PREFLIGHT_STATUS";;
  *" python3 audit_prune.py "*) exit "$PRUNE_STATUS";;
esac
""")
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def prune(self, *args: str, preflight_status: str, prune_status: str = "0"
              ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        run = self.make("audit-prune", *args, path=self.path,
                        env={"PREFLIGHT_STATUS": preflight_status,
                             "PRUNE_STATUS": prune_status},
                        unset=("AUDIT_RETENTION_DAYS",))
        calls = self.calls.read_text().splitlines() if self.calls.exists() else []
        return run, calls

    def test_a_container_without_the_program_stops_before_it_runs(self):
        run, calls = self.prune(preflight_status="1")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("control-plane is not running, or runs an image that predates "
                      "audit_prune.py — make up starts or recreates it", run.stdout)
        self.assertEqual(calls, [self.PREFLIGHT])

    def test_the_program_runs_in_the_service_with_the_window(self):
        for args, days in (((), "30"), (("AUDIT_RETENTION_DAYS=90",), "90")):
            with self.subTest(args=args):
                self.calls.unlink(missing_ok=True)
                run, calls = self.prune(*args, preflight_status="0")
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(calls, [self.PREFLIGHT,
                                         f"exec -e AUDIT_RETENTION_DAYS={days} "
                                         f"control-plane python3 audit_prune.py"])

    def test_a_program_that_fails_fails_the_target(self):
        run, calls = self.prune(preflight_status="0", prune_status="1")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertEqual(len(calls), 2, calls)


class McpToolsRecipeTests(_MakeRun):
    """``mcp-tools`` against a stub ``docker`` answering ``ps`` with ``mcp-acme``,
    ``inspect`` with ``mcp-acme``'s mcp-net address, and ``run`` with a canned
    reply, so the recipe's pin, pipe, ``MCP_RAW`` wiring, and ``-d`` request id are
    exercised directly. The stub answers ``inspect`` only for the container
    ``mcp-acme`` and a format naming ``mcp-net``, and refuses any other call. Responses
    follow ``tool-gateway/discovery.py`` ``_response``'s rule, checked here for
    agreement."""

    ADDRESS = "172.28.0.42"

    NOTIFICATION = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}})
    SECOND_NOTIFICATION = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/message", "params": {}})
    SERVER_REQUEST = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "elicitation/create", "params": {}})
    RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "result": {
            "tools": [{"name": "list_widgets",
                       "annotations": {"readOnlyHint": True, "title": "List widgets"}}]}})
    OTHER_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": 2, "result": {
            "tools": [{"name": "wrong_id_tool"}]}})
    BOOL_ID_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": True, "result": {
            "tools": [{"name": "bool_id_tool"}]}})
    TRAILING_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "result": {
            "tools": [{"name": "second_id_1_tool"}]}})
    FLOAT_ID_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": 1.0, "result": {
            "tools": [{"name": "float_id_tool"}]}})
    NULL_ID_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": None, "result": {
            "tools": [{"name": "null_id_tool"}]}})
    NO_ID_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "result": {
            "tools": [{"name": "no_id_tool"}]}})
    ERROR_RESPONSE = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "boom"}})

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.discovery = load_discovery()
        makefile = (ROOT / "Makefile").read_text()
        block = re.search(r"(?ms)^define MCP_TOOLS_PY\n(.*?)^endef$", makefile)
        if not block:
            raise AssertionError("define MCP_TOOLS_PY not found in Makefile")
        id_match = re.search(r"(?m)^REQUEST_ID\s*=\s*(\d+)$", block.group(1))
        if not id_match:
            raise AssertionError("REQUEST_ID not found in MCP_TOOLS_PY")
        cls.request_id = int(id_match.group(1))

    @staticmethod
    def _sse(*payloads: str) -> str:
        return "".join(f"data: {p}\n\n" for p in payloads)

    def setUp(self):
        super().setUp()
        self.args_file = self.tmp / "docker-run-args"
        self.fixture_file = self.tmp / "reply-fixture"
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(f"""#!/bin/sh
case "$1" in
  ps) printf '%s\\n' mcp-acme;;
  inspect)
    case " $* " in *" --type container "*) ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    case "$*" in *'"mcp-net"'*) ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    case " $* " in *" mcp-acme ") ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    printf '%s\\n' "$INSPECT_ADDR"
    ;;
  run)
    printf '%s\\0' "$@" > "{self.args_file}"
    cat "$FIXTURE_FILE"
    ;;
  *) echo "unexpected docker call: $*" >&2; exit 99;;
esac
""")
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def probe(self, fixture: str, *extra: str, raw: bool = False,
              address: str = ADDRESS) -> subprocess.CompletedProcess[str]:
        self.fixture_file.write_text(fixture, encoding="utf-8")
        self.args_file.unlink(missing_ok=True)
        args = ["mcp-tools", "SERVER=acme", *extra]
        if raw:
            args.append("RAW=1")
        result = self.make(*args, path=self.path,
                           env={"FIXTURE_FILE": str(self.fixture_file),
                                "INSPECT_ADDR": address},
                           unset=("RAW", "MCP_RAW", "MCP_PORT", "MCP_PATH"))
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("command not found", result.stderr)
        return result

    def _run_argv(self) -> list[str]:
        return self.args_file.read_bytes().decode().rstrip("\0").split("\0")

    def test_probe_dials_the_inspected_address_with_the_name_as_host(self):
        run = self.probe(self._sse(self.RESPONSE))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        argv = self._run_argv()
        self.assertEqual(argv[argv.index("--resolve") + 1],
                         f"mcp-acme:8082:{self.ADDRESS}")
        self.assertIn("http://mcp-acme:8082/mcp", argv)

    def test_resolve_port_follows_mcp_port(self):
        run = self.probe(self._sse(self.RESPONSE), "MCP_PORT=3000")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        argv = self._run_argv()
        self.assertEqual(argv[argv.index("--resolve") + 1],
                         f"mcp-acme:3000:{self.ADDRESS}")
        self.assertIn("http://mcp-acme:3000/mcp", argv)

    def test_no_mcp_net_address_stops_before_the_probe_runs(self):
        run = self.probe(self._sse(self.RESPONSE), address="")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("mcp-tools: mcp-acme has no mcp-net address", run.stderr)
        self.assertFalse(self.args_file.exists(), "docker run was called")

    def _assert_agrees(self, fixture: str, raw_stdout: str) -> None:
        expected = self.discovery.response_message(fixture.encode(), self.request_id)
        self.assertEqual(json.loads(raw_stdout), expected)

    def test_recipe_body_carries_define_request_id(self):
        fixture = self._sse(self.RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        argv = self.args_file.read_bytes().decode().rstrip("\0").split("\0")
        body = json.loads(argv[argv.index("-d") + 1])
        self.assertIs(type(body["id"]), int)
        self.assertEqual(body["id"], self.request_id)

    def test_response_alone_lists_tools_and_count(self):
        fixture = self._sse(self.RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("RO  list_widgets", run.stdout)
        self.assertIn("1 tools, 0 not read-only", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_notification_then_response_lists_tools(self):
        fixture = self._sse(self.NOTIFICATION, self.RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("RO  list_widgets", run.stdout)
        self.assertIn("1 tools, 0 not read-only", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_non_json_then_response_lists_tools(self):
        fixture = self._sse("not json yet", self.RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("RO  list_widgets", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_json_non_object_then_response_lists_tools(self):
        fixture = self._sse("[1]", self.RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("RO  list_widgets", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_skips_server_request_other_id_and_bool_id_and_stops_at_first_match(self):
        fixture = self._sse(self.SERVER_REQUEST, self.OTHER_RESPONSE,
                            self.BOOL_ID_RESPONSE, self.RESPONSE,
                            self.TRAILING_RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("RO  list_widgets", run.stdout)
        self.assertNotIn("wrong_id_tool", run.stdout)
        self.assertNotIn("bool_id_tool", run.stdout)
        self.assertNotIn("second_id_1_tool", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_float_id_matching_request_id_is_taken(self):
        fixture = self._sse(self.NOTIFICATION, self.FLOAT_ID_RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("float_id_tool", run.stdout)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.FLOAT_ID_RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_null_id_and_absent_id_responses_are_taken(self):
        for payload, tool in ((self.NULL_ID_RESPONSE, "null_id_tool"),
                              (self.NO_ID_RESPONSE, "no_id_tool")):
            with self.subTest(tool=tool):
                fixture = self._sse(self.NOTIFICATION, payload)
                run = self.probe(fixture)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn(tool, run.stdout)
                raw = self.probe(fixture, raw=True)
                self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
                self.assertEqual(raw.stdout, payload + "\n")
                self._assert_agrees(fixture, raw.stdout)

    def test_notification_then_error_response_reports_error(self):
        fixture = self._sse(self.NOTIFICATION, self.ERROR_RESPONSE)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("mcp-tools: the server returned an error —", run.stderr)
        self.assertIn("boom", run.stderr)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.ERROR_RESPONSE + "\n")
        self._assert_agrees(fixture, raw.stdout)

    def test_no_response_with_notifications_only(self):
        fixture = self._sse(self.NOTIFICATION, self.SECOND_NOTIFICATION)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.NOTIFICATION + "\n")
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("mcp-tools: not an MCP reply — the server said:", run.stderr)
        self.assertIn("notifications/progress", run.stderr)

    def test_no_response_with_only_non_json_payloads(self):
        fixture = self._sse("first prose error", "second prose error")
        for raw_mode in (False, True):
            with self.subTest(raw=raw_mode):
                run = self.probe(fixture, raw=raw_mode)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertIn(
                    "mcp-tools: not an MCP reply — the server said: 'first prose error'",
                    run.stderr)
                self.assertEqual(run.stdout, "")

    def test_no_response_prose_then_notification(self):
        fixture = self._sse("bad token prose", self.NOTIFICATION)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, self.NOTIFICATION + "\n")
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn(
            "mcp-tools: not an MCP reply — the server said: 'bad token prose'",
            run.stderr)

    def test_no_response_json_non_object_under_raw_is_printed(self):
        fixture = self._sse("[1]", self.NOTIFICATION)
        raw = self.probe(fixture, raw=True)
        self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
        self.assertEqual(raw.stdout, "[1]\n")
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn(
            "mcp-tools: not an MCP reply — the server said: '[1]'",
            run.stderr)

    def test_no_response_blank_then_prose_skips_blank(self):
        fixture = self._sse("   ", "  bad token prose  ")
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn(
            "mcp-tools: not an MCP reply — the server said: 'bad token prose'",
            run.stderr)

    def test_no_response_blank_then_notification_skips_blank(self):
        fixture = self._sse("   ", self.NOTIFICATION)
        run = self.probe(fixture)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn(
            "mcp-tools: not an MCP reply — the server said:",
            run.stderr)
        self.assertIn("notifications/progress", run.stderr)

    def test_no_data_line_reports_prose(self):
        run = self.probe("Unauthorized\n")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn(
            "mcp-tools: not an MCP reply — the server said: 'Unauthorized'",
            run.stderr)

    def test_an_empty_reply_is_reported(self):
        run = self.probe("")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("mcp-tools: not an MCP reply — the server said: ''", run.stderr)

    def test_every_valid_framing_lists_tools(self):
        separator = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "result": {
                "tools": [{"name": "list_widgets",
                           "annotations": {"readOnlyHint": True,
                                           "title": "List\u2028widgets"}}]}},
            ensure_ascii=False)
        self.assertIn("\u2028", separator)
        for label, fixture, payload in (
            ("no space after data:", f"event: message\ndata:{self.RESPONSE}\n\n",
             self.RESPONSE),
            ("raw U+2028 in a string", self._sse(separator), separator),
            ("lone CRs", f"event: message\rdata: {self.RESPONSE}\r\r", self.RESPONSE),
            ("plain JSON", f"{self.RESPONSE}\n", self.RESPONSE),
        ):
            with self.subTest(label):
                run = self.probe(fixture)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("RO  list_widgets", run.stdout)
                self.assertIn("1 tools, 0 not read-only", run.stdout)
                raw = self.probe(fixture, raw=True)
                self.assertEqual(raw.returncode, 0, raw.stdout + raw.stderr)
                self.assertEqual(raw.stdout, payload + "\n")
                self._assert_agrees(fixture, raw.stdout)

    def test_a_json_reply_with_no_usable_tool_list_is_reported(self):
        for body in ('{"detail": "Not Found"}', '{"result": null}', '{"result": []}',
                     '{"result": {}}', '{"result": {"tools": null}}',
                     '{"result": {"tools": {}}}', '{"result": {"tools": ["a"]}}',
                     '{"result": {"tools": [{}]}}',
                     '{"result": {"tools": [{"name": null}]}}',
                     '{"result": {"tools": [{"name": "list_widgets"}, {}]}}',
                     json.dumps({"detail": "x" * 300})):
            with self.subTest(body=body):
                run = self.probe(body)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertIn(
                    f"mcp-tools: not an MCP reply — the server said: {body[:200]!r}\n",
                    run.stderr)
                self.assertEqual(run.stdout, "")


class ProbeRunningCheckTests(_MakeRun):
    """``mcp-tools`` and ``gateway-tools`` each ask ``docker ps`` whether the container
    they probe is running. The stub ``docker`` lists the names a test gives, then about
    1 MiB of others when asked to, built there because Linux caps an environment
    variable at 128 KiB; a write cut off by a reader that left ends it by SIGPIPE, as it
    ends docker. ``run`` leaves its arguments in a marker file, so a test sees whether the
    probe started, and with what."""

    #: Each target's arguments, its container, and what it says when that is absent.
    TARGETS = (
        (("mcp-tools", "SERVER=acme"), "mcp-acme",
         "mcp-tools: mcp-acme is not running — make mcp-up SERVER=acme\n"),
        (("gateway-tools",), "tool-gateway",
         "gateway-tools: tool-gateway is not running — make up\n"),
    )

    def setUp(self):
        super().setUp()
        self.marker = self.tmp / "probe-ran"
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(r"""#!/bin/bash
case "$1" in
  ps)
    [ "$*" = "ps --format {{.Names}}" ] || { echo "unexpected docker call: $*" >&2; exit 99; }
    if [ -n "$STUB_PS_FAIL" ]; then echo "stub: no daemon" >&2; exit 1; fi
    printf '%s\n' "$STUB_PS_NAME" || exit 1
    if [ -n "$STUB_PS_PAD" ]; then
      pad=$'widgets-padding-padding-padding-padding-padding-padding-padding\n'
      for _ in {1..14}; do pad+=$pad; done
      printf '%s' "$pad" || exit 1
    fi
    ;;
  inspect) echo 172.28.0.42;;
  run)
    printf '%s\0' "$@" > "$STUB_MARKER"
    echo 'data: {"jsonrpc":"2.0","id":1,"result":{"tools":[]}}'
    ;;
  *) echo "unexpected docker call: $*" >&2; exit 99;;
esac
""")
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def probe(self, args: tuple[str, ...], name: str, *, pad: bool = False,
              fail: bool = False) -> subprocess.CompletedProcess[str]:
        self.marker.unlink(missing_ok=True)
        run = self.make(*args, path=self.path,
                        env={"STUB_PS_NAME": name, "STUB_PS_PAD": "1" if pad else "",
                             "STUB_PS_FAIL": "1" if fail else "",
                             "STUB_MARKER": str(self.marker)},
                        unset=("RAW", "MCP_RAW", "MCP_PORT", "MCP_PATH"))
        self.assertNotIn("command not found", run.stderr)
        return run

    def test_a_container_listed_before_a_long_rest_is_running(self):
        for args, container, _ in self.TARGETS:
            with self.subTest(target=args[0]):
                run = self.probe(args, container, pad=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertTrue(self.marker.exists(), "the probe did not run")

    def test_curl_is_told_to_use_no_proxy(self):
        for args, container, _ in self.TARGETS:
            with self.subTest(target=args[0]):
                run = self.probe(args, container)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                argv = self.marker.read_bytes().decode().rstrip("\0").split("\0")
                # Past `--network <name> <image>`: curl's arguments, not docker's.
                curl = argv[argv.index("--network") + 3:]
                self.assertIn("--noproxy", curl)
                self.assertEqual(curl[curl.index("--noproxy") + 1], "*")

    def test_a_listing_that_fails_stops_with_dockers_own_error(self):
        for args, container, _ in self.TARGETS:
            with self.subTest(target=args[0]):
                run = self.probe(args, container, fail=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("stub: no daemon", run.stderr)
                self.assertNotIn("is not running", run.stdout + run.stderr)
                self.assertFalse(self.marker.exists(), "docker run was called")

    def test_an_absent_container_is_not_running(self):
        for args, container, message in self.TARGETS:
            for name in (f"{container}-old", f"old-{container}"):
                with self.subTest(target=args[0], name=name):
                    run = self.probe(args, name)
                    self.assertEqual((run.returncode, run.stdout), (2, message), run.stderr)
                    self.assertFalse(self.marker.exists(), "docker run was called")


class UiDiffRecipeTests(_NeedsGit, _MakeRun):
    """``ui-diff`` runs against a stub ``node`` that answers both version reads with
    one string, so nothing is installed, and as the harness writes the transcript a
    test sets, or none. What is checked is which run directories are left in
    ``TMPDIR`` (a run that names its directory keeps it, one that ends before that
    removes it, and each start prunes this user's runs older than a day), which steps
    are named above the diff, and that each side is given its own version's
    ``guards.py``, which the harness takes the page's CSP from.

    The recipe archives ``UI_DIFF_BASE`` with git, so the base is ``HEAD``, which any
    checkout has, or a tree made from it, and the class skips without git as the doc
    guards do."""

    DEFAULT_TARGET = "ui-diff"
    TWO_DAYS = 2 * 24 * 3600

    def setUp(self):
        super().setUp()
        self.scratch = self.tmp / "tmp"
        self.scratch.mkdir()
        self.marker = self.tmp / "harness-started"
        stub = self.tmp / "bin"
        stub.mkdir()
        # node harness.js <served directory> <transcript> <page>
        # The guards.py it was given is kept beside the transcript.
        # exec: an interrupt between the marker and a forked sleep's start can be lost to it.
        (stub / "node").write_text("""#!/bin/sh
if [ "$1" = -p ]; then echo 1.0.0; exit 0; fi
case "$3" in */base.txt) text=$STUB_BASE;; *) text=$STUB_TREE;; esac
if [ "${3##*/}" = "$STUB_HANG" ]; then : > "$STUB_MARKER"; exec sleep 30; fi
if [ -f "$2/guards.py" ]; then cp "$2/guards.py" "$3.guards"; fi
if [ -n "$text" ]; then printf '%s\\n' "$text" > "$3"; fi
""")
        (stub / "node").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def environment(self, base: str, tree: str, **extra: str) -> dict[str, str]:
        return {"TMPDIR": str(self.scratch), "UI_DIFF_BASE": "HEAD",
                "UI_DIFF_PAGE": "approval", "STUB_BASE": base, "STUB_TREE": tree,
                "STUB_HANG": "", "STUB_MARKER": str(self.marker), **extra}

    def run_diff(self, base: str, tree: str, **extra: str) -> subprocess.CompletedProcess[str]:
        run = self.make(path=self.path, env=self.environment(base, tree, **extra))
        # bash says "command not found"; the stub's sh can be dash, which says "not found".
        self.assertNotIn("not found", run.stderr)
        return run

    def runs(self) -> list[Path]:
        return sorted(self.scratch.glob("dockade-ui-diff.*"))

    def assert_kept(self, run: subprocess.CompletedProcess[str]) -> None:
        named = re.findall(r"transcripts in (\S+) ==", run.stdout)
        self.assertEqual(len(named), 1, run.stdout + run.stderr)
        self.assertEqual(self.runs(), [Path(named[0])])
        kept = Path(named[0])
        self.assertTrue((kept / "base.txt").is_file())
        self.assertTrue((kept / "tree.txt").is_file())

    def test_a_run_that_behaves_the_same_keeps_its_transcripts(self):
        run = self.run_diff("same", "same")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("the page behaves the same", run.stdout)
        self.assert_kept(run)

    def test_a_run_that_behaves_differently_keeps_its_transcripts(self):
        run = self.run_diff("before", "after")
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("the page behaves differently", run.stdout)
        self.assert_kept(run)

    def test_a_run_whose_harness_could_not_run_leaves_nothing(self):
        for base, tree in (("", ""), ("same", "")):
            with self.subTest(base=base, tree=tree):
                run = self.run_diff(base, tree)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertNotIn("transcripts in", run.stdout)
                self.assertEqual(self.runs(), [])

    def test_a_base_git_cannot_read_leaves_nothing(self):
        run = self.run_diff("same", "same", UI_DIFF_BASE="no-such-ref-for-ui-diff")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.runs(), [])

    @staticmethod
    def transcript(*steps: tuple[str, str]) -> str:
        # As harness.js writes one: a heading, its sections, and a blank line between.
        return "\n\n".join(f"== step {i:02}: {name}\n-- events\n-- dom\n{dom}"
                           for i, (name, dom) in enumerate(steps, 1))

    def summary(self, run: subprocess.CompletedProcess[str]) -> list[str]:
        """The lines between the runs and the diff, or the verdict when there is none."""
        said = run.stdout.split("== this tree ==\n", 1)[1]
        return re.split(r"^(?:--- |== the page behaves)", said, maxsplit=1,
                        flags=re.MULTILINE)[0].splitlines()

    def test_the_changed_steps_are_named_above_the_diff(self):
        # A symbol alone differs in one, text below a line that reads as a heading in
        # the next, and where a line breaks in the last.
        quoted = '"== step 99: on the page"'
        base = self.transcript(("load", "row\n✓"), ("approve", "same"),
                               ("audit", f"{quoted}\none"), ("policy", "same"),
                               ("tools", "a\nb"), ("egress", "same"))
        tree = self.transcript(("load", "row\n✕"), ("approve", "same"),
                               ("audit", f"{quoted}\ntwo"), ("policy", "same"),
                               ("tools", "ab"), ("egress", "same"))
        run = self.run_diff(base, tree)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertEqual(self.summary(run), [
            "== step 01: load", "== step 03: audit", "== step 05: tools"])
        self.assertIn("\n-one\n+two\n", run.stdout)

    def test_steps_only_one_side_reached_are_named_with_that_side(self):
        whole = self.transcript(("load", "same"), ("approve", "fine"), ("audit", "same"),
                                ("policy", "same"))
        short = self.transcript(("load", "same"), ("approve", "step failed"))
        for base, tree, side in ((whole, short, "HEAD"), (short, whole, "this tree")):
            with self.subTest(side=side):
                run = self.run_diff(base, tree)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertEqual(self.summary(run), [
                    "== step 02: approve", f"== step 03: audit (only on {side})",
                    f"== step 04: policy (only on {side})"])

    def test_equal_transcripts_name_no_step(self):
        same = self.transcript(("load", "same"), ("approve", "same"))
        run = self.run_diff(same, same)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.summary(run), [])

    def base_with_guards(self, text: str | None) -> dict[str, str]:
        """The settings for a base that is ``HEAD`` with another ``guards.py``, or with
        none. Its objects go to the test's own directory, not the checkout's store."""
        store = self.tmp / "objects"
        store.mkdir()
        where = {"GIT_OBJECT_DIRECTORY": str(store),
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES": self.git(
                     "rev-parse", "--path-format=absolute", "--git-path", "objects")}
        index = {**where, "GIT_INDEX_FILE": str(self.tmp / "index")}
        self.git("read-tree", "HEAD", env=index)
        if text is None:
            self.git("rm", "--cached", "--quiet", "ui-common/guards.py", env=index)
        else:
            blob = self.git("hash-object", "-w", "--stdin", env=index, stdin=text)
            self.git("update-index", "--cacheinfo", f"100644,{blob},ui-common/guards.py",
                     env=index)
        return {**where, "UI_DIFF_BASE": self.git("write-tree", env=index)}

    def git(self, *args: str, env: dict[str, str] | None = None, stdin: str = "") -> str:
        return subprocess.run(  # noqa: S603 (absolute path from shutil.which, fixed args)
            [shutil.which("git"), "-C", str(ROOT), *args], env={**os.environ, **(env or {})},
            input=stdin, capture_output=True, text=True, timeout=60, check=True).stdout.strip()

    def test_each_side_is_given_its_own_versions_guards(self):
        run = self.run_diff("same", "same", **self.base_with_guards("the base's own\n"))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        kept, = self.runs()
        self.assertEqual((kept / "base.txt.guards").read_text(), "the base's own\n")
        self.assertEqual((kept / "tree.txt.guards").read_text(),
                         (ROOT / "ui-common/guards.py").read_text())

    def test_a_base_without_guards_reaches_the_harness_without_them(self):
        # The harness is what ends the run, naming the file: not the copy, in silence, and
        # not the tree's policy put in its place.
        run = self.run_diff("same", "same", **self.base_with_guards(None))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        kept, = self.runs()
        self.assertFalse((kept / "base.txt.guards").exists())
        self.assertTrue((kept / "tree.txt.guards").exists())

    def age(self, *paths: Path, seconds: int = TWO_DAYS) -> None:
        # After every child is made, since making one updates its parent's mtime.
        old = time.time() - seconds
        for path in paths:
            os.utime(path, (old, old))

    def test_a_start_prunes_only_its_own_runs_older_than_a_day(self):
        old, new = self.scratch / "dockade-ui-diff.old", self.scratch / "dockade-ui-diff.new"
        recent = self.scratch / "dockade-ui-diff.recent"
        other, deep = self.scratch / "other.old", self.scratch / "other.old/dockade-ui-diff.deep"
        file = self.scratch / "dockade-ui-diff.file"
        for directory in (old, new, recent, other, deep):
            directory.mkdir()
        file.write_text("")
        self.age(old, deep, other, file)
        self.age(recent, seconds=23 * 3600)
        run = self.run_diff("same", "same")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertFalse(old.exists())
        for kept in (new, recent, other, deep, file):
            with self.subTest(kept=kept.name):
                self.assertTrue(kept.exists())

    def test_a_symlinked_tmpdir_is_pruned_through(self):
        # Without -H, find does not descend a symlink it is given as its start.
        link = self.tmp / "tmp-link"
        link.symlink_to(self.scratch)
        old = self.scratch / "dockade-ui-diff.old"
        old.mkdir()
        self.age(old)
        run = self.run_diff("same", "same", TMPDIR=str(link))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertFalse(old.exists())

    def test_a_prune_that_fails_warns_and_the_diff_runs(self):
        if os.geteuid() == 0:
            self.skipTest("root removes past any mode")
        stuck = self.scratch / "dockade-ui-diff.stuck"
        stuck.mkdir()
        (stuck / "base.txt").write_text("")
        stuck.chmod(0o500)
        self.addCleanup(stuck.chmod, 0o700)
        self.age(stuck)
        run = self.run_diff("same", "same")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(f"ui-diff: could not remove every run older than a day from "
                      f"{self.scratch}", run.stdout)
        self.assertIn("the page behaves the same", run.stdout)

    def interrupted(self, sig: signal.Signals, group: bool) -> None:
        command, env = self.make_command(
            path=self.path, env=self.environment("same", "same", STUB_HANG="tree.txt"))
        make = subprocess.Popen(  # noqa: S603 (absolute path from shutil.which, fixed args)
            command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
            # A suite started with INT ignored (a script's background job) would pass
            # that on, and the interrupt would end nothing.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        # Whatever is left of the group goes, whether or not the test got that far.
        self.addCleanup(self.end_group, make)
        deadline = time.monotonic() + 30
        while not self.marker.exists():
            self.assertIsNone(make.poll(), "make ended before the harness hung")
            self.assertLess(time.monotonic(), deadline, "the harness never started")
            time.sleep(0.05)
        self.assertEqual(len(self.runs()), 1)
        if group:
            os.killpg(make.pid, sig)
        else:
            make.send_signal(sig)
        make.wait(timeout=20)
        if group:
            self.wait_for_group(make.pid)
        self.assertEqual(self.runs(), [])

    @staticmethod
    def wait_for_group(pgid: int) -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.05)
        raise AssertionError(f"process group {pgid} outlived its interrupt")

    def end_group(self, make: subprocess.Popen[bytes]) -> None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(make.pid, signal.SIGKILL)
        make.wait(timeout=20)

    def test_a_ctrl_c_leaves_nothing(self):
        self.interrupted(signal.SIGINT, group=True)

    def test_a_term_to_make_leaves_nothing(self):
        # `kill <make pid>`: make passes TERM on to the recipe's shell alone.
        self.interrupted(signal.SIGTERM, group=False)


class _DockerCalls(_MakeRun):
    """Runs a target with a stand-in ``docker`` that records each call and exits 0."""

    def setUp(self):
        super().setUp()
        self.calls = self.tmp / "docker-calls"
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(
            '#!/usr/bin/env python3\n'
            'import json, sys\n'
            f'with open({str(self.calls)!r}, "a", encoding="utf-8") as f:\n'
            '    f.write(json.dumps(sys.argv[1:]) + "\\n")\n'
        )
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def docker_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.calls.read_text().splitlines()]


class DefaultSandboxBuildEnvTests(_DockerCalls):
    """``make verify-build`` and ``make rebuild`` clear ``SANDBOX_JDK`` and every
    tier's image variable, so exported values never build a JDK variant or
    overwrite a derived tag."""

    def test_verify_build_and_rebuild_ignore_exported_jdk_and_image_vars(self):
        tags = _launcher_image_tags()
        # Its cases need images that refuse, and this docker exits 0 on everything.
        env = {"SANDBOX_JDK": "21", "CHECK_REFUSALS": "true", "CHECK_EGRESS_TUNNEL": "true"}
        for var, default in tags.values():
            env[var] = f"acme-{default}"
        expected_tags = [default for _, default in tags.values()]
        for target in ("verify-build", "rebuild"):
            with self.subTest(target=target):
                self.calls.unlink(missing_ok=True)
                run = self.make(target, path=self.path, env=env)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertNotIn("command not found", run.stderr)
                calls = self.docker_calls()
                self.assertTrue(
                    any(args and args[0] == "compose" and "build" in args for args in calls),
                    calls)
                if target == "rebuild":
                    self.assertTrue(
                        any(args and args[0] == "compose" and "up" in args for args in calls),
                        calls)
                builds = [args for args in calls if args and args[0] == "build"]
                self.assertTrue(builds, f"{target} ran no sandbox builds: {calls}")
                built_tags = []
                for args in builds:
                    self.assertIn("-t", args, args)
                    tag = args[args.index("-t") + 1]
                    built_tags.append(tag)
                    self.assertNotIn("acme", tag, args)
                    self.assertFalse(any(a.startswith("JDK=") for a in args), args)
                    if target == "rebuild":
                        self.assertIn("--no-cache", args, args)
                    else:
                        self.assertNotIn("--no-cache", args, args)
                self.assertCountEqual(built_tags, expected_tags)


class CheckRefusalsTargetTests(_DockerCalls):
    """``make verify-build`` and ``make check-refusals`` run the refusal cases on images
    they have just built, and neither passes for having run none."""

    TARGETS = ("verify-build", "check-refusals")

    def test_the_cases_run_after_every_service_image_is_built(self):
        profiles = {profile for svc in _service_names() if "build" in _service(svc)
                    for profile in _profiles_of(svc)}
        self.assertTrue(profiles)
        for target in self.TARGETS:
            with self.subTest(target=target):
                self.calls.unlink(missing_ok=True)
                run = self.make(target, path=self.path,
                                env={"CHECK_REFUSALS": "docker the-cases",
                                     "CHECK_EGRESS_TUNNEL": "true"})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                calls = self.docker_calls()
                self.assertEqual(calls[-1], ["the-cases"])
                self.assertEqual(calls.count(["the-cases"]), 1)
                [build] = [call for call in calls if call[0] == "compose"]
                self.assertEqual(build[-1], "build")
                named = {build[i + 1] for i, arg in enumerate(build) if arg == "--profile"}
                self.assertEqual(named, profiles)

    def test_a_failed_case_fails_the_target(self):
        for target in self.TARGETS:
            with self.subTest(target=target):
                run = self.make(target, path=self.path, env={
                    "CHECK_REFUSALS": "false", "CHECK_EGRESS_TUNNEL": "true"})
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_default_is_the_table_of_cases(self):
        run = self.make("-n", "check-refusals", path=self.path, unset=("CHECK_REFUSALS",))
        self.assertEqual(run.stdout.splitlines()[-1], "python3 tests/_refusal_cases.py")

    def test_no_docker_skips_and_strict_mode_fails(self):
        (self.tmp / "bin" / "docker").write_text("#!/bin/sh\nexit 1\n")
        for strict, code, said in (("", 0, "SKIP"), ("1", 2, "FAIL")):
            with self.subTest(strict=strict):
                run = self.make("check-refusals", path=self.path,
                                env={"DOCKADE_REQUIRE_TOOLS": strict,
                                     "CHECK_REFUSALS": "echo the-cases"})
                self.assertEqual(run.returncode, code, run.stdout + run.stderr)
                self.assertIn(said, run.stdout)
                self.assertNotIn("the-cases", run.stdout)


class CheckEgressTunnelTargetTests(_DockerCalls):
    """``make verify-build`` and ``make check-egress-tunnel`` run the tunnel cases in the
    egress image they have just built, and neither passes for having run none."""

    TARGETS = ("verify-build", "check-egress-tunnel")

    def test_the_cases_run_once_after_the_image_is_built(self):
        for target in self.TARGETS:
            with self.subTest(target=target):
                self.calls.unlink(missing_ok=True)
                run = self.make(target, path=self.path, env={
                    "CHECK_REFUSALS": "true", "CHECK_EGRESS_TUNNEL": "docker the-tunnel"})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                calls = self.docker_calls()
                self.assertEqual(calls[-1], ["the-tunnel"])
                self.assertEqual(calls.count(["the-tunnel"]), 1)
                [build] = [call for call in calls if call[0] == "compose"]
                self.assertEqual(build[build.index("build"):], {
                    "verify-build": ["build"],
                    "check-egress-tunnel": ["build", "egress-proxy"]}[target])

    def test_a_failed_case_fails_the_target(self):
        for target in self.TARGETS:
            with self.subTest(target=target):
                run = self.make(target, path=self.path, env={
                    "CHECK_REFUSALS": "true", "CHECK_EGRESS_TUNNEL": "false"})
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_the_default_runs_the_script_in_the_built_image(self):
        run = self.make("-n", "check-egress-tunnel", path=self.path,
                        unset=("CHECK_EGRESS_TUNNEL",))
        self.assertEqual(
            run.stdout.splitlines()[-1],
            "docker run --rm -i --network none --pull never --entrypoint python3 "
            f"{_service('egress-proxy')['image']} - < tests/_egress_tunnel.py")

    def test_no_docker_skips_and_strict_mode_fails(self):
        (self.tmp / "bin" / "docker").write_text("#!/bin/sh\nexit 1\n")
        for strict, code, said in (("", 0, "SKIP"), ("1", 2, "FAIL")):
            with self.subTest(strict=strict):
                run = self.make("check-egress-tunnel", path=self.path,
                                env={"DOCKADE_REQUIRE_TOOLS": strict,
                                     "CHECK_EGRESS_TUNNEL": "echo the-tunnel"})
                self.assertEqual(run.returncode, code, run.stdout + run.stderr)
                self.assertIn(said, run.stdout)
                self.assertNotIn("the-tunnel", run.stdout)

    def test_the_cases_start_mitmdump_as_the_image_does(self):
        dockerfile = (ROOT / "proxies" / "egress" / "Dockerfile").read_text()
        [entrypoint] = re.findall(r"^ENTRYPOINT (\[.*?\])$", dockerfile, re.M | re.S)
        self.assertEqual(
            json.loads(entrypoint.replace("\\\n", "")),
            ["mitmdump", *(flag.format(host="0.0.0.0", port="8080",  # noqa: S104 (compared)
                                       addon=_egress_tunnel.ADDON)
                           for flag in _egress_tunnel.FLAGS)])


class EgressTunnelVerdictTests(unittest.TestCase):
    """``tests/_egress_tunnel.py`` fails a case that went wrong in any one way, and the
    run with it."""

    ROWS: ClassVar = [
        {"decision": "allow", "stage": "connect", "host": "localhost", "reason": "stub"},
        {"decision": "deny", "stage": "sni", "host": "widgets.example", "reason": "why, in full"}]
    REFUSED = _egress_tunnel.Refused("a case", lambda proxy: b"", "widgets.example", "why")
    WORKS = _egress_tunnel.Works("a case", lambda proxy: b"", b"answer")

    def test_a_refused_case(self):
        wrong = functools.partial(_egress_tunnel.wrong_with, self.REFUSED)
        allow, deny = self.ROWS
        self.assertEqual(wrong(0, b"", self.ROWS), [])
        for what, args, said in (
                ("dialled", (1, b"", self.ROWS), "DIALLED the upstream 1 time"),
                ("answered", (0, b"HTTP/1.1 403", self.ROWS), "the client got"),
                ("no deny", (0, b"", [allow]), "audited"),
                ("a second deny", (0, b"", [allow, deny, deny]), "audited"),
                ("an allow", (0, b"", [allow, {**deny, "decision": "allow"}]), "audited"),
                ("another stage", (0, b"", [allow, {**deny, "stage": "http"}]), "audited"),
                ("another host", (0, b"", [allow, {**deny, "host": "localhost"}]), "audited"),
                ("another reason", (0, b"", [allow, {**deny, "reason": "no"}]), "audited")):
            with self.subTest(what):
                [line] = wrong(*args)
                self.assertIn(said, line)

    def test_a_refused_case_with_no_row_of_its_own(self):
        case = self.REFUSED._replace(reason=None)
        self.assertEqual(_egress_tunnel.wrong_with(case, 0, b"", self.ROWS[:1]), [])
        for rows in (self.ROWS, []):
            with self.subTest(rows=rows):
                [line] = _egress_tunnel.wrong_with(case, 0, b"", rows)
                self.assertIn("audited", line)

    def test_a_refused_case_to_another_authority(self):
        case = self.REFUSED._replace(authority="192.0.2.1")
        allow, deny = self.ROWS
        self.assertEqual(_egress_tunnel.wrong_with(
            case, 0, b"", [{**allow, "host": "192.0.2.1"}, deny]), [])
        [line] = _egress_tunnel.wrong_with(case, 0, b"", self.ROWS)
        self.assertIn("audited", line)

    def test_a_refused_case_of_several_clients(self):
        case = self.REFUSED._replace(clients=2)
        allow, deny = self.ROWS
        self.assertEqual(_egress_tunnel.wrong_with(case, 0, b"", self.ROWS * 2), [])
        for what, rows in (("one client's", self.ROWS),
                           ("another reason for the second",
                            [allow, deny, allow, {**deny, "reason": "no"}])):
            with self.subTest(what):
                [line] = _egress_tunnel.wrong_with(case, 0, b"", rows)
                self.assertIn("audited", line)

    def test_a_working_case(self):
        for dials, got, holds in ((1, b"HTTP/1.1 200 OK\r\n\r\nanswer", True),
                                  (0, b"answer", False), (2, b"answer", False),
                                  (1, b"HTTP/1.1 403", False), (1, b"", False)):
            with self.subTest(dials=dials, got=got):
                self.assertEqual(
                    not _egress_tunnel.wrong_with(self.WORKS, dials, got, []), holds)

    def test_a_working_case_that_says_what_the_upstream_was_asked_for(self):
        case = self.WORKS._replace(names=["localhost", "localhost"])
        for names, holds in ((["localhost"] * 2, True), (["localhost"], False),
                             (["localhost", None], False)):
            with self.subTest(names=names):
                self.assertEqual(
                    not _egress_tunnel.wrong_with(case, 1, b"answer", [], names), holds)

    def test_a_case_refused_after_its_first_hello(self):
        reason = _egress_tunnel.NOT_ONE_HELLO + " and more"
        for sni in ("widgets.example", None):
            case = _egress_tunnel.RefusedLater("a case", lambda proxy: b"", sni)
            allow = self.ROWS[0]
            deny = {"decision": "deny", "stage": "sni", "host": sni or "localhost",
                    "client": "127.0.0.1", "sni": sni, "authority": "localhost",
                    "central": False, "reason": reason}
            wrong = functools.partial(_egress_tunnel.wrong_with, case)
            for names in ([], ["localhost"]):
                self.assertEqual(wrong(1, b"", [allow, deny], names), [])
            for what, args, said in (
                    ("no dial", (0, b"", [allow, deny]), "0 upstream connection"),
                    ("two dials", (2, b"", [allow, deny]), "2 upstream connection"),
                    ("another name", (1, b"", [allow, deny], ["localhost", "other.example"]),
                     "ASKED"),
                    ("no name", (1, b"", [allow, deny], ["localhost", None]), "ASKED"),
                    ("answered", (1, b"HTTP/1.1 200", [allow, deny]), "the client got"),
                    ("no row", (1, b"", []), "audited"),
                    ("no deny", (1, b"", [allow]), "audited"),
                    ("a second deny", (1, b"", [allow, deny, deny]), "audited"),
                    ("another authority allowed", (1, b"", [
                        {**allow, "host": "192.0.2.1"}, deny]), "audited"),
                    *((f"another {field}", (1, b"", [allow, {**deny, field: "other"}]),
                       "audited") for field in deny),
                    *((f"no {field}", (1, b"", [
                        allow, {k: v for k, v in deny.items() if k != field}]), "audited")
                      for field in deny if field != "reason")):
                with self.subTest(what, sni=sni):
                    [line] = wrong(*args)
                    self.assertIn(said, line)

    def test_a_client_that_fails_fails_its_case(self):
        # A connection left open is the client's timeout, and no refusal.
        def times_out(_proxy):
            raise TimeoutError("timed out")
        proxy = mock.Mock()
        proxy.dials.return_value = 0
        proxy.names.return_value = []
        proxy.rows.side_effect = [[], self.ROWS]
        with mock.patch.object(_egress_tunnel, "PAUSE", 0):
            self.assertEqual(
                _egress_tunnel.run(proxy, self.REFUSED._replace(client=times_out)),
                ["the client failed (TimeoutError: timed out)"])

    def test_one_wrong_case_fails_the_run(self):
        version = mock.Mock(VERSION="0")
        for wrong, code in ((["wrong"], 1), ([], 0)):
            results = [[] for _ in _egress_tunnel.CASES]
            results[-1] = wrong
            with self.subTest(wrong=wrong), \
                 mock.patch.dict(sys.modules, {"mitmproxy": mock.Mock(version=version)}), \
                 mock.patch.object(_egress_tunnel, "running"), \
                 mock.patch.object(_egress_tunnel, "run", side_effect=results), \
                 mock.patch("builtins.print"):
                self.assertEqual(_egress_tunnel.main(), code)


class BoundaryRecipeTests(_MakeRun):
    """`make boundary GIT_REPO=<owner/repo>` hands boundary-check.sh the repo its
    allowed-fetch probe lists; without it the probe SKIPs, so nothing is passed."""

    def _recipe(self, *args: str) -> str:
        run = self.make("-n", "boundary", *args, unset=("GIT_REPO",))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def test_a_named_repo_reaches_the_check(self):
        self.assertIn('-e BOUNDARY_GIT_REPO="acme/widgets" ',
                      self._recipe("GIT_REPO=acme/widgets"))

    def test_no_repo_passes_nothing(self):
        self.assertNotIn("BOUNDARY_GIT_REPO", self._recipe())


if __name__ == "__main__":
    unittest.main()
