# SPDX-License-Identifier: Apache-2.0
"""How an image's source reads its numeric settings, seen in its AST: for the tests that
hold every such read to the image's checked readers."""
from __future__ import annotations

import ast
from collections.abc import Collection


def _calls(tree: ast.AST) -> list[ast.Call]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call)]


def bare_reads(source: str) -> list[int]:
    """The lines of ``source`` where ``float`` or ``int`` is called on an expression that
    reads the environment, through ``os.environ``, ``os.getenv`` or either name imported
    bare, over however many lines. A read kept in a variable and converted later is not
    seen."""
    return [call.lineno for call in _calls(ast.parse(source))
            if isinstance(call.func, ast.Name) and call.func.id in ("float", "int")
            and any((getattr(node, "attr", None) or getattr(node, "id", None))
                    in ("environ", "getenv") for node in ast.walk(call))]


def checked_reads(source: str, readers: Collection[str],
                  handed_on_in: str | None = None) -> set[str]:
    """The settings ``source`` reads through ``readers``, each spelled as it is called
    (``env_numbers.seconds``). A call whose first argument is not a literal name fails:
    its setting could not be held to a tested range. The one exemption is a call inside
    the function named ``handed_on_in``, a reader built on another, which hands on the
    name its own caller gave."""
    tree = ast.parse(source)
    handed_on = {call for function in ast.walk(tree)
                 if isinstance(function, ast.FunctionDef) and function.name == handed_on_in
                 for call in _calls(function)}
    names = set()
    for call in _calls(tree):
        if ast.unparse(call.func) not in readers:
            continue
        name = call.args[0] if call.args else None
        if isinstance(name, ast.Constant):
            names.add(name.value)
        elif call not in handed_on:
            raise AssertionError(f"line {call.lineno}: {ast.unparse(call.func)} is not "
                                 f"given its setting's name as a literal, so no test can "
                                 f"tell which setting it reads")
    return names
