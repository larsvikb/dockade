# SPDX-License-Identifier: Apache-2.0
"""``make metrics``: where the code's size and complexity sit, ranked.

A map for reading, not a gate: nothing in lint, consistency or CI runs it, make test
runs it only with stub tools, and no number here fails anything. Three sections: one
row per component, the largest files, and the most complex and the longest functions.

scc counts every tracked file's code, comment and blank lines and a rough per-file
complexity, a count of branch keywords, in every language here; lizard gives per-
function numbers for Python and JavaScript. The Makefile installs both, pinned, into
the tools directory it passes as ``--tools``. Only ``main`` runs them: everything
else takes plain records, so the tests feed it canned ones.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass

#: scc languages that are prose or data, not code: read, but not counted.
EXCLUDED = frozenset({"Markdown", "Plain Text", "License", "JSON"})
#: The two components named by hand. Every other file belongs to its first path
#: segment, so a new directory needs no edit here.
LAUNCHERS, ROOT_FILES = "launchers", "(root)"
LAUNCHER_GLOB, LAUNCHER_LIB = "run-*-sandbox.sh", "sandbox-lib.sh"
#: The files lizard reads.
FUNCTION_SUFFIXES = (".py", ".js")


class ReportError(Exception):
    """A report that would mislead: nothing to measure, or a component that is not one."""


@dataclass(frozen=True)
class FileRow:
    path: str
    language: str
    code: int
    comment: int
    complexity: int


@dataclass(frozen=True)
class FunctionRow:
    path: str
    line: int
    name: str
    complexity: int
    length: int
    nloc: int
    parameters: int


@dataclass(frozen=True)
class ComponentRow:
    name: str
    files: int
    code: int
    comment: int
    complexity: int
    functions: int
    longest: FunctionRow | None
    most_complex: FunctionRow | None


def component(path: str) -> str:
    if "/" in path:
        return path.split("/", 1)[0]
    if path == LAUNCHER_LIB or fnmatch.fnmatchcase(path, LAUNCHER_GLOB):
        return LAUNCHERS
    return ROOT_FILES


def tracked_files(ls_files_z: str, exists=os.path.isfile) -> list[str]:
    """The names in ``git ls-files -z`` output that are files on disk: one deleted
    and not yet staged has nothing to read. An empty list fails: where git cannot
    read the worktree the map would be empty, and look like a repo with no code."""
    names = [name for name in ls_files_z.split("\0") if name and exists(name)]
    if not names:
        raise ReportError("git ls-files listed no file on disk: is this a checkout git can read?")
    return names


def file_rows(scc: list[dict], tracked: list[str]) -> tuple[list[FileRow], list[str]]:
    """scc's ``--by-file --format json`` output as rows of the tracked files it
    counts, and the tracked files it has no row for, which the report lists rather
    than leave silently absent. A file of an excluded language is neither."""
    wanted = set(tracked)
    rows, seen = [], set()
    for language in scc:
        for entry in language["Files"]:
            path = entry["Location"].removeprefix("./")
            if path not in wanted:
                continue
            seen.add(path)
            if language["Name"] not in EXCLUDED:
                rows.append(FileRow(path, language["Name"], entry["Code"],
                                    entry["Comment"], entry["Complexity"]))
    return rows, sorted(wanted - seen)


def comment_share(code: int, comment: int) -> float:
    """Comment lines as a share of code and comment lines; blank lines are neither."""
    return comment / (code + comment) if code + comment else 0.0


def _longest(function: FunctionRow) -> tuple:
    return (function.length, function.complexity, function.path, -function.line)


def _most_complex(function: FunctionRow) -> tuple:
    return (function.complexity, function.length, function.path, -function.line)


def components(files: list[FileRow], functions: list[FunctionRow]) -> list[ComponentRow]:
    """One row per component with a counted file, the largest by code lines first."""
    by_files: dict[str, list[FileRow]] = defaultdict(list)
    by_functions: dict[str, list[FunctionRow]] = defaultdict(list)
    for row in files:
        by_files[component(row.path)].append(row)
    for function in functions:
        by_functions[component(function.path)].append(function)
    rows = []
    for name, members in by_files.items():
        own = by_functions[name]
        rows.append(ComponentRow(
            name, len(members), sum(r.code for r in members),
            sum(r.comment for r in members), sum(r.complexity for r in members),
            len(own), max(own, key=_longest, default=None),
            max(own, key=_most_complex, default=None)))
    return sorted(rows, key=lambda r: (-r.code, r.name))


def narrow(names: list[str], known: list[ComponentRow], files: list[FileRow],
           functions: list[FunctionRow]) -> tuple[list[FileRow], list[FunctionRow]]:
    """The files and functions of the components named; none named, all of them. A
    name that is no component fails rather than print empty sections."""
    if not names:
        return files, functions
    unknown = sorted(set(names) - {row.name for row in known})
    if unknown:
        raise ReportError(f"no component named {', '.join(unknown)}; the components are "
                          f"{', '.join(sorted(row.name for row in known))}")
    return ([r for r in files if component(r.path) in names],
            [f for f in functions if component(f.path) in names])


def top_files(files: list[FileRow], n: int) -> list[FileRow]:
    return sorted(files, key=lambda r: (-r.code, r.path))[:n]


def top_functions(functions: list[FunctionRow], n: int, key) -> list[FunctionRow]:
    return sorted(functions, key=lambda f: (-key(f)[0], -key(f)[1], f.path, f.line))[:n]


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    """Columns padded to their widest cell: text left, numbers right."""
    cells = [headers, *[[str(c) for c in row] for row in rows]]
    widths = [max(len(row[i]) for row in cells) for i in range(len(headers))]
    numeric = [bool(rows) and all(isinstance(row[i], int | float) or str(row[i]).endswith("%")
                                  for row in rows) for i in range(len(headers))]
    return ["  ".join(cell.rjust(w) if num else cell.ljust(w)
                      for cell, w, num in zip(row, widths, numeric, strict=True)).rstrip()
            for row in cells]


def _percent(code: int, comment: int) -> str:
    return f"{comment_share(code, comment):.0%}"


def _where(function: FunctionRow | None, value: int) -> str:
    """A function as the components table shows it: its path within its component."""
    if function is None:
        return "-"
    within = function.path.split("/", 1)[-1]
    return f"{function.name} ({value}) {within}:{function.line}"


def render(versions: str, top: int, chosen: list[str], rows: list[ComponentRow],
           files: list[FileRow], functions: list[FunctionRow],
           not_measured: list[str]) -> list[str]:
    out = [f"== make metrics: {versions} ==",
           "Counted: every tracked file but Markdown, plain text, the license and JSON.",
           "complexity (scc) is a count of branch keywords per file; ccn is lizard's",
           "cyclomatic number per function. length is the lines a function spans, nested",
           "functions included; nloc its own code lines.", ""]
    out += ["== components, by code lines =="]
    out += table(["component", "files", "code", "comment", "complexity", "functions",
                  "longest function (length)", "most complex function (ccn)"],
                 [[r.name, r.files, r.code, _percent(r.code, r.comment), r.complexity,
                   r.functions, _where(r.longest, r.longest.length if r.longest else 0),
                   _where(r.most_complex,
                          r.most_complex.complexity if r.most_complex else 0)]
                  for r in rows])
    scope = f" in {', '.join(chosen)}" if chosen else ""
    out += ["", f"== files{scope}: top {top} by code lines =="]
    out += table(["code", "comment", "complexity", "file"],
                 [[r.code, _percent(r.code, r.comment), r.complexity, r.path]
                  for r in top_files(files, top)])
    for title, key in (("ccn", _most_complex), ("length", _longest)):
        out += ["", f"== functions{scope}: top {top} by {title} =="]
        out += table(["ccn", "length", "nloc", "params", "function", "where"],
                     [[f.complexity, f.length, f.nloc, f.parameters, f.name,
                       f"{f.path}:{f.line}"]
                      for f in top_functions(functions, top, key)])
    out += ["", f"== not measured: tracked, but scc has no row for them ({len(not_measured)}) =="]
    out += [f"  {path}" for path in not_measured]
    return out


def _run(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout  # noqa: S603 (fixed commands)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tools", required=True,
                        help="where make metrics installed scc (bin/) and lizard (lib/)")
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--component", default="",
                        help="comma-separated components to narrow files and functions to")
    args = parser.parse_args(argv)
    tools = os.path.abspath(args.tools)
    sys.path.insert(0, os.path.join(tools, "lib"))
    import lizard  # the tools directory's, put on the path above

    try:
        os.chdir(_run("git", "rev-parse", "--show-toplevel").strip())
        tracked = tracked_files(_run("git", "ls-files", "-z"))
        scc = os.path.join(tools, "bin", "scc")
        # The whole tree, once: given file paths, scc drops every Dockerfile.
        files, not_measured = file_rows(
            json.loads(_run(scc, "--by-file", "--format", "json", ".")), tracked)
        functions = [
            FunctionRow(info.filename.removeprefix("./"), f.start_line, f.name,
                        f.cyclomatic_complexity, f.length, f.nloc, f.parameter_count)
            for info in lizard.analyze_files(
                [p for p in tracked if p.endswith(FUNCTION_SUFFIXES)])
            for f in info.function_list]
        rows = components(files, functions)
        chosen = [name for name in args.component.split(",") if name]
        narrowed_files, narrowed_functions = narrow(chosen, rows, files, functions)
    except ReportError as error:
        print(f"make metrics: {error}", file=sys.stderr)
        return 2
    versions = f"{_run(scc, '--version').strip()}, lizard {lizard.version}"
    print("\n".join(render(versions, args.top, chosen, rows, narrowed_files,
                           narrowed_functions, not_measured)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
