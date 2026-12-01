# SPDX-License-Identifier: Apache-2.0
"""``make metrics`` and ``metrics/report.py``, without the real tools or the network.

The report's aggregation runs on canned records. The install runs as the recipe, with
a stub ``curl`` serving a real archive holding a stub ``scc``, a stub pip through
``METRICS_PIP``, the report step replaced through ``METRICS_REPORT``, and the tools
directory in a temp dir. What nothing here holds: the arch mapping, since the stubs
answer either arch's checksum alike, and whether the pins still fetch.
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from test_docs import _NeedsGit, _tracked
from test_topology import _MakeRun

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "metrics" / "tools.lock"


def _load_report():
    spec = importlib.util.spec_from_file_location("metrics_report", ROOT / "metrics" / "report.py")
    module = importlib.util.module_from_spec(spec)
    # Registered first: dataclasses resolves the module's annotations through it.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


report = _load_report()
F, Fn = report.FileRow, report.FunctionRow


def scc_language(name: str, *files: tuple[str, int, int, int]) -> dict:
    """One language of scc's ``--by-file --format json`` output, as scc writes it."""
    return {"Name": name, "Files": [
        {"Location": path, "Code": code, "Comment": comment, "Complexity": complexity}
        for path, code, comment, complexity in files]}


def fn(path: str, name: str, complexity: int, length: int, line: int = 1) -> report.FunctionRow:
    return Fn(path, line, name, complexity, length, length, 1)


class ComponentTests(unittest.TestCase):
    def test_each_file_lands_in_its_component(self):
        for path, expected in (
                ("run-claude-sandbox.sh", "launchers"),
                ("run-widgets-sandbox.sh", "launchers"),
                ("sandbox-lib.sh", "launchers"),
                ("Makefile", "(root)"),
                ("run-claude-sandbox.sh.bak", "(root)"),
                ("control-plane/app.py", "control-plane"),
                ("tests/test_metrics.py", "tests"),
                ("tests/ui-harness/x.js", "tests"),
                ("acme/widgets/deep.py", "acme")):
            with self.subTest(path=path):
                self.assertEqual(report.component(path), expected)


class FileRowsTests(unittest.TestCase):
    def test_rows_are_the_tracked_counted_files_and_the_rest_are_not_measured(self):
        scc = [scc_language("Python", ("./acme/a.py", 10, 5, 3), ("scratch.py", 1, 0, 0)),
               scc_language("Markdown", ("README.md", 40, 0, 0)),
               scc_language("Plain Text", ("acme/notes.txt", 4, 0, 0)),
               scc_language("License", ("LICENSE", 100, 0, 0)),
               scc_language("JSON", ("acme/x.json", 3, 0, 0)),
               scc_language("Shell", ("sandbox-lib.sh", 20, 10, 4))]
        tracked = ["acme/a.py", "README.md", "acme/notes.txt", "LICENSE", "acme/x.json",
                   "sandbox-lib.sh", "acme/dotfiles/.bashrc.tier", "NOTICE"]
        rows, not_measured = report.file_rows(scc, tracked)
        self.assertEqual(rows, [F("acme/a.py", "Python", 10, 5, 3),
                                F("sandbox-lib.sh", "Shell", 20, 10, 4)])
        self.assertEqual(not_measured, ["NOTICE", "acme/dotfiles/.bashrc.tier"])


class TrackedFilesTests(unittest.TestCase):
    def test_names_split_on_nul_and_only_files_on_disk_are_kept(self):
        on_disk = {"a.py", "with space.sh"}.__contains__
        self.assertEqual(report.tracked_files("a.py\0deleted.py\0with space.sh\0", on_disk),
                         ["a.py", "with space.sh"])

    def test_an_empty_list_fails(self):
        for output in ("", "\0", "deleted.py\0"):
            with self.subTest(output=output), \
                    self.assertRaisesRegex(report.ReportError, "listed no file"):
                report.tracked_files(output, exists=lambda _: False)


class AggregationTests(unittest.TestCase):
    FILES: ClassVar[list] = [F("acme/a.py", "Python", 30, 10, 4), F("acme/b.js", "JavaScript", 20, 0, 6),
             F("widgets/c.py", "Python", 100, 100, 9), F("Makefile", "Makefile", 5, 5, 1),
             F("run-acme-sandbox.sh", "Shell", 7, 3, 2)]
    FUNCTIONS: ClassVar[list] = [fn("acme/a.py", "long", 2, 50), fn("acme/b.js", "knotted", 9, 10),
                 fn("acme/a.py", "small", 1, 3), fn("widgets/c.py", "only", 4, 8)]

    def test_components_rank_by_code_lines_with_their_sums_and_extremes(self):
        rows = report.components(self.FILES, self.FUNCTIONS)
        self.assertEqual([r.name for r in rows], ["widgets", "acme", "launchers", "(root)"])
        acme = rows[1]
        self.assertEqual((acme.files, acme.code, acme.comment, acme.complexity,
                          acme.functions), (2, 50, 10, 10, 3))
        self.assertEqual(acme.longest.name, "long")
        self.assertEqual(acme.most_complex.name, "knotted")
        self.assertIsNone(rows[2].longest)
        self.assertIsNone(rows[2].most_complex)

    def test_a_component_with_no_counted_file_is_left_out(self):
        rows = report.components(self.FILES[:1], [fn("widgets/c.py", "orphan", 1, 1)])
        self.assertEqual([r.name for r in rows], ["acme"])

    def test_the_components_table_names_a_function_by_its_path_in_its_component(self):
        self.assertEqual(report._where(fn("acme/sub/a.py", "f", 2, 9, 4), 9),
                         "f (9) sub/a.py:4")
        self.assertEqual(report._where(fn("Makefile", "g", 1, 1, 7), 1), "g (1) Makefile:7")
        self.assertEqual(report._where(None, 0), "-")

    def test_comment_share_is_of_code_and_comment_lines(self):
        self.assertEqual(report.comment_share(30, 10), 0.25)
        self.assertEqual(report.comment_share(0, 5), 1.0)
        self.assertEqual(report.comment_share(0, 0), 0.0)

    def test_files_and_functions_rank_and_cut_at_n(self):
        self.assertEqual([r.path for r in report.top_files(self.FILES, 2)],
                         ["widgets/c.py", "acme/a.py"])
        self.assertEqual([f.name for f in report.top_functions(
            self.FUNCTIONS, 2, report._most_complex)], ["knotted", "only"])
        self.assertEqual([f.name for f in report.top_functions(
            self.FUNCTIONS, 3, report._longest)], ["long", "knotted", "only"])

    def narrowed(self, names: list[str]):
        rows = report.components(self.FILES, self.FUNCTIONS)
        return report.narrow(names, rows, self.FILES, self.FUNCTIONS)

    def test_no_component_named_keeps_everything(self):
        self.assertEqual(self.narrowed([]), (self.FILES, self.FUNCTIONS))

    def test_one_component_named_narrows_files_and_functions(self):
        files, functions = self.narrowed(["widgets"])
        self.assertEqual([r.path for r in files], ["widgets/c.py"])
        self.assertEqual([f.name for f in functions], ["only"])

    def test_two_components_named_narrow_to_both(self):
        files, functions = self.narrowed(["widgets", "launchers"])
        self.assertEqual([r.path for r in files], ["widgets/c.py", "run-acme-sandbox.sh"])
        self.assertEqual([f.name for f in functions], ["only"])

    def test_an_unknown_component_fails_naming_it(self):
        with self.assertRaisesRegex(report.ReportError, "no component named nope;"):
            self.narrowed(["acme", "nope"])

    def test_the_render_narrows_only_the_files_and_functions(self):
        rows = report.components(self.FILES, self.FUNCTIONS)
        files, functions = report.narrow(["widgets"], rows, self.FILES, self.FUNCTIONS)
        text = "\n".join(report.render("scc version 0, lizard 0", 5, ["widgets"], rows,
                                       files, functions, ["NOTICE"]))
        components = text.split("== components")[1].split("== files")[0]
        for name in ("widgets", "acme", "launchers", "(root)"):
            self.assertIn(name, components)
        self.assertIn("== files in widgets: top 5 by code lines ==", text)
        files_section = text.split("== files in")[1].split("== functions")[0]
        self.assertNotIn("acme/", files_section)
        self.assertIn("  NOTICE", text.split("== not measured")[1])


class MainTests(_NeedsGit):
    """``main`` over this checkout's index, with a stub ``scc`` and a fake ``lizard``
    in a tools directory laid out as the Makefile installs one."""

    LIZARD = """
from types import SimpleNamespace
version = "0.0-fake"
seen = []
def analyze_files(paths):
    seen.extend(paths)
    for path in paths:
        if path == "metrics/report.py":
            yield SimpleNamespace(filename="./" + path, function_list=[SimpleNamespace(
                name="fake", start_line=3, cyclomatic_complexity=7, length=9, nloc=8,
                parameter_count=2)])
"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tools = Path(tmp.name) / ".metrics-tools"
        (self.tools / "bin").mkdir(parents=True)
        (self.tools / "lib").mkdir()
        (self.tools / "lib" / "lizard.py").write_text(self.LIZARD)
        scc = [scc_language("Python", ("./metrics/report.py", 100, 20, 5)),
               scc_language("Shell", ("sandbox-lib.sh", 50, 50, 3))]
        (self.tools / "scc.json").write_text(json.dumps(scc))
        stub = self.tools / "bin" / "scc"
        stub.write_text(f"""#!/bin/sh
if [ "$1" = --version ]; then echo 'scc version 0.0-stub'; exit 0; fi
cat "{self.tools / 'scc.json'}"
""")
        stub.chmod(0o755)
        sys.modules.pop("lizard", None)
        self.addCleanup(sys.modules.pop, "lizard", None)
        self.addCleanup(os.chdir, os.getcwd())
        path = list(sys.path)
        self.addCleanup(setattr, sys, "path", path)

    def main(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = report.main(["--tools", str(self.tools), "--top", "5", *args])
        return code, out.getvalue(), err.getvalue()

    def test_the_default_run_reports_every_component(self):
        code, out, err = self.main("--component", "")
        self.assertEqual(code, 0, err)
        self.assertIn("== make metrics: scc version 0.0-stub, lizard 0.0-fake ==", out)
        components = out.split("== components")[1].split("== files")[0]
        self.assertRegex(components, r"\nmetrics +1 +100 +17% +5 +1 +fake \(9\) report\.py:3 ")
        self.assertRegex(components, r"\nlaunchers +1 +50 +50% +3 +0 +- ")
        self.assertIn("== files: top 5 by code lines ==", out)
        self.assertRegex(out, r"7 +9 +8 +2 +fake +metrics/report\.py:3")
        # The tracked files without a row: everything but the two scc listed.
        self.assertIn("  Makefile\n", out.split("== not measured")[1])
        seen = sys.modules["lizard"].seen
        self.assertIn("metrics/report.py", seen)
        self.assertTrue(all(p.endswith((".py", ".js")) for p in seen))

    def test_a_narrowed_run_reports_only_those_files_and_functions(self):
        code, out, err = self.main("--component", "launchers")
        self.assertEqual(code, 0, err)
        files = out.split("== files in launchers: top 5 by code lines ==")[1]
        self.assertIn("sandbox-lib.sh", files.split("== functions")[0])
        self.assertNotIn("metrics/report.py", files.split("== not measured")[0])

    def test_an_unknown_component_exits_2_naming_it(self):
        code, out, err = self.main("--component", "launchers,nope")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("make metrics: no component named nope;", err)


class HandHeldNamesTests(_NeedsGit):
    """The names report.py holds by hand name tracked files."""

    def test_the_launcher_names_match_tracked_files(self):
        tracked = _tracked()
        self.assertIn(report.LAUNCHER_LIB, tracked)
        self.assertTrue([p for p in tracked if "/" not in p
                         and report.component(p) == report.LAUNCHERS
                         and p != report.LAUNCHER_LIB],
                        f"no tracked file at the root matches {report.LAUNCHER_GLOB}")


def _makefile_variable(name: str) -> str:
    match = re.search(rf"^{name} := (\S+)$", (ROOT / "Makefile").read_text(), re.M)
    if match is None:
        raise AssertionError(f"the Makefile has no `{name} := ...` line")
    return match.group(1)


class PinTests(unittest.TestCase):
    PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][A-Za-z0-9.+!-]* "
                     r"--hash=sha256:[0-9a-f]{64}")

    def test_every_lock_line_is_a_hashed_pin(self):
        lines = [line for line in LOCK.read_text().splitlines()
                 if line.strip() and not line.startswith("#")]
        self.assertTrue(lines)
        for line in lines:
            with self.subTest(line=line):
                self.assertRegex(line, f"^{self.PIN.pattern}$")

    def test_the_makefile_pins_scc_by_version_and_checksum(self):
        self.assertRegex(_makefile_variable("SCC_VERSION"), r"^v\d+\.\d+\.\d+$")
        for arch in ("X86_64", "ARM64"):
            with self.subTest(arch=arch):
                self.assertRegex(_makefile_variable(f"SCC_SHA256_{arch}"), r"^[0-9a-f]{64}$")


def _archive(version: str) -> bytes:
    """A release archive as scc ships it, its ``scc`` a stub answering ``--version``."""
    script = f"#!/bin/sh\necho 'scc version {version}'\n".encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data, mode in (("LICENSE", b"MIT\n", 0o644), ("scc", script, 0o755)):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class MetricsRecipeTests(_MakeRun):
    """The install half of ``make metrics``, the report replaced."""

    DEFAULT_TARGET = "metrics"

    def setUp(self):
        super().setUp()
        self.version = _makefile_variable("SCC_VERSION").removeprefix("v")
        self.tools = self.tmp / ".metrics-tools"
        self.calls = {name: self.tmp / f"{name}.calls" for name in ("curl", "pip", "report")}
        self.archive = self.tmp / "scc.tar.gz"
        self.archive.write_bytes(_archive(self.version))
        stub = self.tmp / "bin"
        stub.mkdir()
        # curl -fsSL -o <file> <url>: serve the archive, or fail as an outage would.
        self.write(stub / "curl", f"""#!/bin/sh
echo "$*" >> "{self.calls['curl']}"
[ -z "$STUB_CURL_FAILS" ] || exit 22
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
cp "{self.archive}" "$out"
""")
        # pip install ... --target <dir> -r <lock>: a dist-info per pin, as pip leaves it.
        self.pip = self.write(stub / "pip", f"""#!/bin/sh
echo "$*" >> "{self.calls['pip']}"
[ -z "$STUB_PIP_FAILS" ] || exit 1
while [ $# -gt 0 ]; do
  case "$1" in --target) target=$2;; -r) lock=$2;; esac
  shift
done
sed -n 's/^\\([^#= ][^= ]*\\)==\\([^ ]*\\) .*/\\1-\\2.dist-info/p' "$lock" \\
  | while read -r d; do mkdir -p "$target/$d"; done
""")
        self.report = self.write(stub / "report", f"""#!/bin/sh
echo "$*" >> "{self.calls['report']}"
""")
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"
        self.sha = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    @staticmethod
    def write(path: Path, text: str) -> Path:
        path.write_text(text)
        path.chmod(0o755)
        return path

    def run_metrics(self, sha: str | None = None, tools: str | None = None, **env: str):
        sha = sha or self.sha
        return self.make(
            "metrics", f"METRICS_TOOLS={tools or self.tools}", f"METRICS_PIP={self.pip}",
            f"METRICS_REPORT={self.report}", f"SCC_SHA256_X86_64={sha}",
            f"SCC_SHA256_ARM64={sha}", path=self.path, env=env)

    def called(self, name: str) -> list[str]:
        path = self.calls[name]
        return path.read_text().splitlines() if path.exists() else []

    def leftovers(self) -> list[str]:
        return sorted(p.name for p in self.tmp.glob(".metrics-tools.new.*"))

    def pins(self) -> list[str]:
        return sorted(f"{m.group(1).lower()}-{m.group(2)}.dist-info" for m in re.finditer(
            r"^([^#=\s][^=\s]*)==(\S+) ", LOCK.read_text(), re.M))

    def assert_installed(self, run) -> None:
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        scc = self.tools / "bin" / "scc"
        self.assertTrue(os.access(scc, os.X_OK))
        self.assertEqual(sorted(p.name for p in (self.tools / "lib").iterdir()), self.pins())
        self.assertEqual(sorted(p.name for p in self.tools.iterdir()), ["bin", "lib"])
        self.assertEqual(self.leftovers(), [])

    def test_a_first_run_installs_both_tools_then_runs_the_report(self):
        run = self.run_metrics(METRICS_TOP="7", METRICS_COMPONENT="acme,widgets")
        self.assert_installed(run)
        [curl] = self.called("curl")
        self.assertRegex(curl, rf"/v{re.escape(self.version)}/scc_Linux_(x86_64|arm64)\.tar\.gz$")
        [pip] = self.called("pip")
        for flag in ("--require-hashes", "--no-deps", "--only-binary=:all:",
                     "-r metrics/tools.lock"):
            self.assertIn(flag, pip)
        self.assertEqual(self.called("report"),
                         [f"--tools {self.tools} --top 7 --component acme,widgets"])

    def test_an_archive_that_is_not_the_pinned_one_installs_nothing(self):
        run = self.run_metrics(sha="0" * 64)
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("is not the archive SCC_SHA256_* pins", run.stdout)
        self.assertFalse(self.tools.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.called("pip"), [])
        self.assertEqual(self.called("report"), [])

    def test_a_fetch_that_fails_names_the_url_and_installs_nothing(self):
        run = self.run_metrics(STUB_CURL_FAILS="1")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertRegex(run.stdout, r"could not fetch https://github\.com/boyter/scc/")
        self.assertFalse(self.tools.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.called("report"), [])

    def test_a_pip_that_fails_installs_nothing(self):
        run = self.run_metrics(STUB_PIP_FAILS="1")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("pip could not install metrics/tools.lock", run.stdout)
        self.assertFalse(self.tools.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.called("report"), [])

    def test_with_the_pins_installed_nothing_is_fetched(self):
        self.assert_installed(self.run_metrics())
        run = self.run_metrics()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(len(self.called("curl")), 1)
        self.assertEqual(len(self.called("pip")), 1)
        self.assertEqual(len(self.called("report")), 2)

    def test_a_tools_directory_not_named_for_the_tools_deletes_nothing(self):
        # The install deletes METRICS_TOOLS whole: a stray value must not reach it.
        victim = self.tmp / "bin-of-someone"
        for value in (victim, f"{self.tools}/", self.tmp / ".metrics-tools-old", ""):
            with self.subTest(value=str(value)):
                victim.mkdir(exist_ok=True)
                (victim / "keep").write_text("")
                run = self.run_metrics(tools=str(value)) if value != "" else self.make(
                    "metrics", "METRICS_TOOLS=", f"METRICS_REPORT={self.report}",
                    path=self.path)
                self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
                self.assertIn("METRICS_TOOLS must name a .metrics-tools directory",
                              run.stdout)
                self.assertTrue((victim / "keep").exists())
                self.assertEqual(self.called("curl"), [])
                self.assertEqual(self.called("report"), [])

    def test_an_older_install_is_replaced_whole(self):
        # Each tool older on its own, so either version read triggers the install.
        current = self.pins()
        older = [p for p in current if not p.startswith("lizard-")] + ["lizard-0.0.1.dist-info"]
        for scc, lib in ((f"scc version 0.{self.version}", current),
                         (f"scc version {self.version}", older)):
            with self.subTest(scc=scc, lib=lib):
                for name in ("curl", "pip"):
                    self.calls[name].unlink(missing_ok=True)
                shutil.rmtree(self.tools, ignore_errors=True)
                (self.tools / "bin").mkdir(parents=True, exist_ok=True)
                self.write(self.tools / "bin" / "scc", f"#!/bin/sh\necho '{scc}'\n")
                for name in lib:
                    (self.tools / "lib" / name).mkdir(parents=True, exist_ok=True)
                (self.tools / "lib" / "stale.py").write_text("")
                run = self.run_metrics()
                self.assert_installed(run)
                self.assertEqual(len(self.called("curl")), 1)
                self.assertFalse((self.tools / "lib" / "stale.py").exists())


if __name__ == "__main__":
    unittest.main()
