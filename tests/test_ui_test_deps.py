# SPDX-License-Identifier: Apache-2.0
"""How ``make ui-test`` installs the services' Python packages, and what it does without
them. The recipe runs with a stub node, browser and pip, and its directory and
requirements files in a temp dir, so nothing here opens a page or fetches anything. The
interpreter is the real ``python3``, which names the directory."""
from __future__ import annotations

import os
import shutil
import subprocess
import unittest
from pathlib import Path

from test_topology import _MakeRun

SUITES = ["approval", "failing-state", "tasks", "real-backend"]
#: What the recipe runs besides node and python3, for the PATH that has no python3.
TOOLS = ("bash", "cat", "cmp", "cp", "id", "mkdir", "mktemp", "mv", "rm")


class UiTestDepsTests(_MakeRun):
    DEFAULT_TARGET = "ui-test"

    def setUp(self):
        super().setUp()
        self.deps = self.tmp / ".test-deps"
        self.calls = {name: self.tmp / f"{name}.calls" for name in ("node", "pip")}
        self.requirements = [self.tmp / "one.txt", self.tmp / "two.txt"]
        for path in self.requirements:
            path.write_text(f"{path.stem}==1.0\n")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        browser = self.write(self.bin / "browser", "#!/bin/sh\necho 'stub browser'\n")
        # The harness's two questions (which browser, which playwright-core), then a
        # test file, which fails when the test says so.
        self.write(self.bin / "node", f"""#!/bin/sh
case "$1" in
  --input-type=module) echo "{browser}"; exit 0;;
  -p) echo 1.0.0; exit 0;;
esac
name=${{1##*/}}
echo "${{name%.test.js}} $3" >> "{self.calls['node']}"
[ "${{name%.test.js}}" != "$STUB_NODE_FAILS" ]
""")
        # pip --version, and pip install ... --target <dir> -r <file>...
        self.pip = self.write(self.bin / "pip", f"""#!/bin/sh
[ "$1" != --version ] || exit "${{STUB_NO_PIP:-0}}"
echo "$*" >> "{self.calls['pip']}"
while [ $# -gt 0 ]; do [ "$1" = --target ] && target=$2; shift; done
if [ -n "$STUB_OTHER_RUN" ]; then
  place=${{target%.new.*}}
  mkdir -p "$place" && touch "$place/other-run.py"
  cat {' '.join(map(str, self.requirements))} > "$place/.requirements"
fi
echo partial > "$target/package.py"
[ -z "$STUB_PIP_FAILS" ] || exit 1
""")
        self.path = f"{self.bin}{os.pathsep}{os.environ['PATH']}"

    @staticmethod
    def write(path: Path, text: str) -> Path:
        path.write_text(text)
        path.chmod(0o755)
        return path

    def ui_test(self, strict: bool = False, deps: str | None = None,
                path: str | None = None, **env: str) -> subprocess.CompletedProcess[str]:
        # DOCKADE_REQUIRE_TOOLS reaches this suite through `make test`, and CI sets it,
        # so each run says for itself whether it is strict.
        strictness = {"DOCKADE_REQUIRE_TOOLS": "1"} if strict else {}
        run = self.make(
            "ui-test", f"TEST_DEPS={self.deps if deps is None else deps}",
            f"TEST_DEPS_PIP={self.pip}",
            f"UI_TEST_REQUIREMENTS={' '.join(map(str, self.requirements))}",
            path=path or self.path, env={**strictness, **env},
            unset=() if strict else ("DOCKADE_REQUIRE_TOOLS",))
        self.assertNotIn("command not found", run.stderr)
        return run

    def called(self, name: str) -> list[str]:
        path = self.calls[name]
        return path.read_text().splitlines() if path.exists() else []

    def ran(self) -> list[str]:
        """The test files node was given, in order."""
        return [line.split()[0] for line in self.called("node")]

    def installed(self) -> Path:
        """The one directory under TEST_DEPS, and nothing beside it."""
        found = list(self.deps.iterdir())
        self.assertEqual(len(found), 1, found)
        return found[0]

    def assert_only_real_backend_missing(self, run, why: str) -> None:
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.ran(), SUITES[:-1])
        self.assertIn(f"SKIP the real-backend tests ({why})", run.stdout)

    def test_a_first_run_installs_the_files_and_hands_the_directory_over(self):
        run = self.ui_test()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self.ran(), SUITES)
        place = self.installed()
        self.assertEqual(self.called("node")[-1], f"real-backend {place}")
        self.assertTrue((place / "package.py").exists())
        [install] = self.called("pip")
        for wanted in ("--no-deps", "--only-binary=:all:",
                       *(f"-r {path}" for path in self.requirements)):
            self.assertIn(wanted, install)

    def test_the_directory_is_named_for_the_interpreter_and_platform(self):
        # The host and the container share the checkout, and one's compiled packages do
        # not load in the other.
        self.ui_test()
        name = subprocess.run(
            ["python3", "-c",  # noqa: S607
             "import sys, sysconfig; "
             "print(sys.implementation.cache_tag, sysconfig.get_platform(), sep='-')"],
            env={**os.environ, "PATH": self.path}, capture_output=True, text=True,
            check=True).stdout.strip()
        self.assertEqual(self.installed().name, name)

    def test_a_second_run_does_not_call_pip(self):
        self.ui_test()
        run = self.ui_test(STUB_NO_PIP="1")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(len(self.called("pip")), 1)
        self.assertEqual(self.ran(), SUITES * 2)
        handed = [line for line in self.called("node") if line.startswith("real-backend")]
        self.assertEqual(handed, [f"real-backend {self.installed()}"] * 2)

    def test_a_change_to_either_file_installs_afresh(self):
        self.ui_test()
        for path in self.requirements:
            with self.subTest(changed=path.name):
                before = len(self.called("pip"))
                (self.installed() / "stale.py").write_text("")
                path.write_text(f"{path.stem}==2.0\n")
                run = self.ui_test()
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(len(self.called("pip")), before + 1)
                self.assertFalse((self.installed() / "stale.py").exists())

    def test_an_install_another_run_finished_meanwhile_is_kept(self):
        # That run's tests may be importing from it.
        run = self.ui_test(STUB_OTHER_RUN="1")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        place = self.installed()
        self.assertTrue((place / "other-run.py").exists())
        self.assertEqual(self.called("node")[-1], f"real-backend {place}")

    def test_a_removal_cut_short_does_not_leave_an_install_to_reuse(self):
        self.ui_test()
        place = self.installed()
        # The removal of the old install stops before it has done anything.
        self.write(self.bin / "rm", f"""#!/bin/sh
[ "$*" != "-rf $STUB_RM_STOPS" ] || exit 1
exec {shutil.which('rm')} "$@"
""")
        first = self.requirements[0].read_text()
        self.requirements[0].write_text("one==2.0\n")
        self.ui_test(STUB_RM_STOPS=str(place))
        self.assertTrue((place / "package.py").exists())
        # Back on the files it was installed from, it is installed again, not reused.
        self.requirements[0].write_text(first)
        before = len(self.called("pip"))
        self.ui_test()
        self.assertEqual(len(self.called("pip")), before + 1)

    def test_no_pip_skips_only_the_real_backend_tests(self):
        self.assert_only_real_backend_missing(self.ui_test(STUB_NO_PIP="1"),
                                              "python3 has no pip")
        self.assertEqual(self.called("pip"), [])

    def test_a_failed_install_skips_only_the_real_backend_tests(self):
        files = " ".join(map(str, self.requirements))
        self.assert_only_real_backend_missing(self.ui_test(STUB_PIP_FAILS="1"),
                                              f"pip could not install {files}")
        # Nothing half-installed is left for the next run to take as installed.
        self.assertEqual(list(self.deps.iterdir()), [])

    def test_a_python3_that_does_not_run_skips_only_the_real_backend_tests(self):
        self.write(self.bin / "python3", "#!/bin/sh\nexit 1\n")
        self.assert_only_real_backend_missing(self.ui_test(), "python3 does not run")

    def test_no_python3_skips_only_the_real_backend_tests(self):
        for tool in TOOLS:
            found = shutil.which(tool)
            self.assertIsNotNone(found, tool)
            (self.bin / tool).symlink_to(found)
        self.assert_only_real_backend_missing(self.ui_test(path=str(self.bin)),
                                              "python3 is not installed")

    def test_strict_mode_fails_a_missing_install_after_the_other_files_ran(self):
        for env in ({"STUB_NO_PIP": "1"}, {"STUB_PIP_FAILS": "1"}):
            with self.subTest(**env):
                self.calls["node"].unlink(missing_ok=True)
                run = self.ui_test(strict=True, **env)
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(self.ran(), SUITES[:-1])
                self.assertIn("ui-test: failed on: real-backend", run.stdout)

    def test_a_failing_real_backend_file_fails_the_target(self):
        run = self.ui_test(STUB_NODE_FAILS="real-backend")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("ui-test: failed on: real-backend", run.stdout)

    def test_a_directory_not_named_for_the_packages_is_refused(self):
        # The install deletes a directory under TEST_DEPS: a stray value must not
        # reach it.
        for value in (str(self.tmp / "someones"), f"{self.deps}/", f"{self.deps}-old", ""):
            with self.subTest(value=value):
                run = self.ui_test(deps=value)
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("TEST_DEPS must name a .test-deps directory", run.stdout)
                self.assertEqual(self.called("pip"), [])


if __name__ == "__main__":
    unittest.main()
