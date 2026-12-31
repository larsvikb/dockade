# SPDX-License-Identifier: Apache-2.0
"""CI runs the egress addon's tests on the Python the proxy runs addon.py on.

That Python is whatever mitmproxy's image ships, so it is not held equal to the
services' (test_python_pin.py). ``proxies/egress/Dockerfile`` records its minor as
``ARG MITMPROXY_PYTHON``, and three things keep the record true and used:

  - a ``RUN`` in that Dockerfile fails the image build when the record is wrong;
  - check.yml's ``egress-addon`` job reads the record, installs that minor and runs
    ``make test-egress-addon`` on it;
  - that target runs every test module that executes addon.py.

Held here is that each is still in place, not the value: only the build sees the image.
The files are read as text, by line shape, so a line reformatted out of the shape read
here fails closed, naming what was looked for.
"""
from __future__ import annotations

import ast
import re
import tempfile
import unittest
from pathlib import Path

from test_python_pin import (
    _JOB_SOFTENED,
    _READ_MINOR,
    _SETUP,
    _SETUP_INPUT,
    WORKFLOW,
    _code,
    _comparison_fails_the_job,
    _jobs,
    _not_softened,
    _steps,
    workflow_minor,
)

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "proxies" / "egress" / "Dockerfile"
MAKEFILE = ROOT / "Makefile"
JOB = "egress-addon"

# An ENV of the same name would shadow the ARG in the RUN that checks it.
_RECORD = re.compile(r"(ARG|ENV)\s(.*\s)?MITMPROXY_PYTHON\b", re.IGNORECASE)
# The one form read: check.yml's sed takes everything after the `=`, quotes included.
_ARG = re.compile(r"ARG MITMPROXY_PYTHON=\d+\.\d+")
# The whole instruction, so nothing after it can swallow the exit status. sys.exit takes
# None as success and a string as failure.
_CHECK = re.compile(
    r"RUN python3 -c 'import sys, mitmproxy;\s*"
    r'have = "%d\.%d" % sys\.version_info\[:2\];\s*'
    r"want = sys\.argv\[1\];\s*"
    r"""sys\.exit\(None if have == want else f"[^"']+"\)'\s*"""
    r'"\$MITMPROXY_PYTHON"')


def _instructions(text: str) -> list[str]:
    """A Dockerfile's instructions, comments dropped and continuations joined."""
    joined = re.sub(r"\\\n", "", _code(text) + "\n")
    return [line.strip() for line in joined.splitlines() if line.strip()]


def check_dockerfile(text: str, label: str) -> None:
    """``text`` records the Python minor once, after its mitmproxy FROM, and a RUN after
    that fails the build when the image's is another."""
    lines = _instructions(text)
    froms = [i for i, line in enumerate(lines) if re.match(r"FROM\s", line, re.IGNORECASE)]
    if len(froms) != 1 or not lines[froms[0]].startswith("FROM mitmproxy/mitmproxy:"):
        raise AssertionError(f"{label}: expected one FROM, of mitmproxy/mitmproxy:<tag>, "
                             f"found {[lines[i] for i in froms]}")
    records = [i for i, line in enumerate(lines) if _RECORD.match(line)]
    if len(records) != 1:
        raise AssertionError(f"{label}: expected one line setting MITMPROXY_PYTHON, "
                             f"found {[lines[i] for i in records]}")
    if not _ARG.fullmatch(lines[records[0]]):
        raise AssertionError(f"{label}: {lines[records[0]]!r} is not "
                             f"ARG MITMPROXY_PYTHON=<X.Y>")
    if records[0] < froms[0]:
        raise AssertionError(f"{label}: ARG MITMPROXY_PYTHON comes before FROM, where no "
                             f"RUN sees it")
    if not any(_CHECK.fullmatch(line) for line in lines[records[0]:]):
        raise AssertionError(
            f"{label}: no RUN after ARG MITMPROXY_PYTHON imports mitmproxy and fails when "
            f"python3's minor is not $MITMPROXY_PYTHON, in the one form this guard reads "
            f"(_CHECK in {Path(__file__).name})")


_ID = re.compile(r"^\s*id:\s*([\w-]+)\s*$", re.MULTILINE)
_READ_RECORD = re.compile(
    r"^\s*(\w+)=\$\(sed -n 's/\^ARG MITMPROXY_PYTHON=//p' proxies/egress/Dockerfile\)$",
    re.MULTILINE)
_OUTPUT = re.compile(r'^\s*echo "(\w+)=\$(\w+)" >> "\$GITHUB_OUTPUT"$', re.MULTILINE)
_RUN_TARGET = re.compile(r"^\s*run:\s*make test-egress-addon\s*$", re.MULTILINE)


def _one_step(steps: list[str], pattern: re.Pattern[str], what: str, label: str) -> int:
    found = [i for i, step in enumerate(steps) if pattern.search(step)]
    if len(found) != 1:
        raise AssertionError(f"{label}: expected one {what} in the {JOB} job, "
                             f"found {len(found)}")
    return found[0]


def _derived_output(step: str, label: str) -> str:
    """The expression a later step reads the minor by, once it is shown that the step
    writes what it read from the ARG, and fails when it read nothing."""
    var = _READ_RECORD.search(step).group(1)
    if len(re.findall(rf"^\s*{var}=", step, re.MULTILINE)) != 1:
        raise AssertionError(f"{label}: the step reading MITMPROXY_PYTHON sets ${var} again")
    empty = re.search(rf'^\s*if \[ -z "\${var}" \]; then\n(.*?)^\s*(?:fi|else|elif)\b',
                      step, re.MULTILINE | re.DOTALL)
    if empty is None or "exit 1" not in [ln.strip() for ln in empty.group(1).splitlines()]:
        raise AssertionError(f"{label}: the step reading MITMPROXY_PYTHON does not "
                             f"'exit 1' when it finds none")
    step_id = _ID.search(step)
    outputs = _OUTPUT.findall(step)
    if step_id is None or len(outputs) != 1 or outputs[0][1] != var:
        raise AssertionError(f"{label}: the step reading MITMPROXY_PYTHON needs an id and "
                             f"one output, ${var}; found {outputs}")
    return f"${{{{ steps.{step_id.group(1)}.outputs.{outputs[0][0]} }}}}"


def check_workflow(text: str, label: str) -> None:
    """The ``egress-addon`` job runs the target on the minor the Dockerfile records, with
    none of the softenings read here. Others would pass unseen, an early ``exit 0`` for
    one: this catches a slip, not every way to defeat the job."""
    job = _jobs(text, label).get(JOB)
    if job is None:
        raise AssertionError(f"{label}: no {JOB!r} job")
    key = _JOB_SOFTENED.search(job)
    if key:
        raise AssertionError(f"{label}: the {JOB} job has '{key.group(1)}:', so the run "
                             f"can pass without its tests")
    steps = _steps(job)
    for step in steps:
        _not_softened(step, f"{JOB} job's step {step.splitlines()[0]!r}", label)
    read = _one_step(steps, _READ_RECORD, "step reading ARG MITMPROXY_PYTHON from "
                                          "proxies/egress/Dockerfile", label)
    setup = _one_step(steps, _SETUP, "actions/setup-python step", label)
    compare = _one_step(steps, _READ_MINOR, "step reading python3's minor", label)
    run = _one_step(steps, _RUN_TARGET, "'run: make test-egress-addon' step", label)
    if not read < setup < compare < run:
        raise AssertionError(f"{label}: the {JOB} job must read the ARG, set Python up, "
                             f"compare and then run the tests, in that order")

    derived = _derived_output(steps[read], label)
    inputs = _SETUP_INPUT.findall(steps[setup])
    if inputs != [derived]:
        raise AssertionError(f"{label}: setup-python's python-version is {inputs}, "
                             f"not {derived}")
    wants = re.findall(rf"^\s*(\w+): {re.escape(derived)}$", steps[compare], re.MULTILINE)
    if len(wants) != 1:
        raise AssertionError(f"{label}: the comparison's env does not set one variable "
                             f"to {derived}")
    _comparison_fails_the_job(steps[compare], label, wants[0], "comparison step")


def target_modules(text: str, label: str) -> list[str]:
    """The test modules ``make test-egress-addon`` names, in a recipe whose last line is
    the test run alone, so that its exit status is the target's."""
    recipe = re.search(r"^test-egress-addon:.*\n((?:\t.*\n)+)", text, re.MULTILINE)
    if recipe is None:
        raise AssertionError(f"{label}: no test-egress-addon target")
    run = re.search(r"\tcd tests\n"
                    r"\tDOCKADE_REQUIRE_TOOLS=\$\(REQUIRE_TOOLS\) \\\n"
                    r"\t  python3 -W ignore::ResourceWarning -W default::DeprecationWarning "
                    r"-m unittest -v((?: test_\w+)+)\n\Z",
                    recipe.group(1))
    if run is None:
        raise AssertionError(f"{label}: test-egress-addon does not end in the one form "
                             f"this guard reads, 'cd tests' and then python3 -m unittest "
                             f"with the modules by name")
    return run.group(1).split()


def _executes_the_addon(tree: ast.AST) -> bool:
    """Imports ``load_egress_addon`` from ``_loader``, or loads addon.py by its path.
    Naming either in a string, or reading addon.py's text, runs nothing."""
    for node in ast.walk(tree):
        if (isinstance(node, ast.ImportFrom) and node.module == "_loader"
                and any(alias.name == "load_egress_addon" for alias in node.names)):
            return True
        if (isinstance(node, ast.Call)
                and "spec_from_file_location" in ast.unparse(node.func)
                and "egress/addon.py" in ast.unparse(node)):
            return True
    return False


def addon_modules(tests: Path) -> list[str]:
    """The test modules in ``tests`` that execute addon.py."""
    return [path.stem for path in sorted(tests.glob("test*.py"))
            if _executes_the_addon(ast.parse(path.read_text()))]


def check_target(makefile: str, tests: Path, label: str) -> None:
    named, loading = sorted(target_modules(makefile, label)), addon_modules(tests)
    if named != loading:
        raise AssertionError(f"{label}: test-egress-addon runs {named}, but the test "
                             f"modules that execute addon.py are {loading}")


class RepoTests(unittest.TestCase):
    def test_the_dockerfile_records_and_checks_its_python(self):
        check_dockerfile(DOCKERFILE.read_text(), "proxies/egress/Dockerfile")

    def test_ci_runs_the_addon_s_tests_on_the_recorded_minor(self):
        check_workflow(WORKFLOW.read_text(), "check.yml")

    def test_the_target_runs_every_module_that_executes_the_addon(self):
        check_target(MAKEFILE.read_text(), ROOT / "tests", "Makefile")


def _replace(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ValueError(f"the fixture edit {old!r} matches {text.count(old)} times")
    return text.replace(old, new)


_FROM = "FROM mitmproxy/mitmproxy:1.2.3@sha256:abc\n"
_ARG_LINE = "ARG MITMPROXY_PYTHON=3.15\n"
_RUN = """\
RUN python3 -c 'import sys, mitmproxy; \\
    have = "%d.%d" % sys.version_info[:2]; \\
    want = sys.argv[1]; \\
    sys.exit(None if have == want else f"{have} is not {want}")' \\
    "$MITMPROXY_PYTHON"
"""
_GOOD_DOCKERFILE = f"# a comment\n{_FROM}\n# another\n{_ARG_LINE}{_RUN}COPY addon.py /x\n"


class DockerfileFixtureTests(unittest.TestCase):
    def fails(self, old: str, new: str, why: str) -> None:
        with self.assertRaisesRegex(AssertionError, "^widgets/Dockerfile: .*" + why):
            check_dockerfile(_replace(_GOOD_DOCKERFILE, old, new), "widgets/Dockerfile")

    def test_the_fixture_passes(self):
        check_dockerfile(_GOOD_DOCKERFILE, "widgets/Dockerfile")

    def test_another_or_a_second_base(self):
        self.fails(_FROM, "FROM python:3.15-slim\n", "expected one FROM")
        self.fails(_FROM, "", "expected one FROM")
        self.fails("COPY addon.py", _FROM + "COPY addon.py", "expected one FROM")
        self.fails("COPY addon.py", "from debian:13\nCOPY addon.py", "expected one FROM")

    def test_not_one_record(self):
        for new in ("", "# " + _ARG_LINE, _ARG_LINE + _ARG_LINE,
                    _ARG_LINE + "ENV MITMPROXY_PYTHON=3.15\n",
                    _ARG_LINE + "ENV A=b MITMPROXY_PYTHON=3.15\n",
                    _ARG_LINE + "arg MITMPROXY_PYTHON=3.14\n"):
            with self.subTest(record=new):
                self.fails(_ARG_LINE, new, "expected one line setting MITMPROXY_PYTHON")

    def test_a_value_that_is_not_a_bare_minor(self):
        for value in ("=3.15.3", "=3", '="3.15"', "=", "", "=3.15 OTHER=1"):
            with self.subTest(value=value):
                self.fails("PYTHON=3.15\n", f"PYTHON{value}\n", "is not ARG MITMPROXY_PYTHON=")

    def test_an_arg_before_from(self):
        text = _replace(_GOOD_DOCKERFILE, _ARG_LINE, "")
        text = _replace(text, _FROM, _ARG_LINE + _FROM)
        with self.assertRaisesRegex(AssertionError, "before FROM"):
            check_dockerfile(text, "widgets/Dockerfile")

    def test_a_check_that_is_missing_or_cannot_fail(self):
        for name, old, new in (
                ("no RUN", _RUN, ""),
                ("commented out", _RUN, re.sub("^", "# ", _RUN, flags=re.MULTILINE)),
                ("before the ARG", _ARG_LINE + _RUN, _RUN + _ARG_LINE),
                ("a literal argument", '"$MITMPROXY_PYTHON"', '"3.15"'),
                ("a literal in the comparison", "want = sys.argv[1]", 'want = "3.15"'),
                ("no mitmproxy import", "import sys, mitmproxy", "import sys"),
                ("|| true", '"$MITMPROXY_PYTHON"\n', '"$MITMPROXY_PYTHON" || true\n'),
                ("another command after it", '"$MITMPROXY_PYTHON"\n',
                 '"$MITMPROXY_PYTHON"; true\n'),
                ("prints instead of exiting", "sys.exit(", "print("),
                ("exits zero", 'f"{have} is not {want}"', "0"),
                ("exits when the minors match", "have == want", "have != want"),
                ("another interpreter", "RUN python3", "RUN python3.15")):
            with self.subTest(name):
                self.fails(old, new, "no RUN after ARG MITMPROXY_PYTHON")


_READ_STEP = """\
      - name: Read the minor
        id: proxy-python
        run: |
          minor=$(sed -n 's/^ARG MITMPROXY_PYTHON=//p' proxies/egress/Dockerfile)
          if [ -z "$minor" ]; then
            echo "none" >&2
            exit 1
          fi
          echo "minor=$minor" >> "$GITHUB_OUTPUT"
"""
_SETUP_STEP = """\
      - uses: actions/setup-python@v7
        with:
          python-version: ${{ steps.proxy-python.outputs.minor }}
"""
_COMPARE_STEP = """\
      - name: Compare
        env:
          WANT: ${{ steps.proxy-python.outputs.minor }}
        run: |
          have=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
          if [ "$have" != "$WANT" ]; then
            echo "python3 is $have" >&2
            exit 1
          fi
"""
_MAKE_STEP = """\
      - name: make test-egress-addon
        run: make test-egress-addon
"""
_JOB_HEAD = """\
  egress-addon:
    runs-on: ubuntu-latest
"""
_GOOD_WORKFLOW = f"""\
name: check
jobs:
{_JOB_HEAD}    steps:
      - uses: actions/checkout@v7
{_READ_STEP}{_SETUP_STEP}{_COMPARE_STEP}{_MAKE_STEP}  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
"""


class WorkflowFixtureTests(unittest.TestCase):
    def fails(self, old: str, new: str, why: str) -> None:
        with self.assertRaisesRegex(AssertionError, r"^widgets\.yml: .*" + why):
            check_workflow(_replace(_GOOD_WORKFLOW, old, new), "widgets.yml")

    def test_the_fixture_passes(self):
        check_workflow(_GOOD_WORKFLOW, "widgets.yml")

    def test_no_job(self):
        self.fails("  egress-addon:\n", "  addon:\n", "no 'egress-addon' job")

    def test_a_softened_job_or_step(self):
        anchors = {"job": _JOB_HEAD, "read": "        id: proxy-python\n",
                   "setup": "      - uses: actions/setup-python@v7\n",
                   "compare": "      - name: Compare\n",
                   "make": "      - name: make test-egress-addon\n"}
        for key in ("if: false", "continue-on-error: true"):
            for where, anchor in anchors.items():
                indent = "    " if where == "job" else "        "
                with self.subTest(where=where, key=key):
                    self.fails(anchor, f"{anchor}{indent}{key}\n",
                               f"egress-addon job.* has '{key.split(':')[0]}:'")

    def test_a_missing_or_repeated_step(self):
        for step, why in ((_READ_STEP, "step reading ARG MITMPROXY_PYTHON"),
                          (_SETUP_STEP, "actions/setup-python step"),
                          (_COMPARE_STEP, "step reading python3's minor"),
                          (_MAKE_STEP, "'run: make test-egress-addon' step")):
            for count in (0, 2):
                with self.subTest(why, count=count):
                    self.fails(step, step * count, f"expected one {why}.*found {count}")

    def test_a_test_run_whose_failure_is_ignored(self):
        self.fails("run: make test-egress-addon\n", "run: make test-egress-addon || true\n",
                   "'run: make test-egress-addon' step")

    def test_steps_out_of_order(self):
        for first, second in ((_READ_STEP, _SETUP_STEP), (_SETUP_STEP, _COMPARE_STEP),
                              (_COMPARE_STEP, _MAKE_STEP)):
            with self.subTest(moved_down=first.splitlines()[0]):
                self.fails(first + second, second + first, "in that order")

    def test_the_minor_read_from_elsewhere(self):
        for old, new in (("ARG MITMPROXY_PYTHON", "ARG OTHER_PYTHON"),
                         ("proxies/egress/Dockerfile", "proxies/git/Dockerfile")):
            with self.subTest(new=new):
                self.fails(old, new, "step reading ARG MITMPROXY_PYTHON")

    def test_the_minor_replaced_after_it_is_read(self):
        self.fails('          if [ -z "$minor" ]; then\n',
                   '          minor=3.14\n          if [ -z "$minor" ]; then\n', "again")

    def test_a_missing_record_that_does_not_fail(self):
        block = _READ_STEP[_READ_STEP.index("          if"):_READ_STEP.index("          echo \"minor")]
        for name, new in (("no test", ""),
                          ("no exit", block.replace("            exit 1\n", "")),
                          ("exit 0", block.replace("exit 1", "exit 0")),
                          ("exit in the else branch", block.replace(
                              "            exit 1\n",
                              "          else\n            exit 1\n"))):
            with self.subTest(name):
                self.fails(block, new, "does not 'exit 1' when it finds none")

    def test_an_output_that_is_not_the_minor_read(self):
        line = '          echo "minor=$minor" >> "$GITHUB_OUTPUT"\n'
        for old, new in ((line, ""), (line, line + line),
                         (line, line.replace("$minor", "$other")),
                         ("        id: proxy-python\n", "")):
            with self.subTest(old=old, new=new):
                self.fails(old, new, "needs an id and one output")

    def test_setup_python_on_anything_but_the_derived_minor(self):
        given = "          python-version: ${{ steps.proxy-python.outputs.minor }}\n"
        for new in ('          python-version: "3.15"\n', "",
                    "          python-version: ${{ steps.proxy-python.outputs.other }}\n",
                    "          python-version: ${{ steps.other.outputs.minor }}\n"):
            with self.subTest(new=new):
                self.fails(given, new, "setup-python's python-version is")

    def test_a_comparison_with_anything_but_the_derived_minor(self):
        given = "          WANT: ${{ steps.proxy-python.outputs.minor }}\n"
        for new in ("", '          WANT: "3.15"\n', given + given.replace("WANT", "ALSO")):
            with self.subTest(new=new):
                self.fails(given, new, "env does not set one variable")
        self.fails('!= "$WANT"', '!= "3.15"', "does not compare python3's minor")

    def test_a_comparison_that_cannot_fail_the_job(self):
        mismatch = '            echo "python3 is $have" >&2\n            exit 1\n'
        for name, new, why in (
                ("|| true", mismatch.replace("exit 1", "exit 1 || true"), r"'\|\| true'"),
                ("no exit", mismatch.replace("            exit 1\n", ""), "never reaches"),
                ("else branch only", mismatch.replace(
                    "            exit 1\n", "          else\n            exit 1\n"),
                 "never reaches")):
            with self.subTest(name):
                self.fails(mismatch, new, f"comparison step.*{why}")

    def test_the_comparison_reads_either_way_round(self):
        check_workflow(_replace(_GOOD_WORKFLOW, '"$have" != "$WANT"', '"$WANT" != "$have"'),
                       "widgets.yml")

    def test_comments_are_not_read(self):
        # Each names what a check above looks for, as prose.
        text = _replace(_GOOD_WORKFLOW, _SETUP_STEP,
                        "      # if: false, || true, run: make test-egress-addon\n"
                        "      # uses: actions/setup-python@v7\n" + _SETUP_STEP)
        text = _replace(text, _JOB_HEAD, _JOB_HEAD + "#   if: false\n    # if: false\n")
        check_workflow(text, "widgets.yml")

    def test_python_version_stays_the_checks_job_s(self):
        # test_python_pin.py's rule, on the real file: this job must not set the
        # services' variable, which would read as a second pin.
        text = _replace(WORKFLOW.read_text(), "          PROXY_PYTHON: ",
                        "          PYTHON_VERSION: ")
        with self.assertRaisesRegex(AssertionError, "set in job 'egress-addon'"):
            workflow_minor(text, "check.yml")


_GOOD_MAKEFILE = """\
other:
	true

test-egress-addon: ## Run them
	@echo "== tests =="
	cd tests
	DOCKADE_REQUIRE_TOOLS=$(REQUIRE_TOOLS) \\
	  python3 -W ignore::ResourceWarning -W default::DeprecationWarning -m unittest -v test_acme test_widgets

last:
	true
"""


class TargetFixtureTests(unittest.TestCase):
    def planted(self, **extra: str) -> Path:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        modules = {
            "test_acme": "from _loader import ROOT, load_egress_addon\n",
            "test_widgets": "import importlib.util\nfrom _loader import ROOT\n"
                            "importlib.util.spec_from_file_location(\n"
                            "    'x', ROOT / 'proxies/egress/addon.py')\n",
            # None of these runs it: a mention, another loader, its text, another file.
            "test_mention": '"""load_egress_addon"""\nNAME = "load_egress_addon"\n',
            "test_other": "from _loader import load_control_plane\n"
                          "from elsewhere import load_egress_addon\n",
            "test_text": "TEXT = open('proxies/egress/addon.py').read()\n",
            "test_path": "import importlib.util\n"
                         "importlib.util.spec_from_file_location('x', 'app.py')\n",
            "helper": "from _loader import load_egress_addon\n",
            **extra}
        for name, text in modules.items():
            (tmp / f"{name}.py").write_text(text)
        return tmp

    def fails(self, makefile: str, why: str, **extra: str) -> None:
        with self.assertRaisesRegex(AssertionError, "^Makefile: .*" + why):
            check_target(makefile, self.planted(**extra), "Makefile")

    def test_the_fixture_passes(self):
        check_target(_GOOD_MAKEFILE, self.planted(), "Makefile")

    def test_a_module_missing_from_the_target(self):
        why = r"runs \['test_acme', 'test_widgets'\].*'test_gadgets'"
        self.fails(_GOOD_MAKEFILE, why, test_gadgets="from _loader import load_egress_addon\n")

    def test_a_module_that_does_not_execute_the_addon(self):
        self.fails(_replace(_GOOD_MAKEFILE, "test_widgets\n", "test_widgets test_text\n"),
                   "'test_text'")

    def test_this_guard_is_not_a_module_that_executes_the_addon(self):
        self.assertNotIn(Path(__file__).stem, addon_modules(ROOT / "tests"))

    def test_no_target(self):
        self.fails(_replace(_GOOD_MAKEFILE, "test-egress-addon:", "test-addon:"),
                   "no test-egress-addon target")

    def test_a_recipe_without_either_warning_flag(self):
        for flag in (" -W ignore::ResourceWarning", " -W default::DeprecationWarning"):
            with self.subTest(flag):
                self.fails(_replace(_GOOD_MAKEFILE, flag, ""), "in the one form")

    def test_a_recipe_that_runs_less_or_hides_a_failure(self):
        for old, new in (("test_widgets\n", "test_widgets || true\n"),
                         ("test_widgets\n", "test_widgets -k one\n"),
                         ("test_widgets\n", "test_widgets\n\ttrue\n"),
                         ("unittest -v", "unittest -v -k one"),
                         ("python3 -W", "-python3 -W"),
                         ("\tcd tests\n", "")):
            with self.subTest(old=old, new=new):
                self.fails(_replace(_GOOD_MAKEFILE, old, new), "in the one form")


if __name__ == "__main__":
    unittest.main()
