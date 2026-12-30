# SPDX-License-Identifier: Apache-2.0
"""The table behind ``make check-refusals`` (``_refusal_cases``) covers every service
image and every setting its checked readers name, and its runner tells a refusal from
every other way a container can end. No image is started here: that is the target's work,
on a host with Docker."""
from __future__ import annotations

import ast
import contextlib
import io
import os
import posixpath
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _refusal_cases as refusals
from _env_reads import checked_reads
from test_topology import _build_of, _copy_sources, _service, _service_names

ROOT = Path(__file__).resolve().parents[1]

#: Per image, the functions its sources hand a setting's literal name to, spelled as
#: they are called, that refuse a bad value at startup.
READERS: dict[str, tuple[str, ...]] = {
    "dockade-egress-proxy": ("_number", "_ports", "_parse_cidrs"),
    "dockade-control-plane": ("env_numbers.seconds", "env_numbers.count",
                              "policy._grant_seconds", "_grant_seconds",
                              "_forbidden_nets", "_from_nets", "_bind_address"),
    "dockade-tool-gateway": ("gateway_settings.seconds", "gateway_settings.count"),
    "dockade-git-service": ("_number",),
    "dockade-task-registry": ("_port", "_network", "_address"),
    "dockade-tasks-ui": ("guards.port", "guards.allowed_hostnames", "guards.check_bind"),
    "dockade-control-plane-ui": ("guards.port", "guards.allowed_hostnames",
                                 "guards.check_bind"),
}


def _built_images() -> dict[str, list[str]]:
    """Each image compose builds, with the source of every Python file it ships."""
    images = {}
    for name in _service_names():
        service = _service(name)
        if "build" not in service:
            continue
        build = _build_of(name)
        context = posixpath.normpath(build["context"])
        dockerfile = posixpath.join(context, build.get("dockerfile", "Dockerfile"))
        copied = _copy_sources((ROOT / dockerfile).read_text(), dockerfile, context)
        images[service["image"]] = [(ROOT / path).read_text() for path in copied
                                    if path.endswith(".py")]
    return images


def _named_by_keyword(source: str, reader: str) -> set[str]:
    """The settings ``source`` names to ``reader`` in its ``*_variable`` keywords."""
    return {ast.literal_eval(keyword.value)
            for call in ast.walk(ast.parse(source))
            if isinstance(call, ast.Call) and ast.unparse(call.func) == reader
            for keyword in call.keywords if (keyword.arg or "").endswith("_variable")}


def _read_by(source: str, reader: str) -> set[str]:
    if reader == "guards.check_bind":
        return _named_by_keyword(source, reader)
    return checked_reads(source, {reader}, handed_on_in="_grant_seconds")


class TheTableCoversTheImagesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = _built_images()

    def test_every_image_compose_builds_has_cases_and_readers(self):
        self.assertEqual(set(refusals.CASES), set(self.images))
        self.assertEqual(set(READERS), set(self.images))

    def test_every_setting_a_reader_names_has_a_case(self):
        for image, readers in READERS.items():
            covered = {case.setting for case in refusals.CASES[image]}
            for reader in readers:
                with self.subTest(image=image, reader=reader):
                    named = set().union(*(_read_by(source, reader)
                                          for source in self.images[image]))
                    self.assertTrue(named, f"no source of {image} calls {reader}: "
                                           f"was it renamed?")
                    self.assertEqual(named - covered, set(),
                                     f"add a case for each to {refusals.__name__}.py")

    def test_every_case_names_only_settings_its_image_reads(self):
        for image, cases in refusals.CASES.items():
            source = "\n".join(self.images[image])
            for case in cases:
                for setting in (case.setting, *case.others):
                    with self.subTest(image=image, setting=setting):
                        self.assertIn(f'"{setting}"', source)

    def test_no_refusal_has_two_cases(self):
        for image, cases in refusals.CASES.items():
            seen = [(case.setting, case.refusal) for case in cases]
            with self.subTest(image=image):
                self.assertEqual(sorted(set(seen)), sorted(seen))

    def test_every_expected_text_names_its_setting(self):
        for image, cases in refusals.CASES.items():
            for case in cases:
                with self.subTest(image=image, setting=case.setting, value=case.value):
                    self.assertTrue(case.text.startswith(case.setting), case.text)


CASE = refusals.Case("ACME_PORT", "0", "{setting}={value!r} is not a port",
                     {"ACME_BIND": "10.0.0.2"})
REFUSAL = "acme: ACME_PORT='0' is not a port. Refusing to start.\n"


class TheVerdictTests(unittest.TestCase):
    def test_a_refusal_with_its_text_passes(self):
        self.assertIsNone(refusals.problem(CASE, 1, REFUSAL))

    def test_every_other_end_fails_as_what_it_is(self):
        serving = "INFO:     Uvicorn running on http://10.0.0.2:8090 (Press CTRL+C to quit)\n"
        for code, output, said in (
                (None, REFUSAL, "started on a bad value"),
                (0, REFUSAL, "exited 0"),
                (1, "acme: ACME_HOST='0' is not a host", "without saying"),
                (1, serving + REFUSAL, "served before it exited"),
                (125, REFUSAL, "docker could not run the image"),
                (126, REFUSAL, "docker could not run the image"),
                (127, REFUSAL, "docker could not run the image")):
            with self.subTest(code=code, output=output):
                self.assertIn(said, refusals.problem(CASE, code, output) or "")


#: In sh, so that it reports its call well inside a short deadline.
FAKE_DOCKER = r"""#!/bin/sh
{ printf '%s\037' "$@"; echo; } >> "$FAKE_CALLS"
if [ "$1" = rm ]; then echo "no such container"; exit "${FAKE_RM:-0}"; fi
echo "$FAKE_OUTPUT" >&2
if [ "$FAKE_EXIT" = hang ]; then exec sleep 60; fi
exit "$FAKE_EXIT"
"""


class TheRunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.calls = Path(tmp.name, "calls")
        docker = Path(tmp.name, "docker")
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.env = {"PATH": f"{tmp.name}{os.pathsep}{os.environ['PATH']}",
                    "FAKE_CALLS": str(self.calls)}

    def run_cases(self, cases: tuple[refusals.Case, ...], deadline: float = 30,
                  **fake: str) -> tuple[int, str, list[list[str]]]:
        """main()'s exit code and output, and the calls docker got."""
        said = io.StringIO()
        with mock.patch.dict(os.environ, {**self.env, "FAKE_OUTPUT": REFUSAL, **fake}), \
                mock.patch.object(refusals, "CASES", {"acme": cases}), \
                mock.patch.object(refusals, "DEADLINE", deadline), \
                contextlib.redirect_stdout(said):
            code = refusals.main()
        return code, said.getvalue(), [
            line.split("\x1f")[:-1] for line in self.calls.read_text().split("\n")[:-1]]

    def test_a_case_is_one_isolated_run_of_the_image(self):
        code, said, calls = self.run_cases((CASE,), FAKE_EXIT="1")
        self.assertEqual(code, 0, said)
        name = calls[0][3]
        self.assertTrue(name.startswith("dockade-refusal-"), name)
        self.assertEqual(calls, [["run", "--rm", "--name", name, "--network", "none",
                                  "--pull", "never", "-e", "ACME_BIND=10.0.0.2",
                                  "-e", "ACME_PORT=0", "acme"]])

    def test_a_script_runs_in_place_of_the_entrypoint(self):
        _, _, calls = self.run_cases((CASE._replace(script="prune.py"),), FAKE_EXIT="1")
        self.assertEqual(calls[0][-4:], ["--entrypoint", "python3", "acme", "prune.py"])

    def test_one_failure_fails_the_run_and_shows_the_output(self):
        other = CASE._replace(refusal="{setting} is empty")
        code, said, calls = self.run_cases((other, CASE), FAKE_EXIT="1")
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), 2)
        self.assertIn("FAIL acme ACME_PORT='0'", said)
        self.assertIn(f"| {REFUSAL.strip()}", said)
        self.assertIn("ok acme ACME_PORT='0'", said)

    def test_only_a_container_that_starts_counts_towards_stopping(self):
        code, _, calls = self.run_cases((CASE,) * (refusals.STARTED_MAX + 1), FAKE_EXIT="0")
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), refusals.STARTED_MAX + 1)

    def test_containers_that_start_are_removed_and_soon_stop_the_run(self):
        code, said, calls = self.run_cases((CASE,) * 5, deadline=1, FAKE_EXIT="hang")
        self.assertEqual(code, 1)
        runs = [call for call in calls if call[0] == "run"]
        self.assertEqual(len(runs), refusals.STARTED_MAX)
        self.assertEqual([call for call in calls if call[0] == "rm"],
                         [["rm", "-f", run[3]] for run in runs])
        self.assertEqual(said.count("started on a bad value"), refusals.STARTED_MAX)
        self.assertIn("2 of 5 cases not run", said)
        self.assertNotIn("not removed", said)

    def test_a_container_left_behind_is_named(self):
        _, said, calls = self.run_cases((CASE,), deadline=1, FAKE_EXIT="hang", FAKE_RM="1")
        self.assertIn(f"not removed: {calls[0][3]}: no such container", said)


if __name__ == "__main__":
    unittest.main()
