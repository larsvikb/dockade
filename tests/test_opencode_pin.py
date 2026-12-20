# SPDX-License-Identifier: Apache-2.0
"""``opencode-sandbox/Dockerfile`` pins opencode and the OpenAI-compat SDK by exact ARG.

Each ARG is declared exactly once, after the file's only ``FROM`` and before the one
``RUN`` that runs ``npm install -g``, defaults to an exact ``X.Y.Z`` (no ``latest``, no
range, no empty value), and is overridden by no ``ENV``. In that ``RUN`` instruction
(split on ``&&``), each ``npm install -g`` takes its package's version from exactly its
own ``ARG`` (``pkg@${ARG}``), not a literal, and no other instruction runs an ``npm``
install.

The Dockerfile is read as text through ``test_topology.py``'s instruction reader, joined
as BuildKit joins it (and dropping comments). A line out of the shape read here fails
closed, naming what it looked for.

Whether ``AI_SDK_OPENAI_COMPAT_VERSION`` matches the version opencode's
``packages/opencode/package.json`` names is owned by the bump comment beside the ARGs:
checking it needs the network, which ``make test`` does not touch.
"""
from __future__ import annotations

import re
import shlex
import unittest
from pathlib import Path

from test_topology import _dockerfile_instructions

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "opencode-sandbox" / "Dockerfile"

# Package -> the ARG that supplies its exact version.
PINS = {
    "opencode-ai": "OPENCODE_VERSION",
    "@ai-sdk/openai-compatible": "AI_SDK_OPENAI_COMPAT_VERSION",
}
PINNED_ARGS = frozenset(PINS.values())

_EXACT_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_ARG_DECL = re.compile(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(\S*))?$", re.IGNORECASE)
_ARG_NAMES = "|".join(re.escape(arg) for arg in sorted(PINNED_ARGS))
# Any segment or non-RUN instruction invoking npm install/i/ci/exec or a global flag.
_NPM_INSTALL = re.compile(
    r"\bnpm\b.*(?:\b(?:install|i|ci|exec)\b"
    r"|(?:^|[\s\"'])(?:-g|--global|--location=global)(?:$|[\s\"']))"
)
# Shell assignment, export, or unset targeting a pinned ARG inside the install RUN.
_SHELL_OVERRIDE = re.compile(
    rf"(?:^|[;\s(&|])(?:(?:export|unset)\b[^;&|]*\b({_ARG_NAMES})\b|({_ARG_NAMES})=)"
)
# The exact install segment shape accepted in the one install RUN (used with fullmatch).
_PINNED_INSTALL = re.compile(
    r'npm\s+install\s+-g\s+"(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@\$\{([A-Za-z_][A-Za-z0-9_]*)\}"'
)


def _env_keys(lineno: int, instr: str, label: str) -> list[str]:
    """The variable names set by an ``ENV`` instruction."""
    body = instr.split(None, 1)[1] if len(instr.split(None, 1)) > 1 else ""
    try:
        tokens = shlex.split(body)
    except ValueError as exc:
        for arg in sorted(PINNED_ARGS):
            if re.search(rf"\b{re.escape(arg)}\b", body):
                raise AssertionError(
                    f"{label}:{lineno}: could not parse ENV mentioning {arg}: {exc}"
                ) from None
        return []
    if not tokens:
        return []
    if "=" in tokens[0]:
        return [tok.split("=", 1)[0] for tok in tokens]
    return [tokens[0]]


def check(text: str, label: str = "opencode-sandbox/Dockerfile") -> dict[str, str]:
    """Validate ``opencode-sandbox/Dockerfile``'s version pins and install shape.

    Returns ``{arg_name: exact_version}`` on success; raises ``AssertionError`` naming
    what it looked for on any deviation or unrecognised shape.
    """
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.strip() and not raw.lstrip().startswith("#"):
            break
        if re.match(r"(?i)\s*#\s*escape\s*=", raw):
            raise AssertionError(
                f"{label}:{number}: escape directive is not supported: {raw.strip()!r}"
            )

    instructions = _dockerfile_instructions(text)

    from_indices: list[int] = []
    arg_decls: dict[str, list[tuple[int, int, str | None]]] = {
        arg: [] for arg in PINNED_ARGS
    }
    install_runs: list[tuple[int, int, list[str], list[str]]] = []

    for idx, (lineno, instr) in enumerate(instructions):
        keyword = instr.split(None, 1)[0].upper()

        if keyword == "FROM":
            from_indices.append(idx)
            continue

        if keyword == "ENV":
            for key in _env_keys(lineno, instr, label):
                if key in PINNED_ARGS:
                    raise AssertionError(
                        f"{label}:{lineno}: ENV sets {key}, which overrides ARG {key}"
                    )
            continue

        if keyword == "ARG":
            match = _ARG_DECL.match(instr)
            if match is None:
                for arg in sorted(PINNED_ARGS):
                    if re.search(rf"\b{re.escape(arg)}\b", instr):
                        raise AssertionError(
                            f"{label}:{lineno}: ARG line mentioning {arg} is not "
                            f"ARG <NAME>=<X.Y.Z>: {instr!r}"
                        )
                continue
            name, default = match.group(1), match.group(2)
            if name in PINNED_ARGS:
                arg_decls[name].append((idx, lineno, default))
            continue

        if keyword == "RUN":
            body = instr.split(None, 1)[1] if len(instr.split(None, 1)) > 1 else ""
            all_segments = [s.strip() for s in body.split("&&")]
            npm_segments = [s for s in all_segments if _NPM_INSTALL.search(s)]
            if npm_segments:
                install_runs.append((idx, lineno, all_segments, npm_segments))
            continue

        if _NPM_INSTALL.search(instr):
            raise AssertionError(
                f"{label}:{lineno}: unexpected npm install in {keyword} instruction: "
                f"{instr!r}"
            )

    if len(from_indices) != 1:
        raise AssertionError(
            f"{label}: expected one FROM instruction, found {len(from_indices)}"
        )
    from_idx = from_indices[0]

    if len(install_runs) != 1:
        raise AssertionError(
            f"{label}: expected one RUN instruction with npm install -g, "
            f"found {len(install_runs)}"
        )
    install_idx, install_lineno, all_segments, npm_segments = install_runs[0]

    for segment in all_segments:
        override = _SHELL_OVERRIDE.search(segment)
        if override is not None:
            arg = override.group(1) or override.group(2)
            raise AssertionError(
                f"{label}:{install_lineno}: install RUN overrides {arg} in shell: "
                f"{segment!r}"
            )

    installed: list[tuple[str, str]] = []
    for segment in npm_segments:
        match = _PINNED_INSTALL.fullmatch(segment)
        if match is None:
            raise AssertionError(
                f"{label}:{install_lineno}: npm install segment is not "
                f'npm install -g "<pkg>@${{<ARG>}}": {segment!r}'
            )
        installed.append((match.group(1), match.group(2)))

    versions: dict[str, str] = {}
    for arg in sorted(PINNED_ARGS):
        decls = arg_decls[arg]
        if len(decls) != 1:
            raise AssertionError(
                f"{label}: expected one ARG {arg} declaration, found {len(decls)}"
            )
        arg_idx, arg_lineno, default = decls[0]
        if arg_idx < from_idx:
            raise AssertionError(
                f"{label}:{arg_lineno}: ARG {arg} is declared before FROM"
            )
        if arg_idx > install_idx:
            raise AssertionError(
                f"{label}:{arg_lineno}: ARG {arg} is declared after the npm install RUN"
            )
        if default is None or not _EXACT_VERSION.match(default):
            raise AssertionError(
                f"{label}:{arg_lineno}: ARG {arg} default {default!r} is not exact X.Y.Z"
            )
        versions[arg] = default

    seen_pkgs: dict[str, str] = {}
    for pkg, arg in installed:
        if pkg in seen_pkgs:
            raise AssertionError(
                f"{label}:{install_lineno}: {pkg} is installed more than once"
            )
        if pkg not in PINS:
            raise AssertionError(
                f"{label}:{install_lineno}: unexpected npm install -g package {pkg!r}"
            )
        expected_arg = PINS[pkg]
        if arg != expected_arg:
            raise AssertionError(
                f"{label}:{install_lineno}: {pkg} uses ${{{arg}}}, "
                f"expected ${{{expected_arg}}}"
            )
        seen_pkgs[pkg] = arg

    missing = [pkg for pkg in PINS if pkg not in seen_pkgs]
    if missing:
        raise AssertionError(
            f"{label}:{install_lineno}: missing npm install -g for "
            f"{', '.join(missing)}"
        )

    return versions


class RepoTests(unittest.TestCase):
    def test_opencode_dockerfile_pins_exact_versions(self):
        versions = check(DOCKERFILE.read_text(encoding="utf-8"))
        self.assertEqual(set(versions), set(PINNED_ARGS))


_FIXTURE = """\
FROM debian:13-slim
# Comment mentioning npm install -g must not trip the instruction reader.
ENV NPM_CONFIG_PREFIX="/home/sandbox/.local"
USER sandbox
ARG OPENCODE_VERSION=1.19.6
ARG AI_SDK_OPENAI_COMPAT_VERSION=2.0.41
RUN npm install -g "opencode-ai@${OPENCODE_VERSION}" \\
    && npm install -g "@ai-sdk/openai-compatible@${AI_SDK_OPENAI_COMPAT_VERSION}" \\
    && opencode --version
"""


def _replace(old: str, new: str, text: str = _FIXTURE) -> str:
    if text.count(old) != 1:
        raise ValueError(f"fixture edit {old!r} matched {text.count(old)} times")
    return text.replace(old, new)


class FixtureTests(unittest.TestCase):
    def fails(self, text: str, pattern: str) -> None:
        with self.assertRaisesRegex(AssertionError, pattern):
            check(text, "acme/Dockerfile")

    def test_fixture_passes(self):
        versions = check(_FIXTURE, "acme/Dockerfile")
        self.assertEqual(
            versions,
            {
                "OPENCODE_VERSION": "1.19.6",
                "AI_SDK_OPENAI_COMPAT_VERSION": "2.0.41",
            },
        )

    def test_latest_default_fails(self):
        for old, new, arg in (
            ("OPENCODE_VERSION=1.19.6", "OPENCODE_VERSION=latest", "OPENCODE_VERSION"),
            (
                "AI_SDK_OPENAI_COMPAT_VERSION=2.0.41",
                "AI_SDK_OPENAI_COMPAT_VERSION=latest",
                "AI_SDK_OPENAI_COMPAT_VERSION",
            ),
        ):
            with self.subTest(arg=arg):
                self.fails(
                    _replace(old, new),
                    rf"ARG {arg} default 'latest' is not exact X\.Y\.Z",
                )

    def test_range_or_partial_default_fails(self):
        for value in ("^1.19.6", "~1.19.6", "1.19", "1.19.x", "1.19.6-rc.1", '"1.19.6"'):
            with self.subTest(value=value):
                self.fails(
                    _replace("OPENCODE_VERSION=1.19.6", f"OPENCODE_VERSION={value}"),
                    r"ARG OPENCODE_VERSION default .* is not exact X\.Y\.Z",
                )

    def test_empty_or_absent_default_fails(self):
        for repl in ("OPENCODE_VERSION=", "OPENCODE_VERSION", 'OPENCODE_VERSION=""'):
            with self.subTest(repl=repl):
                self.fails(
                    _replace("OPENCODE_VERSION=1.19.6", repl),
                    r"ARG OPENCODE_VERSION default .* is not exact X\.Y\.Z",
                )

    def test_missing_arg_fails(self):
        for line, arg in (
            ("ARG OPENCODE_VERSION=1.19.6\n", "OPENCODE_VERSION"),
            ("ARG AI_SDK_OPENAI_COMPAT_VERSION=2.0.41\n", "AI_SDK_OPENAI_COMPAT_VERSION"),
        ):
            with self.subTest(arg=arg):
                self.fails(
                    _replace(line, ""),
                    rf"expected one ARG {arg} declaration, found 0",
                )

    def test_duplicate_arg_fails(self):
        for extra, arg in (
            ("ARG OPENCODE_VERSION=1.19.6\n", "OPENCODE_VERSION"),
            ("ARG AI_SDK_OPENAI_COMPAT_VERSION=2.0.41\n", "AI_SDK_OPENAI_COMPAT_VERSION"),
            ("ARG OPENCODE_VERSION\n", "OPENCODE_VERSION"),
        ):
            with self.subTest(extra=extra.strip()):
                self.fails(
                    _FIXTURE + extra,
                    rf"expected one ARG {arg} declaration, found 2",
                )

    def test_arg_after_install_run_fails(self):
        for line, arg in (
            ("ARG OPENCODE_VERSION=1.19.6\n", "OPENCODE_VERSION"),
            ("ARG AI_SDK_OPENAI_COMPAT_VERSION=2.0.41\n", "AI_SDK_OPENAI_COMPAT_VERSION"),
        ):
            with self.subTest(arg=arg):
                text = _replace(line, "") + line
                self.fails(
                    text,
                    rf"ARG {arg} is declared after the npm install RUN",
                )

    def test_arg_above_from_fails(self):
        for line, arg in (
            ("ARG OPENCODE_VERSION=1.19.6\n", "OPENCODE_VERSION"),
            ("ARG AI_SDK_OPENAI_COMPAT_VERSION=2.0.41\n", "AI_SDK_OPENAI_COMPAT_VERSION"),
        ):
            with self.subTest(arg=arg):
                text = line + _replace(line, "")
                self.fails(text, rf"ARG {arg} is declared before FROM")

    def test_literal_version_in_install_fails(self):
        for old, new in (
            (
                '"opencode-ai@${OPENCODE_VERSION}"',
                '"opencode-ai@1.19.6"',
            ),
            (
                '"@ai-sdk/openai-compatible@${AI_SDK_OPENAI_COMPAT_VERSION}"',
                '"@ai-sdk/openai-compatible@2.0.41"',
            ),
        ):
            with self.subTest(new=new):
                self.fails(
                    _replace(old, new),
                    r"npm install segment is not npm install -g",
                )

    def test_swapped_args_fail(self):
        text = _replace(
            '"opencode-ai@${OPENCODE_VERSION}"',
            '"opencode-ai@${AI_SDK_OPENAI_COMPAT_VERSION}"',
        )
        text = _replace(
            '"@ai-sdk/openai-compatible@${AI_SDK_OPENAI_COMPAT_VERSION}"',
            '"@ai-sdk/openai-compatible@${OPENCODE_VERSION}"',
            text,
        )
        self.fails(
            text,
            r"opencode-ai uses \$\{AI_SDK_OPENAI_COMPAT_VERSION\}, "
            r"expected \$\{OPENCODE_VERSION\}",
        )

    def test_third_npm_install_in_separate_run_fails(self):
        text = _FIXTURE + 'RUN npm install -g "widgets-cli@1.3.0"\n'
        self.fails(
            text,
            r"expected one RUN instruction with npm install -g, found 2",
        )

    def test_third_npm_install_in_same_run_fails(self):
        text = _replace(
            "&& opencode --version",
            '&& npm install -g "widgets-cli@${OPENCODE_VERSION}" && opencode --version',
        )
        self.fails(text, r"unexpected npm install -g package 'widgets-cli'")

    def test_duplicate_package_in_same_run_fails(self):
        text = _replace(
            "&& opencode --version",
            '&& npm install -g "opencode-ai@${OPENCODE_VERSION}" && opencode --version',
        )
        self.fails(text, r"opencode-ai is installed more than once")

    def test_missing_package_in_install_run_fails(self):
        text = _replace(
            '    && npm install -g "@ai-sdk/openai-compatible@${AI_SDK_OPENAI_COMPAT_VERSION}" \\\n',
            "",
        )
        self.fails(
            text,
            r"missing npm install -g for @ai-sdk/openai-compatible",
        )

    def test_other_install_shapes_fail_closed(self):
        orig = 'npm install -g "opencode-ai@${OPENCODE_VERSION}"'
        for shape in (
            'npm i -g "opencode-ai@${OPENCODE_VERSION}"',
            'npm i "opencode-ai@${OPENCODE_VERSION}"',
            'npm ci "opencode-ai@${OPENCODE_VERSION}"',
            'npm exec "opencode-ai@${OPENCODE_VERSION}"',
            'npm install --global "opencode-ai@${OPENCODE_VERSION}"',
            'npm update --global "opencode-ai@${OPENCODE_VERSION}"',
            'npm update --location=global "opencode-ai@${OPENCODE_VERSION}"',
            'npm add --location=global "opencode-ai@${OPENCODE_VERSION}"',
            'npm -g install "opencode-ai@${OPENCODE_VERSION}"',
            'npm install -g "opencode-ai@${OPENCODE_VERSION}" --no-audit',
            "npm install -g opencode-ai@${OPENCODE_VERSION}",
            'npm install -g "opencode-ai@$OPENCODE_VERSION"',
            'npm install -g "opencode-ai@${OPENCODE_VERSION}" || true',
            'npm install -g "opencode-ai@${OPENCODE_VERSION}" ; true',
            'npm --silent install -g "opencode-ai@${OPENCODE_VERSION}"',
            'npm install "opencode-ai@${OPENCODE_VERSION}"',
        ):
            with self.subTest(shape=shape):
                self.fails(
                    _replace(orig, shape),
                    r"npm install segment is not npm install -g",
                )

    def test_npm_install_in_non_run_instruction_fails(self):
        for cmd in (
            "CMD npm install -g widgets-cli\n",
            'CMD ["npm", "install", "-g", "widgets-cli"]\n',
            'CMD ["npm", "-g", "update", "widgets-cli"]\n',
            'CMD ["npm", "--global", "update", "widgets-cli"]\n',
        ):
            with self.subTest(cmd=cmd.strip()):
                self.fails(
                    _FIXTURE + cmd,
                    r"unexpected npm install in CMD instruction",
                )

    def test_shell_override_in_install_run_fails(self):
        for prefix, arg in (
            ("OPENCODE_VERSION=latest && ", "OPENCODE_VERSION"),
            ("export OPENCODE_VERSION=latest && ", "OPENCODE_VERSION"),
            ("export -n OPENCODE_VERSION && ", "OPENCODE_VERSION"),
            ("unset OPENCODE_VERSION && ", "OPENCODE_VERSION"),
            ("export FOO=bar AI_SDK_OPENAI_COMPAT_VERSION=3.0.107 && ", "AI_SDK_OPENAI_COMPAT_VERSION"),
            ("unset -v AI_SDK_OPENAI_COMPAT_VERSION && ", "AI_SDK_OPENAI_COMPAT_VERSION"),
        ):
            with self.subTest(prefix=prefix.strip()):
                text = _replace(
                    'RUN npm install -g "opencode-ai@${OPENCODE_VERSION}"',
                    f'RUN {prefix}npm install -g "opencode-ai@${{OPENCODE_VERSION}}"',
                )
                self.fails(
                    text,
                    rf"install RUN overrides {arg} in shell",
                )

    def test_escape_directive_fails(self):
        for header in ("# escape=`\n", "# syntax=docker/dockerfile:1\n# escape=`\n"):
            with self.subTest(header=header.strip()):
                self.fails(
                    header + _FIXTURE,
                    r"escape directive is not supported",
                )
        # After FROM, `# escape=` is an ordinary comment, not a parser directive.
        check(_FIXTURE + "# escape=`\n", "acme/Dockerfile")

    def test_lowercase_arg_keyword_passes(self):
        text = _replace("ARG OPENCODE_VERSION=1.19.6", "arg OPENCODE_VERSION=1.19.6")
        versions = check(text, "acme/Dockerfile")
        self.assertEqual(versions["OPENCODE_VERSION"], "1.19.6")

    def test_env_overriding_arg_fails(self):
        for env_line, arg in (
            ("ENV OPENCODE_VERSION=latest\n", "OPENCODE_VERSION"),
            ("ENV OPENCODE_VERSION latest\n", "OPENCODE_VERSION"),
            (
                "ENV FOO=bar AI_SDK_OPENAI_COMPAT_VERSION=3.0.107\n",
                "AI_SDK_OPENAI_COMPAT_VERSION",
            ),
        ):
            with self.subTest(env_line=env_line.strip()):
                self.fails(
                    _FIXTURE + env_line,
                    rf"ENV sets {arg}, which overrides ARG {arg}",
                )

    def test_unparseable_env_mentioning_arg_fails(self):
        text = _FIXTURE + 'ENV OPENCODE_VERSION="unterminated\n'
        self.fails(text, r"could not parse ENV mentioning OPENCODE_VERSION")

    def test_arg_line_of_other_shape_fails(self):
        text = _replace(
            "ARG OPENCODE_VERSION=1.19.6",
            "ARG FOO=1 OPENCODE_VERSION=1.19.6",
        )
        self.fails(
            text,
            r"ARG line mentioning OPENCODE_VERSION is not ARG <NAME>=<X\.Y\.Z>",
        )

    def test_env_with_arg_name_only_as_value_passes(self):
        for env_line in (
            "ENV OTHER=OPENCODE_VERSION\n",
            "ENV OTHER OPENCODE_VERSION\n",
        ):
            with self.subTest(env_line=env_line.strip()):
                check(_FIXTURE + env_line, "acme/Dockerfile")

    def test_multiple_or_missing_from_fails(self):
        self.fails(
            _replace("FROM debian:13-slim\n", ""),
            r"expected one FROM instruction, found 0",
        )
        self.fails(
            _FIXTURE + "FROM debian:13-slim\n",
            r"expected one FROM instruction, found 2",
        )

    def test_missing_install_run_fails(self):
        text = _replace(
            'RUN npm install -g "opencode-ai@${OPENCODE_VERSION}" \\\n'
            '    && npm install -g "@ai-sdk/openai-compatible@${AI_SDK_OPENAI_COMPAT_VERSION}" \\\n'
            "    && opencode --version\n",
            "",
        )
        self.fails(
            text,
            r"expected one RUN instruction with npm install -g, found 0",
        )

    def test_escaped_backslash_before_second_install_is_seen(self):
        text = _FIXTURE + "RUN echo a\\\\\nRUN npm install -g widgets-cli\n"
        self.fails(
            text,
            r"expected one RUN instruction with npm install -g, found 2",
        )


if __name__ == "__main__":
    unittest.main()
