# SPDX-License-Identifier: Apache-2.0
"""``Makefile`` pins ``CURL_IMAGE`` by exact tag and SHA-256 digest.

``mcp-tools`` runs ``CURL_IMAGE`` on ``mcp-net`` beside the catalogue's servers and any
server outside the catalogue run as a compose project of its own, which hold
credentials, and ``MCP_PROBE_TOKEN`` can be overridden with a real token passed in the
container's arguments. ``gateway-tools`` runs it on ``sandbox-net``, the agent's own
position, facing the gateway.

This module holds:

- the default ``CURL_IMAGE`` as ``make`` resolves it (with ``CURL_IMAGE`` cleared from
  the environment) has the exact shape ``curlimages/curl:<X.Y.Z>@sha256:<64 lowercase hex>``
  across the whole string;
- each constraint of that shape fails on its own against a fixture derived from one
  valid reference;
- both ``make mcp-tools SERVER=acme`` and ``make gateway-tools``, run against a stub
  ``docker`` on ``PATH``, pass ``docker run`` on the expected network (``mcp-net`` or
  ``sandbox-net``) exactly the resolved default when ``CURL_IMAGE`` is unset, and
  exactly an override reference when ``CURL_IMAGE`` is supplied via the environment or
  on the command line.

Not checked here: that the digest matches the tag, and that it is a multi-arch image
index (listing at least amd64 and arm64) rather than one platform's manifest. Both need
the registry, which ``make test`` does not touch; the bump comment beside ``CURL_IMAGE``
in ``Makefile`` owns that comparison. Pulling and running the pinned reference needs
Docker on the host (``make gateway-tools`` against a running stack).
"""
from __future__ import annotations

import json
import os
import re
import unittest

from test_topology import _MakeRun

_PINNED_CURL_IMAGE = re.compile(
    r"\Acurlimages/curl:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}\Z"
)

_VALID_DIGEST = "0123456789abcdef" * 4
_VALID_REF = f"curlimages/curl:8.24.0@sha256:{_VALID_DIGEST}"
_OVERRIDE_REF = f"override.example/curl:0.0.1@sha256:{'f' * 64}"

_INVALID_FIXTURES = (
    ("latest tag", f"curlimages/curl:latest@sha256:{_VALID_DIGEST}"),
    ("partial version", f"curlimages/curl:8.24@sha256:{_VALID_DIGEST}"),
    ("unicode digits", f"curlimages/curl:\u0668.\u0662\u0664.\u0660@sha256:{_VALID_DIGEST}"),
    ("non-dot separator", f"curlimages/curl:8a24b0@sha256:{_VALID_DIGEST}"),
    ("prerelease tag suffix", f"curlimages/curl:8.24.0-rc1@sha256:{_VALID_DIGEST}"),
    ("dropped tag", f"curlimages/curl@sha256:{_VALID_DIGEST}"),
    ("dropped digest", "curlimages/curl:8.24.0"),
    ("wrong digest algorithm", f"curlimages/curl:8.24.0@sha512:{_VALID_DIGEST}"),
    ("63-char digest", f"curlimages/curl:8.24.0@sha256:{_VALID_DIGEST[:-1]}"),
    ("65-char digest", f"curlimages/curl:8.24.0@sha256:{_VALID_DIGEST}0"),
    (
        "uppercase digest",
        f"curlimages/curl:8.24.0@sha256:{_VALID_DIGEST.replace('a', 'A', 1)}",
    ),
    ("wrong repository owner", f"acme/curl:8.24.0@sha256:{_VALID_DIGEST}"),
    ("wrong repository name", f"curlimages/other:8.24.0@sha256:{_VALID_DIGEST}"),
    ("registry prefix", f"evil.example/{_VALID_REF}"),
    ("trailing text", f"{_VALID_REF} extra"),
    ("trailing newline", f"{_VALID_REF}\n"),
)


def is_pinned_curl_image(ref: str) -> bool:
    """Return True only when ``ref`` is a full ``curlimages/curl:X.Y.Z@sha256:...`` pin."""
    return _PINNED_CURL_IMAGE.fullmatch(ref) is not None


class CurlImagePinTests(_MakeRun):
    """Checks the resolved ``CURL_IMAGE`` default, validator rules, and both probe recipes."""

    INSPECT_ADDR = "172.28.0.42"
    SSE_RESPONSE = (
        "data: "
        + json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{
                    "name": "list_widgets",
                    "annotations": {"readOnlyHint": True, "title": "List widgets"},
                }]
            },
        })
        + "\n\n"
    )

    def setUp(self):
        super().setUp()
        self.args_file = self.tmp / "docker-run-args"
        self.fixture_file = self.tmp / "sse-fixture"
        self.fixture_file.write_text(self.SSE_RESPONSE)
        stub = self.tmp / "bin"
        stub.mkdir()
        (stub / "docker").write_text(f"""#!/bin/sh
case "$1" in
  ps)
    printf '%s\\n' mcp-acme tool-gateway
    ;;
  inspect)
    case " $* " in *" --type container "*) ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    case "$*" in *'"mcp-net"'*) ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    case " $* " in *" mcp-acme ") ;; *) echo "unexpected docker call: $*" >&2; exit 99;; esac
    printf '%s\\n' "{self.INSPECT_ADDR}"
    ;;
  run)
    printf '%s\\0' "$@" > "{self.args_file}"
    cat "{self.fixture_file}"
    ;;
  *)
    echo "unexpected docker call: $*" >&2
    exit 99
    ;;
esac
""")
        (stub / "docker").chmod(0o755)
        self.path = f"{stub}{os.pathsep}{os.environ['PATH']}"

    def _resolve_default(self) -> str:
        result = self.make(
            "--no-print-directory",
            "--eval", "print-curl-image: ; @printf '%s' '$(CURL_IMAGE)'",
            "print-curl-image",
            unset=("CURL_IMAGE",),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("command not found", result.stderr)
        return result.stdout

    def _run_probe(self, *args: str, expected_network: str,
                   env: dict[str, str] | None = None) -> str:
        self.args_file.unlink(missing_ok=True)
        unset = ("RAW", "MCP_RAW") if env and "CURL_IMAGE" in env else ("CURL_IMAGE", "RAW", "MCP_RAW")
        result = self.make(
            *args,
            path=self.path,
            env=env,
            unset=unset,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("command not found", result.stderr)
        self.assertTrue(self.args_file.exists(), "docker run was not called")
        raw = self.args_file.read_bytes()
        self.assertGreater(len(raw), 0, "docker run recorded no arguments")
        argv = raw.decode().rstrip("\0").split("\0")
        self.assertEqual(argv[0], "run", argv)
        net_idx = argv.index("--network")
        self.assertEqual(argv[net_idx + 1], expected_network, argv)
        return argv[net_idx + 2]

    def test_valid_fixture_passes(self):
        self.assertTrue(is_pinned_curl_image(_VALID_REF), _VALID_REF)

    def test_invalid_fixtures_fail(self):
        for label, ref in _INVALID_FIXTURES:
            with self.subTest(label):
                self.assertFalse(is_pinned_curl_image(ref), f"{label} passed: {ref!r}")

    def test_default_is_pinned(self):
        default = self._resolve_default()
        self.assertTrue(
            is_pinned_curl_image(default),
            f"CURL_IMAGE default {default!r} is not "
            "curlimages/curl:<X.Y.Z>@sha256:<64 lowercase hex>",
        )

    def test_mcp_tools_uses_default_curl_image(self):
        default = self._resolve_default()
        image = self._run_probe("mcp-tools", "SERVER=acme", expected_network="mcp-net")
        self.assertEqual(image, default)

    def test_mcp_tools_uses_override_curl_image(self):
        image = self._run_probe(
            "mcp-tools", "SERVER=acme", f"CURL_IMAGE={_OVERRIDE_REF}",
            expected_network="mcp-net",
        )
        self.assertEqual(image, _OVERRIDE_REF)

    def test_mcp_tools_uses_env_override_curl_image(self):
        image = self._run_probe(
            "mcp-tools", "SERVER=acme",
            expected_network="mcp-net",
            env={"CURL_IMAGE": _OVERRIDE_REF},
        )
        self.assertEqual(image, _OVERRIDE_REF)

    def test_gateway_tools_uses_default_curl_image(self):
        default = self._resolve_default()
        image = self._run_probe("gateway-tools", expected_network="sandbox-net")
        self.assertEqual(image, default)

    def test_gateway_tools_uses_override_curl_image(self):
        image = self._run_probe(
            "gateway-tools", f"CURL_IMAGE={_OVERRIDE_REF}",
            expected_network="sandbox-net",
        )
        self.assertEqual(image, _OVERRIDE_REF)

    def test_gateway_tools_uses_env_override_curl_image(self):
        image = self._run_probe(
            "gateway-tools",
            expected_network="sandbox-net",
            env={"CURL_IMAGE": _OVERRIDE_REF},
        )
        self.assertEqual(image, _OVERRIDE_REF)


if __name__ == "__main__":
    unittest.main()
