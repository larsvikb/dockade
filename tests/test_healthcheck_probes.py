# SPDX-License-Identifier: Apache-2.0
"""The compose healthchecks that speak HTTP, run as compose holds them against a
service and a proxy listening on loopback.

A Docker client's `proxies` config injects proxy variables into every container. A
probe that reads them asks the proxy instead of its service: an unreachable proxy keeps
the stack from starting, and one that answers 200 shows a dead service as healthy.

The probes are read through ``test_topology.py``'s compose readers. One that dials a raw
socket reads no proxy variable and is not run; any other form fails here by name rather
than going unchecked."""
from __future__ import annotations

import http.server
import re
import subprocess
import sys
import threading
import unittest
from unittest import mock

import test_topology as topology

#: The one address a probe writes out: the control plane's authorize listener.
_LITERAL = f"127.0.0.1:{topology.AUTHORIZE_PORT}"
#: What comes before the script in a probe, as ``_probe`` gives it.
_PYTHON = "CMD\npython3\n-c\n"


def _http_probes() -> dict[str, str]:
    """The Python script of every service whose healthcheck uses urllib, by service."""
    scripts = {}
    for service in topology._service_names():
        if "healthcheck" not in topology._service(service):
            continue
        probe = topology._probe(service)
        if "urllib" in probe:
            if not probe.startswith(_PYTHON):
                raise AssertionError(f"{service}'s probe is not `python3 -c`: {probe!r}")
            scripts[service] = probe.removeprefix(_PYTHON)
        elif "create_connection" not in probe and "/dev/tcp" not in probe:
            raise AssertionError(f"{service}'s probe is neither urllib, which is run "
                                 f"here, nor a raw socket: {probe!r}")
    if not scripts:
        raise AssertionError("no healthcheck uses urllib, so nothing would be run")
    return scripts


class HttpProbeTests(unittest.TestCase):
    def _listener(self, status: int) -> tuple[int, list[str]]:
        """A loopback server answering every GET with ``status``, and the list it
        records each request line in."""
        seen: list[str] = []

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.requestline)
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Answer)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        return server.server_address[1], seen

    def _run(self, script: str, service: int, proxy: int) -> subprocess.CompletedProcess:
        """The probe, dialling loopback port ``service``, in an environment of its own
        address and the proxy variables alone: the sandbox's ``NO_PROXY`` covers
        loopback and would send any probe direct."""
        url = f"http://127.0.0.1:{proxy}"
        env = {"HTTP_PROXY": url, "http_proxy": url}
        names = re.findall(r"os\.environ\['(\w+_(?:BIND|PORT))'\]", script)
        if names:
            env |= {name: "127.0.0.1" if name.endswith("_BIND") else str(service)
                    for name in names}
        else:
            self.assertEqual(script.count(_LITERAL), 1, script)
            script = script.replace(_LITERAL, f"127.0.0.1:{service}")
        return subprocess.run(  # noqa: S603 (this interpreter, compose's own script)
            [sys.executable, "-c", script], env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=30, check=False)

    def test_each_asks_its_service_whatever_proxy_the_container_inherits(self):
        service, service_seen = self._listener(200)
        proxy, proxy_seen = self._listener(200)
        for name, script in _http_probes().items():
            with self.subTest(service=name):
                service_seen.clear()
                proxy_seen.clear()
                run = self._run(script, service, proxy)
                self.assertEqual(proxy_seen, [])
                self.assertEqual(service_seen, ["GET /healthz HTTP/1.1"], run.stderr)
                self.assertEqual(run.returncode, 0, run.stderr)

    def test_each_fails_when_its_service_answers_an_error(self):
        service, service_seen = self._listener(503)
        proxy, _ = self._listener(200)
        for name, script in _http_probes().items():
            with self.subTest(service=name):
                service_seen.clear()
                run = self._run(script, service, proxy)
                self.assertEqual(service_seen, ["GET /healthz HTTP/1.1"], run.stderr)
                self.assertNotEqual(run.returncode, 0)

    def test_a_probe_without_exactly_one_address_to_swap_is_not_run(self):
        # Run as written, it would dial whatever listens on the literal's own port.
        for script in ("pass", f"'{_LITERAL}', '{_LITERAL}'"):
            with self.subTest(script=script), self.assertRaises(AssertionError):
                self._run(script, 1, 1)


class ProbeFormTests(unittest.TestCase):
    """``_http_probes`` leaves no healthcheck unchecked."""

    def _refusal(self, old: str, new: str) -> str:
        text = topology.COMPOSE_TEXTS["docker-compose.yml"]
        self.assertIn(old, text)
        with mock.patch.dict(topology.COMPOSE_TEXTS,
                             {"docker-compose.yml": text.replace(old, new)}), \
                self.assertRaises(AssertionError) as caught:
            _http_probes()
        return str(caught.exception)

    def test_a_probe_in_another_form_fails_by_name(self):
        git = "import os, socket; socket.create_connection((os.environ['GIT_BIND'],"
        self.assertIn("git-service's probe is neither",
                      self._refusal(git, "curl -f http://$GIT_BIND/ ("))
        tasks = topology._TASKS_PROBE
        for new in (tasks.replace("- python3\n", "- python\n"),
                    tasks.replace("- python3\n", "- env\n        - python3\n")):
            with self.subTest(new=new):
                self.assertIn("tasks's probe is not `python3 -c`",
                              self._refusal(tasks, new))

    def test_finding_no_http_probe_fails(self):
        self.assertIn("nothing would be run",
                      self._refusal("urllib", "create_connection"))


if __name__ == "__main__":
    unittest.main()
