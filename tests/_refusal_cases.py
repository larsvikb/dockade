# SPDX-License-Identifier: Apache-2.0
"""Starts each service image on settings it must refuse, for ``make check-refusals`` and
``make verify-build``.

The unit tests prove each guard refuses. Only the image proves the refusal ends the
container, under the real entrypoint, before anything is served. So each case below is
one ``docker run`` that must exit non-zero with its guard's own message.
tests/test_refusal_cases.py holds the table to the settings the sources read.
"""
from __future__ import annotations

import subprocess
import sys
import uuid
from typing import NamedTuple

#: How long a container may take to refuse. One still running then started.
DEADLINE = 60.0
#: How many images may start before the run stops: each costs a whole ``DEADLINE``.
STARTED_MAX = 3
#: docker's own exit codes: no container, an entrypoint it cannot run, one not found.
DOCKER_FAILED = (125, 126, 127)
#: uvicorn's line once it listens. The egress proxy and the git service are not served by
#: it, so their cases show the exit and the message, not that no port opened first.
SERVING = "Uvicorn running on"
TAIL_LINES = 15


class Case(NamedTuple):
    """One refusal: ``setting`` at ``value`` must exit with ``refusal``, a template over
    both. ``others`` are the valid settings an earlier guard needs, and ``script`` runs
    in place of the entrypoint, for a setting only that script reads."""
    setting: str
    value: str
    refusal: str
    others: dict[str, str] = {}  # noqa: RUF012 (a NamedTuple default, never written)
    script: str | None = None

    @property
    def text(self) -> str:
        return self.refusal.format(setting=self.setting, value=self.value)


SECONDS = "{setting} {value!r} is not a number of seconds above 0"
SECONDS_OR_0 = "{setting} {value!r} is not a number of seconds from 0"
COUNT = "{setting} {value!r} is not a whole number from "
EMPTY = "{setting} is empty"

# control-plane
NOT_CIDR = "{setting} entry {value!r} is not a CIDR"
WILDCARD = "{setting}={value!r} is a wildcard"
NOT_ADDRESS = "{setting}={value!r} is not an IP address"
INSIDE = "{setting}={value!r} is inside "
OVERLAPS = "{setting} entry {value} overlaps "
# proxies/egress
EGRESS_NOT_CIDR = "{setting}: {value!r} is not a CIDR"
EGRESS_NOT_PORT = "{setting}: {value!r} is not a port number from 1 to 65535"
# proxies/git
GIT_NOT_PORT = "{setting}={value!r} is not a whole number from 1 to 65535"
GIT_NOT_COUNT = "{setting}={value!r} is not a whole number from 1 up"
GIT_NOT_TIMEOUT = "{setting}={value!r} is not a number above 0 and at most 2147483"
# task-registry and ui-common
NOT_PORT = "{setting}={value!r} is not a port from 1 to 65535"
NOT_NETWORK = "{setting}={value!r} is not a network"
NOT_INSIDE = "{setting}={value!r} is not an address inside "

GATEWAY_BIND = {"GATEWAY_AGENT_BIND": "172.30.0.11"}
OPERATOR_BIND = {"TASKS_OPERATOR_BIND": "172.26.0.2"}

#: Per image, by the tag compose gives it, one case per refusal.
CASES: dict[str, tuple[Case, ...]] = {
    "dockade-egress-proxy": (
        Case("EGRESS_AUDIT_MAX_BYTES", "-1", "{setting}: {value!r} is not an integer of 0 or more"),
        Case("EGRESS_AUDIT_BACKUPS", "0", "{setting}: {value!r} is not an integer from 1 to 1000"),
        Case("EGRESS_CONTROL_TIMEOUT", "nan",
             "{setting}: {value!r} is not a number of seconds above 0"),
        Case("EGRESS_CONNECT_PORTS", "0", EGRESS_NOT_PORT),
        Case("EGRESS_CONNECT_PORTS", "8443", "{setting} holds [{value}] and does not include 443"),
        Case("EGRESS_HTTP_PORTS", "0", EGRESS_NOT_PORT),
        Case("EGRESS_FORBIDDEN_CIDRS", "172.31.0.0/2", EGRESS_NOT_CIDR),
        Case("EGRESS_FORBIDDEN_CIDRS", "", EMPTY),
        Case("EGRESS_PRIVATE_CIDRS", "10.0.0.1/8", EGRESS_NOT_CIDR),
        Case("EGRESS_LIFELINE_CIDRS", "172.30.0.128/2", EGRESS_NOT_CIDR),
        Case("EGRESS_REFUSED_CLIENTS", "172.30.0.11/2", EGRESS_NOT_CIDR),
        Case("EGRESS_REFUSED_CLIENTS", "", EMPTY),
    ),
    "dockade-control-plane": (
        Case("CONTROL_AUTHORIZE_PORT", "0", COUNT),
        Case("CONTROL_MANAGE_PORT", "0", COUNT),
        Case("CONTROL_TOOL_PORT", "0", COUNT),
        Case("CONTROL_GIT_PORT", "0", COUNT),
        Case("CONTROL_AUTHORIZE_BODY_MAX", "0", COUNT),
        Case("CONTROL_TOOL_BODY_MAX", "0", COUNT),
        Case("CONTROL_GIT_BODY_MAX", "0", COUNT),
        Case("CONTROL_HOLD_TIMEOUT", "nan", SECONDS),
        Case("CONTROL_MAX_PENDING", "-1", COUNT),
        Case("CONTROL_MAX_PENDING_PER_CLIENT", "-1", COUNT),
        Case("CONTROL_MAX_WAITERS", "-1", COUNT),
        Case("CONTROL_MAX_WAITERS_PER_CLIENT", "-1", COUNT),
        Case("CONTROL_TOOL_HOLD_TIMEOUT", "inf", SECONDS),
        Case("CONTROL_TOOL_GRANT_TIMEOUT", "nan", SECONDS),
        Case("CONTROL_LEASE_SECONDS", "1e300", SECONDS),
        Case("CONTROL_PIN_LEASE_SECONDS", "nan", SECONDS),
        Case("CONTROL_MAX_TOOL_PENDING", "9223372036854775808", COUNT),
        Case("CONTROL_MAX_TOOL_PENDING_PER_CLIENT", "-1", COUNT),
        Case("CONTROL_TOOL_WITHDRAW_COOLDOWN", "nan", SECONDS_OR_0),
        Case("CONTROL_TOOL_OUTCOME_WAIT", "nan", SECONDS),
        Case("CONTROL_TOOL_PREPARE_TIMEOUT", "nan", SECONDS),
        Case("CONTROL_AUDIT_DRAIN_INTERVAL", "inf", SECONDS_OR_0),
        Case("CONTROL_AUDIT_DRAIN_BLOCK", "0", COUNT),
        Case("CONTROL_AUDIT_GROUP_SCAN", "0", COUNT),
        Case("AUDIT_RETENTION_DAYS", "-1", COUNT, script="audit_prune.py"),
        Case("CONTROL_CLIENT_CLASSES", "sandbox=172.30.0.128/2",
             "{setting} entry {value!r} is not a usable class"),
        Case("CONTROL_MANAGE_BIND", "0.0.0.0", WILDCARD),  # noqa: S104 (refused)
        Case("CONTROL_TOOL_BIND", "0.0.0.0", WILDCARD),  # noqa: S104 (refused)
        Case("CONTROL_GIT_BIND", "0.0.0.0", WILDCARD),  # noqa: S104 (refused)
        Case("CONTROL_MANAGE_BIND", "localhost", NOT_ADDRESS),
        Case("CONTROL_TOOL_BIND", "localhost", NOT_ADDRESS),
        Case("CONTROL_GIT_BIND", "localhost", NOT_ADDRESS),
        Case("CONTROL_AUTHORIZE_BIND", "localhost", NOT_ADDRESS),
        Case("CONTROL_MANAGE_BIND", "172.29.0.2", INSIDE),
        Case("CONTROL_TOOL_BIND", "172.29.0.2", INSIDE),
        Case("CONTROL_GIT_BIND", "172.29.0.2", INSIDE),
        Case("CONTROL_MANAGE_BIND_FORBIDDEN", "172.29.0.2/24", NOT_CIDR),
        Case("CONTROL_TOOL_BIND_FORBIDDEN", "172.29.0.2/24", NOT_CIDR),
        Case("CONTROL_GIT_BIND_FORBIDDEN", "172.29.0.2/24", NOT_CIDR),
        Case("CONTROL_MANAGE_BIND_FORBIDDEN", "", EMPTY),
        Case("CONTROL_TOOL_BIND_FORBIDDEN", "", EMPTY),
        Case("CONTROL_GIT_BIND_FORBIDDEN", "", EMPTY),
        Case("CONTROL_AUTHORIZE_FROM", "172.29.0.10/24", NOT_CIDR),
        Case("CONTROL_MANAGE_FROM", "172.31.0.10/24", NOT_CIDR),
        Case("CONTROL_TOOL_FROM", "172.27.0.3/24", NOT_CIDR),
        Case("CONTROL_GIT_FROM", "172.23.0.3/24", NOT_CIDR),
        Case("CONTROL_AUTHORIZE_FROM", "", EMPTY),
        Case("CONTROL_MANAGE_FROM", "", EMPTY),
        Case("CONTROL_TOOL_FROM", "", EMPTY),
        Case("CONTROL_GIT_FROM", "", EMPTY),
        Case("CONTROL_AUTHORIZE_FROM", "0.0.0.0/0",
             "{setting} entry {value} contains CONTROL_MANAGE_BIND="),
        Case("CONTROL_MANAGE_FROM", "172.29.0.10/32", OVERLAPS),
        Case("CONTROL_TOOL_FROM", "172.29.0.10/32", OVERLAPS),
        Case("CONTROL_GIT_FROM", "172.29.0.10/32", OVERLAPS),
    ),
    "dockade-tool-gateway": (
        Case("GATEWAY_AGENT_PORT", "0", COUNT),
        Case("GATEWAY_BODY_MAX", "0", COUNT),
        Case("GATEWAY_DISCOVERY_INTERVAL", "nan", SECONDS_OR_0),
        Case("GATEWAY_ROSTER_INTERVAL", "0", SECONDS),
        Case("GATEWAY_DISCOVERY_TIMEOUT", "0", SECONDS),
        Case("GATEWAY_REPLY_MAX", "0", COUNT),
        Case("GATEWAY_CALL_TIMEOUT", "0", SECONDS),
        Case("GATEWAY_DECIDE_TIMEOUT", "inf", SECONDS),
        Case("GATEWAY_MAX_RESUME_WAIT", "nan", SECONDS_OR_0),
        Case("GATEWAY_RESUME_POLL_INTERVAL", "0", SECONDS),
        Case("GATEWAY_HELD_MAX_ENTRIES", "-1", COUNT),
        Case("GATEWAY_HELD_MAX_BYTES", "-1", COUNT),
        Case("GATEWAY_TASK_MAX_BYTES", "0", COUNT),
        Case("GATEWAY_AUDIT_MAX_BYTES", "0", COUNT),
        Case("GATEWAY_AUDIT_BACKUPS", "0", COUNT),
        Case("GATEWAY_AUDIT_FIELD_MAX", "0", COUNT),
        Case("GATEWAY_CONTENT_MAX_BYTES", "0", COUNT),
        Case("GATEWAY_CONTENT_BACKUPS", "0", COUNT),
        Case("GATEWAY_CONTENT_RECORD_MAX", "0", COUNT),
        Case("GATEWAY_AGENT_BIND", "0.0.0.0", WILDCARD),  # noqa: S104 (refused)
        Case("GATEWAY_AGENT_BIND", "localhost", NOT_ADDRESS),
        Case("GATEWAY_AGENT_BIND", "172.28.0.2", INSIDE),
        Case("GATEWAY_BIND_FORBIDDEN", "172.28.0.2/24", NOT_CIDR, GATEWAY_BIND),
        Case("GATEWAY_BIND_FORBIDDEN", "", EMPTY, GATEWAY_BIND),
        Case("GATEWAY_MCP_NET", "172.28.0.0/2", "{setting} {value!r} is not a CIDR"),
        Case("GATEWAY_MCP_NET", "172.28.0.0/14",
             "{setting} {value} contains GATEWAY_AGENT_BIND=", GATEWAY_BIND),
    ),
    "dockade-git-service": (
        Case("GIT_PORT", "65536", GIT_NOT_PORT),
        Case("GIT_CONTROL_TIMEOUT", "inf", GIT_NOT_TIMEOUT),
        Case("GIT_UPSTREAM_TIMEOUT", "inf", GIT_NOT_TIMEOUT),
        Case("GIT_BODY_MAX", "0", GIT_NOT_COUNT),
        Case("GIT_CONCURRENCY_MAX", "0", GIT_NOT_COUNT),
        Case("GIT_PUSH_BODY_MAX", "0", GIT_NOT_COUNT),
        Case("GIT_PUSH_CONCURRENCY_MAX", "0", GIT_NOT_COUNT),
        Case("GIT_REFRESH_TIMEOUT", "inf", GIT_NOT_TIMEOUT),
        Case("GIT_BIND", "0.0.0.0", WILDCARD),  # noqa: S104 (refused)
        Case("GIT_BIND", "172.23.0.3", "{setting}={value!r} is outside sandbox-net"),
        Case("GIT_SANDBOX_NET", "172.30.0.0/2", "{setting}={value!r} does not parse",
             {"GIT_BIND": "172.30.0.12"}),
    ),
    "dockade-task-registry": (
        Case("TASKS_AGENT_PORT", "0", NOT_PORT),
        Case("TASKS_OPERATOR_PORT", "0", NOT_PORT),
        Case("TASKS_CLAIM_SECONDS", "0", "{setting}={value!r} is not a whole number of seconds"),
        Case("TASKS_AGENT_NET", "172.28.0.0/2", NOT_NETWORK),
        Case("TASKS_OPERATOR_NET", "172.26.0.0/2", NOT_NETWORK),
        Case("TASKS_AGENT_NET", "172.26.0.0/24", "{setting} {value} and TASKS_OPERATOR_NET "),
        Case("TASKS_OPERATOR_BIND", "0.0.0.0", NOT_INSIDE),  # noqa: S104 (refused)
        Case("TASKS_AGENT_BIND", "0.0.0.0", NOT_INSIDE, OPERATOR_BIND),  # noqa: S104 (refused)
    ),
    "dockade-tasks-ui": (
        Case("TASKS_UI_PORT", "0", NOT_PORT),
        Case("TASKS_UI_ALLOWED_HOSTS", "", EMPTY),
        Case("TASKS_UI_NET", "172.24.0.0/2", NOT_NETWORK),
        Case("TASKS_UI_BIND", "0.0.0.0", NOT_INSIDE),  # noqa: S104 (refused)
    ),
    "dockade-control-plane-ui": (
        Case("CONTROL_UI_PORT", "0", NOT_PORT),
        Case("CONTROL_UI_ALLOWED_HOSTS", "", EMPTY),
        Case("CONTROL_UI_TASKS_LINK", "javascript:alert(1)",
             "{setting}={value!r} is not an http(s) address"),
        Case("CONTROL_UI_NET", "172.25.0.0/2", NOT_NETWORK),
        Case("CONTROL_UI_BIND", "0.0.0.0", NOT_INSIDE),  # noqa: S104 (refused)
    ),
}


def command(image: str, case: Case, name: str) -> list[str]:
    """No network, no volume and no pull: a container that starts reaches nothing, and
    an image that was not built is an error rather than a download."""
    env = {**case.others, case.setting: case.value}
    return ["docker", "run", "--rm", "--name", name, "--network", "none", "--pull", "never",
            *(arg for var, value in env.items() for arg in ("-e", f"{var}={value}")),
            *(("--entrypoint", "python3", image, case.script) if case.script else (image,))]


def problem(case: Case, code: int | None, output: str) -> str | None:
    """What is wrong with how a container ended, or None if it refused as it must.
    ``code`` None is one still running at the deadline."""
    if code is None:
        return "started on a bad value"
    if code in DOCKER_FAILED:
        return f"not checked: docker could not run the image (exit {code})"
    if SERVING in output:
        return "served before it exited"
    if code == 0:
        return "exited 0"
    if case.text not in output:
        return f"exited {code} without saying {case.text!r}"
    return None


def start(image: str, case: Case) -> tuple[int | None, str]:
    """Run one case: its exit code, None if it had to be removed, and its output."""
    name = f"dockade-refusal-{uuid.uuid4().hex[:12]}"
    try:
        run = subprocess.run(  # noqa: S603 (fixed table, no shell)
            command(image, case, name), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=DEADLINE, check=False)
    except subprocess.TimeoutExpired as exc:
        # Only docker's client died with the timeout.
        removed = subprocess.run(  # noqa: S603 (as above)
            ["docker", "rm", "-f", name], stdin=subprocess.DEVNULL,  # noqa: S607 (as docker run)
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=DEADLINE, check=False)
        left = b"" if removed.returncode == 0 else (
            f"\nnot removed: {name}: ".encode() + removed.stdout)
        return None, ((exc.output or b"") + left).decode(errors="replace")
    return run.returncode, run.stdout.decode(errors="replace")


def main() -> int:
    rows = [(image, case) for image, cases in CASES.items() for case in cases]
    failed = started = 0
    for done, (image, case) in enumerate(rows, 1):
        code, output = start(image, case)
        wrong = problem(case, code, output)
        label = f"{image} {case.setting}={case.value!r}"
        if wrong is None:
            print(f"  ok {label}", flush=True)
            continue
        failed += 1
        print(f"  FAIL {label}: {wrong}", flush=True)
        for line in output.splitlines()[-TAIL_LINES:]:
            print(f"       | {line}", flush=True)
        started += code is None
        if started == STARTED_MAX:
            print(f"  stopped after {started} images started: "
                  f"{len(rows) - done} of {len(rows)} cases not run", flush=True)
            break
    if failed:
        print(f"== {failed} refusal case(s) failed ==", flush=True)
        return 1
    print(f"== all {len(rows)} bad settings refused ==", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
