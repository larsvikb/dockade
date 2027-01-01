# SPDX-License-Identifier: Apache-2.0
"""What the service (``app.py``) and the push half (``push.py``, which git also runs as
a hook, in a process of its own) both do: put one question to the control plane, read
an owner's token, build the credential GitHub is sent for it, hide both in text, and
clean a message for git to print. Stdlib only."""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import time
import urllib.parse

_MESSAGE_MAX = 1000


def log(**fields) -> None:
    """One JSON line to stdout: the service's log, beside the control plane's audit of
    every decision it was asked for."""
    print(json.dumps({"ts": round(time.time(), 3), **fields}), flush=True)


def one_line(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text)[:_MESSAGE_MAX]


def question(control_url: str, timeout: float, path: str, payload: dict) -> dict | str:
    """One POST to the control plane: its answer, or why there is none. An answer has a
    ``decision`` of allow or deny and a ``reason``, a string; every caller denies on
    anything else. The body is bytes, so it goes with a Content-Length: the listener
    refuses a POST without one (411)."""
    url = urllib.parse.urlsplit(control_url)
    conn = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=timeout)
    try:
        conn.request("POST", path, body=json.dumps(payload).encode(),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        status, data = resp.status, resp.read(64 * 1024)
    except TimeoutError:
        return (f"the control plane did not answer within {timeout:g} s "
                f"(GIT_CONTROL_TIMEOUT)")
    except (OSError, http.client.HTTPException) as exc:
        return f"the control plane is unreachable ({exc})"
    finally:
        conn.close()
    if status != 200:
        return f"the control plane refused the question (HTTP {status})"
    try:
        body = json.loads(data)
        well_formed = body["decision"] in ("allow", "deny") and isinstance(body["reason"], str)
    except (ValueError, TypeError, KeyError):
        well_formed = False
    return body if well_formed else "the control plane's answer was malformed"


def token(secrets_dir: str, owner: str, kind: str) -> str | None:
    """The ``kind`` token, `read` or `write`, configured for ``owner``, read each time
    so a rotation needs no restart; None when there is none."""
    try:
        with open(os.path.join(secrets_dir, f"{owner}.{kind}"), encoding="utf-8") as fh:
            return fh.read().strip() or None
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        log(event="token-unreadable", owner=owner, kind=kind, error=str(exc))
        return None


def basic(token: str) -> str:
    """What GitHub is sent for ``token``, after the word ``Basic``."""
    return base64.b64encode(f"x-access-token:{token}".encode()).decode()


def hide(text: str, token: str | None) -> str:
    """``text`` with the token a request carried, and its form as sent, replaced. Before
    anything cuts or escapes the text, or a part of either could be left in it."""
    if token is None:
        return text
    return text.replace(basic(token), "[redacted]").replace(token, "[redacted]")
