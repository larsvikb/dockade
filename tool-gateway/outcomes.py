#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""How a tool call ENDED — the record only this process can write.

The control plane audits the DECISION: allowed, denied, or held and then granted. It
cannot audit the outcome, and the reason is structural rather than an oversight — its
claim row is written BEFORE the call, so by the time the call succeeds or fails the
authority has already answered and gone. The gateway is the only component that sees
the reply, so if it does not record how the call went, nothing does.

Observed on 2026-09-16, which is why this module exists: an approved
`create_pull_request` was claimed — audited as a grant released, "capability released"
— and then refused by GitHub with a 403. The trail said a human approved a PR being
opened. No PR was opened, and nothing anywhere said so.

A FILE, NOT A POST, and the asymmetry decides it. Authorization is a round trip BEFORE
the side effect: if the control plane cannot be reached the gateway refuses, nothing
ran, and fail-closed is a complete answer. This record is written AFTER the side
effect, and there is no fail-closed for it — a POST that fails means the call happened
and nothing recorded it, which is the hole this exists to close. **A record of
something irreversible cannot fail closed; it can only buffer.** So it lands in a file
the control plane drains on its own schedule (`control-plane/ingest.py`), which
survives a control-plane restart, keeps tool-result latency off the authority's
availability, and adds no write surface to the crown jewel's bridge.

STDOUT TOO, always, for the reason the egress proxy mirrors its own: `make logs-tg`
should be a live feed of outcomes rather than of this service's internals. The file is
the ingestible copy; the stdout line is the one a human watches.

WHAT CAME BACK, as well as how it ended, and split by destination. The outcome line
carries three facts about the result ``_run`` returned: its size and SHA-256 over its
exact bytes as the agent was sent them (encoded once by ``protocol.encode`` and spliced
verbatim into the reply; the `resultType` that revision 2026-07-28 puts ahead of them is
outside both), and how long the dial took. The body itself goes to a second
file, the CONTENT stream, on a volume only this container mounts: what entered the
agent's context stays answerable for as long as the file holds it, while the control
plane gets the facts and never the attacker-authored text (DESIGN.md, "Only the
gateway can say how a call ended"). The one exception is not this stream's: a call run
first sends its card a cut view of its result until the ask closes (DESIGN.md, "Run
then ask"), and its held line here carries no reason, so the server's text reaches the
store only with an approved release. That file's window is BYTES, not time: it rotates
at a size, and how many calls it covers depends on how large their results were. It is
not drained, not backed up, and never printed: `make tool-content SHA=<hash>` reads it,
inside this container.

Nothing here decides anything. It is called after the fact, by the one function that
runs a tool call, and a failure to record must never turn into a failure to answer the
agent — see ``record``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import logging.handlers
import os
import re
import time

import gateway_settings

#: Where the JSONL lands, on a volume the control plane mounts read-only. Set to the
#: EMPTY STRING to run with no file at all; anything else is a path that has to work.
#: See ``setup`` for why those are the only two options.
AUDIT_PATH = os.environ.get("GATEWAY_AUDIT_LOG", "/var/log/tool-gateway/audit.jsonl")

#: The most backups a file keeps. A rollover checks every slot under the writer's lock,
#: so a huge count stalls whatever is recording.
_BACKUPS_MAX = 1000
_MAX_BYTES_WHY = "It is the size a log file rotates at; at 0 the file would grow unbounded."
_BACKUPS_WHY = ("It is how many rotated files are kept; at 0 the log would not rotate and "
                "would grow unbounded, and a rollover checks every slot, so a huge count "
                "stalls whatever is recording.")

#: Rotation: bounded total bytes, oldest dropped, and never off. The
#: control plane's ingest follows files by INODE and drains oldest-first precisely so
#: this cannot strand records — see ``_drain``.
AUDIT_MAX_BYTES = gateway_settings.count("GATEWAY_AUDIT_MAX_BYTES", 8 << 20, _MAX_BYTES_WHY,
                                         low=1)
AUDIT_BACKUPS = gateway_settings.count("GATEWAY_AUDIT_BACKUPS", 3, _BACKUPS_WHY,
                                       low=1, high=_BACKUPS_MAX)

#: Cap on each string in a record that is not this module's own: the names, the tokens,
#: the client and the reason. The reason is third-party text — an error message a
#: server wrote — and this is a trust boundary: a server that answers with a
#: megabyte-long error must not be able to write a megabyte per call into the volume,
#: nor push that through ingest into the crown-jewel store. The control plane caps
#: again on its side (``store.DRAIN_MAX_FIELD``); this one keeps the FILE bounded,
#: which the other cannot do.
FIELD_MAX = gateway_settings.count(
    "GATEWAY_AUDIT_FIELD_MAX", 512,
    "It caps the names, tokens, client and reason in an outcome record; 0 would blank "
    "them all, and the cap has no off.", low=1)

#: Where the RESPONSE BODIES land: a volume of its own that the control plane never
#: mounts, and deliberately outside ``AUDIT_PATH``'s directory, so no mount of that
#: one can reach it. Empty means off, and the outcome line keeps its facts.
CONTENT_PATH = os.environ.get("GATEWAY_CONTENT_LOG",
                              "/var/log/tool-content/responses.jsonl")

#: Its bounds, which are its retention: 16 MiB x 4 files, the operator's choice for
#: task 163. A record past the file bound is written whole, alone in its file.
CONTENT_MAX_BYTES = gateway_settings.count("GATEWAY_CONTENT_MAX_BYTES", 16 << 20,
                                           _MAX_BYTES_WHY, low=1)
CONTENT_BACKUPS = gateway_settings.count("GATEWAY_CONTENT_BACKUPS", 3, _BACKUPS_WHY,
                                         low=1, high=_BACKUPS_MAX)

#: The most of one body a record keeps, in CHARACTERS of its text. The size and hash
#: are always of the whole. The line is written ASCII-escaped, so a character takes
#: up to 12 bytes on disk (an astral one as two ``\uXXXX`` escapes), and a record at
#: the default cap up to 3 MiB.
CONTENT_RECORD_MAX = gateway_settings.count(
    "GATEWAY_CONTENT_RECORD_MAX", 256 << 10,
    "It caps the text kept of each response; 0 would keep none of it. To keep no "
    "responses, set GATEWAY_CONTENT_LOG to the empty string.", low=1)

#: The vocabulary of ``status``, and the whole reason this module reads the reply
#: rather than just catching exceptions. MCP fails at three layers and only two of them
#: look like failure:
#:
#:   ok               the server answered and the tool reports success
#:   tool-error       a SUCCESSFUL result carrying `isError: true` — the MCP
#:                    convention, since tool failures come back as results so the model
#:                    can read them. THE 403 ABOVE LANDED HERE. A gateway that only
#:                    recorded "did the HTTP call work" would have logged it as success.
#:                    Also a server called in revision 2026-07-28 that stopped to ask
#:                    for input: the call is unfinished and may have partly run.
#:   rpc-error        a well-formed reply carrying a JSON-RPC `error` object: the
#:                    request was rejected, as opposed to the tool having run and failed.
#:                    Read in a 4xx too from a server called in revision 2026-07-28
#:   transport-error  no MCP answer at all — refused, never sent, lost after the
#:                    connect (whose reason says the call may have run), HTTP error,
#:                    unparseable, a result of no known type — or one the gateway could
#:                    not pass on
#:   too-large        the server sent, or announced, more than GATEWAY_REPLY_MAX bytes
#:                    on the reply, and the gateway stopped reading. The request was
#:                    sent and most likely ran; nothing of the reply reached the agent.
#:   timeout          no answer IN TIME, which is not the same thing: the call may have
#:                    landed upstream. For an approved write that distinction is the
#:                    whole question, and it is why the grant is spent either way.
#:   credential-needed  the server's recorded credential expiry had passed, so nothing
#:                    was dialled; governance was still asked first.
STATUSES = ("ok", "tool-error", "rpc-error", "transport-error", "too-large", "timeout",
            "credential-needed")

#: What became of the result of a call run before its card (``held.py``), on the lines
#: about one: ``held`` on the line the call itself writes, then ``released`` when an
#: approval hands it to the agent, or ``discarded`` when nothing will. Every other line
#: carries none. The control plane files each under its own word, so the run is never
#: taken for the card's ending (``ingest.DISPOSITIONS``, held equal by a test).
DISPOSITIONS = ("held", "released", "discarded")

logger = logging.getLogger("tool-gateway.audit")
content_logger = logging.getLogger("tool-gateway.content")
# Never up to the root logger, should anything ever give root a handler: a body there
# could reach stdout, which is `make logs-tg`, a feed a human reads, and the reason the
# body has a file of its own.
content_logger.propagate = False


class _LoudFileHandler(logging.handlers.RotatingFileHandler):
    """A rotating file sink that SAYS when it could not write.

    Worth a subclass for one method. ``logging.FileHandler.emit`` catches its own
    exceptions and routes them to ``handleError``, whose default prints a bare
    "--- Logging error ---" traceback to stderr — so a full disk would stop the
    outcome stream while the operator's only clue was a logging traceback with no
    hint that an audit record had been lost. The whole point of this module is that a
    missing outcome is never silent, and that promise cannot rest on a default that
    was written for application logs.

    Nothing is re-raised: see ``record``. The call has already happened."""

    def __init__(self, filename: str, failure: str, **kwargs) -> None:
        super().__init__(filename, **kwargs)
        self._failure = failure

    def handleError(self, record: logging.LogRecord) -> None:
        print(self._failure, flush=True)


def _end_torn_record(path: str) -> None:
    """End a record an earlier run left half-written, before this run appends.

    Near a full volume the kernel can take part of a record while the rest waits in
    the process's buffer; a process that stops then leaves the file ending mid-line.
    Appending would merge this run's first record into the fragment, and ingest drops
    a line that does not parse, so one torn record would cost a whole one too. (The
    egress proxy needs no such step; its ``load`` says why.)

    Append mode, so the newline lands at the real end of the file whatever else has
    written to it. Never raises: a volume still full is not a misconfiguration, and
    refusing to start over it would stop every call rather than lose one record."""
    try:
        with open(path, "ab+") as f:
            if f.seek(0, os.SEEK_END) == 0:
                return
            f.seek(-1, os.SEEK_END)
            if f.read(1) == b"\n":
                return
            f.write(b"\n")
    except OSError as e:
        print(f"tool-gateway: could not check or end a half-written last record in "
              f"{path} ({e}); if it has one, the next record will be merged into it "
              f"and lost", flush=True)
        return
    print(f"tool-gateway: {path} ended mid-record (an earlier run stopped while "
          f"writing it); ended it, so the next record is not merged into it",
          flush=True)


#: Whether ``setup`` has attached a file handler. Read only by ``describe``, so the
#: startup banner can say which of the two configured states this process is in.
_to_file = False
#: The same for the content file, which ``record`` also reads: with no file there is
#: no body to cut and serialize.
_content_to_file = False


def setup() -> None:
    """Attach the file sink, or FAIL TO START.

    Not best-effort. The file is the ONLY path into the durable record — nothing else
    carries an outcome anywhere — so a path that was configured and does not work is a
    misconfiguration to surface at start, not a degradation to discover weeks later by
    noticing an empty table.

    The off switch is explicit and empty: ``GATEWAY_AUDIT_LOG=""`` runs with stdout
    only, for a hand-run container with no volume. Same idiom as the egress proxy's
    ``_assert_guard_configured`` — refuse a broken configuration, and make "off" a
    thing someone has to write down.

    The content file follows the same two states, under ``GATEWAY_CONTENT_LOG``."""
    global _to_file, _content_to_file
    if not AUDIT_PATH:
        print("tool-gateway: outcome audit is STDOUT ONLY (GATEWAY_AUDIT_LOG is "
              "empty) — nothing will reach the control plane's audit store",
              flush=True)
    else:
        _attach(logger, AUDIT_PATH, AUDIT_MAX_BYTES, AUDIT_BACKUPS,
                f"tool-gateway: OUTCOME AUDIT FAILED to write to {AUDIT_PATH} — the "
                f"record below may be the only copy")
        # Never up to the root logger, should anything ever give root a handler: a
        # duplicate of every record could land in stdout twice and read as two calls.
        logger.propagate = False
        _to_file = True
    if not CONTENT_PATH:
        print("tool-gateway: response content is NOT KEPT (GATEWAY_CONTENT_LOG is "
              "empty) — outcome lines still carry each result's size and hash",
              flush=True)
    else:
        _attach(content_logger, CONTENT_PATH, CONTENT_MAX_BYTES, CONTENT_BACKUPS,
                f"tool-gateway: RESPONSE CONTENT FAILED to write to {CONTENT_PATH} — "
                f"that body is not kept; its size and hash are on its outcome line")
        _content_to_file = True


def _attach(to: logging.Logger, path: str, max_bytes: int, backups: int,
            failure: str) -> None:
    """One rotating file sink on ``to``. Raises if ``path`` cannot be opened, before
    anything is said about a torn record: with no sink there is no next record to
    lose to it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    handler = _LoudFileHandler(path, failure, maxBytes=max_bytes, backupCount=backups)
    _end_torn_record(path)
    handler.setFormatter(logging.Formatter("%(message)s"))
    to.addHandler(handler)
    to.setLevel(logging.INFO)


def describe() -> str:
    """One line for the startup banner. The empty-string case is deliberate enough to
    be worth saying out loud on every boot rather than only at the moment it is set."""
    outcome = (f"outcomes -> {AUDIT_PATH} (rotating, {AUDIT_MAX_BYTES}B x "
               f"{AUDIT_BACKUPS + 1})" if _to_file else "outcomes -> stdout only")
    content = (f"responses -> {CONTENT_PATH} (rotating, {CONTENT_MAX_BYTES}B x "
               f"{CONTENT_BACKUPS + 1}, up to {CONTENT_RECORD_MAX} characters of each; "
               f"kept for the last {CONTENT_MAX_BYTES * (CONTENT_BACKUPS + 1)}B of "
               f"responses, however long ago that was)"
               if _content_to_file else "responses -> not kept")
    return f"{outcome}; {content}"


def _field(value: object) -> object:
    """Strings capped, everything else passed through. ``status`` and the names are
    this module's own vocabulary or charset-bounded upstream; the one genuinely
    unbounded field is ``reason``, and it is why this exists."""
    return value[:FIELD_MAX] if isinstance(value, str) else value


#: What ends or rewrites a terminal line: C0 and C1 controls (newline, carriage
#: return, the ESC that opens an ANSI sequence), DEL, the Unicode line and
#: paragraph separators, and the surrogates, which UTF-8 has no form for: printing one
#: raises or, under surrogateescape, writes a raw byte. A server can echo one back
#: from an argument the agent sent.
_UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def printable(value: object) -> str:
    """``value`` as text the gateway's stdout can carry: on one line, and writable
    there whatever its encoding. The gateway's one definition of that, so the next
    thing that prints a server's text uses this rather than a copy. Escaped rather
    than stripped, so what was sent stays visible. Uncapped: the cap is the outcome
    stream's, in ``_printable``."""
    return _UNPRINTABLE.sub(lambda m: m.group().encode("unicode_escape").decode("ascii"),
                            str(value))


def _printable(value: object) -> str:
    """One field of the outcome line: capped like the file's, and kept on one line.
    ``reason`` is a third party's text, and with its newlines intact a server could
    append a whole forged ``OUTCOME ok …`` line to `make logs-tg` — the feed a human
    reads to see what ran."""
    return printable(_field(value))


def _keep(ts: float, server: str, tool: str, client: str | None, body: bytes,
          digest: str) -> None:
    """Write one body to the content file. Never raises, for ``record``'s reason.

    The cut is of the TEXT, so a kept prefix is still a prefix of what the agent read.
    Decoding no more than the cap can need keeps a large body from being copied whole
    once more."""
    try:
        # A character is at most 4 bytes of UTF-8, so the cap's worth of text is
        # inside this many.
        kept = body[:CONTENT_RECORD_MAX * 4].decode("utf-8", "ignore")
        kept = kept[:CONTENT_RECORD_MAX]
        content_logger.info(json.dumps(
            {"ts": ts, "server": _field(server), "tool": _field(tool),
             "client": _field(client), "bytes": len(body), "sha256": digest,
             "truncated": len(kept.encode("utf-8")) < len(body), "body": kept}))
    except Exception as exc:  # noqa: BLE001 — never fail the call
        print(f"tool-gateway: RESPONSE CONTENT FAILED to write to {CONTENT_PATH} "
              f"({exc!r}) — that body is not kept; its size and hash are on its "
              f"outcome line", flush=True)


def record(status: str, server: str, tool: str, reason: str | None = None,
           resume_token: str | None = None, client: str | None = None,
           wire: bytes | None = None, duration: float | None = None,
           call_token: str | None = None, disposition: str | None = None) -> None:
    """Write one outcome. Returns nothing and RAISES NOTHING.

    The swallow is deliberate and is the one place in this file worth arguing about. By
    the time this is called the tool call has already happened — so an exception here
    could only turn a completed call into an error result for the agent, losing the
    reply on top of losing the record. A full disk would stop the agent working rather
    than stop the trail growing, which is the wrong failure in both halves. It is
    reported on stdout instead, where it is visible and where the record itself is
    mirrored, so a silently un-ingested stream still leaves a trace in `make logs-tg`.
    Two paths reach that report, because a failure arrives two ways: a handler that
    raises outright is caught below, and the file sink's own swallowed write errors
    surface through ``_LoudFileHandler.handleError``.

    `stage` is carried so the control plane's ingest can be INCURIOUS about everything
    else — a line it does not fully recognise is dropped rather than guessed at, the
    same discipline `_egress_row` already applies to the proxy's file.

    ``wire`` is the already-encoded bytes of the ``CallToolResult`` the agent is
    handed, without the `resultType` 2026-07-28 adds (encoded once by ``execute._run``
    and spliced verbatim into the reply),
    and ``duration`` the seconds the dial took, None where nothing was dialled. The
    line carries the bytes' length and ``sha256`` and the content file their body;
    all three keys are null without ``wire``, so a line always has them.

    ``resume_token`` names the ask a resumed call spent, and ``call_token`` the pin's
    answer to an allowed one; the control plane maps either to its card. Both keys are
    on every line, null when absent, so the ingest never has to tell "none" from a
    line written before the key existed. ``disposition``, one of ``DISPOSITIONS`` or
    None, is on every line the same way."""
    ts = round(time.time(), 3)
    digest = None if wire is None else hashlib.sha256(wire).hexdigest()
    entry = {"ts": ts, "stage": "tool-result",
             "status": status, "server": _field(server), "tool": _field(tool),
             "resume_token": _field(resume_token), "call_token": _field(call_token),
             "disposition": disposition, "client": _field(client),
             "reason": _field(reason),
             "bytes": None if wire is None else len(wire), "sha256": digest,
             "duration": None if duration is None else round(duration, 3)}
    line = json.dumps(entry)
    try:
        logger.info(line)
    except Exception as exc:  # noqa: BLE001 — see the docstring: never fail the call
        print(f"tool-gateway: OUTCOME AUDIT FAILED to write ({exc!r}) — the record "
              f"below is the only copy", flush=True)
    if wire is not None and _content_to_file:
        _keep(ts, server, tool, client, wire, digest)
    # After the file, and unconditionally: if the write above failed this is the
    # remaining copy, and if it succeeded this is the live feed. The hash and never
    # the body: it is what `make tool-content` looks a body up by.
    print(f"OUTCOME {status} {_printable(server)}__{_printable(tool)}"
          + (f" resume_token={_printable(resume_token)}" if resume_token else "")
          + (f" call_token={_printable(call_token)}" if call_token else "")
          + (f" result={_printable(disposition)}" if disposition else "")
          + (f" client={_printable(client)}" if client else "")
          + (f" sha256={digest}" if digest else "")
          + (f" :: {_printable(reason)}" if reason else ""), flush=True)
