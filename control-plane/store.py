# SPDX-License-Identifier: Apache-2.0
"""Control-plane storage — the SQLite store, and the writes every path shares.

This is the crown-jewel state: the policy rules that decide egress, the timed
leases that decide it for a while, the per-tool rules that decide the MCP
gateway's surface and the pins that answer its asks in advance, the per-repo rules,
leases and cards of the git surface, its push rules and push cards, the audit trail those decisions
are written to, the durable approvals rows that are the single source of truth for a hold's outcome,
the call tokens that carry a pin's card to its calls' outcomes, and the ingest
cursor. Everything else in this service reads
and writes through here.

Bottom of the dependency order: this module imports no other module of the
control plane, so the schema and its migration constraint (the NOTE below
``_init_db``) can be read without the HTTP surface around them.
"""
from __future__ import annotations

import os
import re
import secrets
import sqlite3
import time
from collections.abc import Callable

DB_PATH = os.environ.get("CONTROL_DB", "/var/lib/control-plane/control.db")
SEED_PATH = os.environ.get(
    "CONTROL_SEED", "/etc/control-plane/egress-allowlist.txt")

# Cap on any single audited string. These fields are agent-INFLUENCED (a host or URL
# the sandbox asked for), faithfully relayed even at a megabyte, so truncating keeps
# one request from bloating the store or the UI list. Both write paths apply it — the
# ingest (ingest.py) and ``_audit`` below — which is why it lives here.
DRAIN_MAX_FIELD = 2048

# What every rule that predates the client_class column is scoped to, and what a
# rules row falls back to if an INSERT ever omits the column.
#
# 'sandbox' because it is the truth about those rows: with one client population,
# every rule and seed entry was approved FOR THE AGENT. A wildcard would have granted
# the whole allowlist to mcp-net; anything else would have revoked policy a human
# decided.
#
# Held equal to a class name in ``policy.CLIENT_CLASSES_DEFAULT`` by a test, since
# this module must not import ``policy``.
LEGACY_CLIENT_CLASS = "sandbox"

# The schema this code expects. Every entry in ``_STEPS`` below adds exactly one,
# and a store records the version it is at (see ``_migrate``), so "what has already
# run here" is a number to compare rather than a schema to interrogate.
SCHEMA_VERSION = 21

# The integers sqlite3 can bind: SQLite's INTEGER is 64-bit signed, and binding a
# value outside it raises OverflowError, which a route would answer as a 500. A fact
# of SQLite rather than a tunable cap, so not an env var. task-registry/tasks.py holds
# the same fact as ID_MAX, and ``audit._CURSOR_IDS`` its own copy, since audit.py
# imports nothing; a test holds audit's copy equal to this one.
SQLITE_INTEGERS = range(-2**63, 2**63)


def _bindable(value: int) -> bool:
    """Whether ``value`` is an int that fits ``SQLITE_INTEGERS``. FastAPI hands a
    path id over as any int, and one that does not fit names no row, so a handler
    answers it as its unknown id before the query would raise. ``/authorize`` refuses
    a port that does not fit, since no row could record it.

    Compared against the ends, not with ``in``: for anything but an int, a range's
    ``in`` walks every member, which for this range does not finish."""
    return (type(value) is int
            and SQLITE_INTEGERS.start <= value < SQLITE_INTEGERS.stop)


def _connect() -> sqlite3.Connection:
    # Spelled out: the default is announced to become False, under which `_init_db`'s
    # switch to WAL and every explicit BEGIN IMMEDIATE here fail. NOTES.md, "Python's
    # `sqlite3` leaves DDL outside its implicit transaction". Why the wait is 5 s:
    # control-plane/DESIGN.md, "The store, and the URLs".
    conn = sqlite3.connect(DB_PATH, timeout=5.0, autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL)
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of ``table``, or an empty set if it does not exist. The empty
    case is what tells ``_detect_version`` "fresh store" from "old store"."""
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def _detect_version(conn: sqlite3.Connection) -> int:
    """The version of a store written BEFORE this code stamped one — the only case
    where the schema itself has to be interrogated.

    A one-time bridge, and it stays fixed-size: every store this code touches leaves
    with a stamp, so nothing beyond the two shapes below can ever arrive unstamped
    again. A new step extends ``_STEPS``, never this function.

    ``rules`` absent means no DDL has run at all — a fresh file. It is reported as
    CURRENT rather than 0 because ``_init_db``'s ``CREATE TABLE`` block writes today's
    schema directly; running the steps over it would be re-doing work the DDL already
    did."""
    rules = _columns(conn, "rules")
    if not rules:
        return SCHEMA_VERSION
    return 1 if "client_class" in rules else 0


def _step_1_client_class(conn: sqlite3.Connection) -> None:
    """v1 — policy becomes per-client-class: ``rules`` is scoped and constrained by
    (pattern, client_class), ``audit`` and ``approvals`` record the class a decision
    was made under.

    The rebuilt ``rules`` DDL here is the table as v1 shipped it, written out rather
    than shared with ``_RULES_DDL``. This step builds the new table under a temporary
    name and renames it into place, so a shared string would have had to be
    parameterized by table name, which is how ``rules_migrating`` would end up in a
    fresh store's schema. v11 rebuilds the table again from ``_RULES_DDL``, which is
    what makes a migrated store and a fresh one agree, and a test compares the two.

    ``audit`` and ``approvals`` take the column NULLABLE and with no default. Those
    are records, not constraints, and a row written before classes existed genuinely
    has no class — NULL says that, where backfilling a name would put a claim in the
    audit trail that nothing observed."""
    # A REBUILD rather than an ADD COLUMN, because uniqueness becomes (pattern,
    # client_class). Under the old UNIQUE(pattern), one class's rule would block
    # another's: the insert in ``api_approvals.resolve`` (then `INSERT OR IGNORE`) wrote
    # nothing and left the second client held forever. SQLite cannot drop a column-level
    # constraint in place, so this is the twelve-step procedure, minus the steps for
    # foreign keys, triggers and views (this schema has none).
    conn.execute("DROP TABLE IF EXISTS rules_migrating")
    conn.execute("""
        CREATE TABLE rules_migrating (
            id           INTEGER PRIMARY KEY,
            pattern      TEXT NOT NULL,
            action       TEXT NOT NULL,
            source       TEXT NOT NULL,
            created_at   REAL NOT NULL,
            client_class TEXT NOT NULL DEFAULT '%s',
            UNIQUE(pattern, client_class)
        )""" % LEGACY_CLIENT_CLASS)
    # `id` is carried over, not regenerated: the UI's revoke button keys on it, so
    # renumbering would aim a pending click at another rule.
    conn.execute(
        "INSERT INTO rules_migrating(id, pattern, action, source, "
        "created_at, client_class) SELECT id, pattern, action, source, "
        "created_at, ? FROM rules", (LEGACY_CLIENT_CLASS,))
    conn.execute("DROP TABLE rules")
    conn.execute("ALTER TABLE rules_migrating RENAME TO rules")
    print(f"control-plane: migrated the rules table to per-client-class policy; "
          f"existing rules are scoped to {LEGACY_CLIENT_CLASS!r}", flush=True)
    for table in ("audit", "approvals"):
        cols = _columns(conn, table)
        if cols and "client_class" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN client_class TEXT")
            print(f"control-plane: added client_class to {table} (existing rows "
                  f"keep NULL — they predate client classes)", flush=True)


# The TIMED GRANTS: an `allow_lease` decision, which allows one host for one client
# class until it expires. A third grant duration between `*_once` (this request) and
# `*_persist` (standing policy) — see control-plane/DESIGN.md, "A lease is the third
# grant duration".
#
# ONE definition, shared by the v2 step, the v9 and v16 rebuilds and the fresh-store
# DDL, so a migrated store and a fresh one cannot diverge. v9 and v16 copy rows into
# whatever this says, so a column added later needs a default, and its step must skip
# a table that already has it.
_LEASES_DDL = """
    CREATE TABLE IF NOT EXISTS leases (
        -- Never reused: a revoke from an open page names a lease by it.
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        -- ONE exact host, in `policy._normalize_host` form, matched by EQUALITY.
        -- Deliberately not a `pattern`: the breadth ladder on `rules` exists because
        -- a standing rule needs an operator choice about how wide it is, and a lease
        -- answers that question by expiring instead. So there is no leading-dot
        -- wildcard here and `policy._match` is not used on this column.
        host         TEXT NOT NULL,
        -- WHICH client population this grant covers, exactly as on `rules` and for
        -- the same reason. NOT NULL with no default: `api_approvals.resolve` refuses to
        -- lease for an unclassified client, so a row with no class cannot be written,
        -- and the constraint says so rather than leaving a fallback nobody meant.
        client_class TEXT NOT NULL,
        -- The card this was granted from. Provenance a rule has no equivalent of, and
        -- it is what makes the trail joinable end to end: the approvals row says what
        -- was asked and who answered, this says what the answer granted, and the audit
        -- rows say what rode it.
        approval_id  TEXT NOT NULL,
        created_at   REAL NOT NULL,
        -- A number and nothing else, as `tool_pins.expires_at` is and for its reason:
        -- SQLite orders text above every number, so a text deadline would be live
        -- forever in `policy._live_lease`.
        expires_at   REAL NOT NULL CHECK (typeof(expires_at) = 'real'),
        granted_by   TEXT NOT NULL   -- provenance of the resolver (provenance._actor)
        -- NO UNIQUE constraint, and that is a consequence rather than an omission. A
        -- second lease for a host already covered by a live one is UNREACHABLE: the
        -- live lease would have decided the request in `policy._decide`, so no card
        -- would have been raised to grant from. Every row that can be written is
        -- therefore a genuinely new grant, and a constraint would only force a choice
        -- between ignoring and extending that nothing can ever make.
    )"""


def _step_2_leases(conn: sqlite3.Connection) -> None:
    """v2 — timed grants get their own table (``_LEASES_DDL``).

    The cheapest shape a step can have: a new table, created empty, so nothing
    existing is read or rewritten.

    A separate table rather than an ``expires_at`` column on ``rules``, because the
    rows are a different KIND (control-plane/DESIGN.md, "A lease is the third grant
    duration"). Every reader of ``rules`` reads standing policy, and a nullable expiry
    would make each of them — the rules view, ``api_approvals.resolve``'s conflict
    check, ``api_egress.revoke_rule``, the edit path, ``policy._decide`` — learn
    "except the expired ones"."""
    conn.execute(_LEASES_DDL)


def _step_3_tool_correlation(conn: sqlite3.Connection) -> None:
    """v3 — tool decisions become joinable: ``audit`` gains ``server``, ``tool`` and
    ``approval_id`` (the DDL in ``_init_db`` carries the reasoning).

    Three ``ALTER TABLE ADD COLUMN``s and nothing else.

    Existing rows keep NULL and are NOT backfilled. Some values could be parsed out of
    ``reason`` prose, but a column filled by re-reading old sentences would put a
    claim in the audit trail that nothing observed."""
    added = [column for column in ("server", "tool", "approval_id")
             if column not in _columns(conn, "audit")]
    for column in added:
        conn.execute(f"ALTER TABLE audit ADD COLUMN {column} TEXT")
    if added:
        print(f"control-plane: added {', '.join(added)} to audit (existing rows keep "
              f"NULL — they predate tool correlation)", flush=True)


def _step_4_tool_status(conn: sqlite3.Connection) -> None:
    """v4 — ``audit.status``, for how a tool call ended (the DDL carries the reasoning).

    Its own step, added with its writer (the gateway's outcome stream) rather than
    with v3's columns: a column no writer fills documents an intention, not a
    record."""
    if "status" not in _columns(conn, "audit"):
        conn.execute("ALTER TABLE audit ADD COLUMN status TEXT")
        print("control-plane: added status to audit (existing rows keep NULL — they "
              "predate the gateway's outcome stream)", flush=True)


def _step_5_decision_to_kind(conn: sqlite3.Connection) -> None:
    """v5 — ``audit.decision`` becomes ``audit.kind`` (the DDL carries the reasoning).

    A RENAME, not a new column and a copy. `ALTER TABLE ... RENAME COLUMN` has been in
    SQLite since 3.25 and keeps the data in place, so there is no window where the two
    disagree and nothing to backfill — which matters more here than usual, since the
    table being migrated is the audit trail itself and a copy that half-ran would leave
    rows whose kind was invented by a migration rather than recorded by a writer.

    Guarded on the column still being there so a store already migrated is left alone:
    the version stamp should make that unreachable, but a rename that runs twice raises
    rather than no-ops, and this table is the one worth being paranoid about."""
    columns = _columns(conn, "audit")
    if "decision" in columns and "kind" not in columns:
        conn.execute("ALTER TABLE audit RENAME COLUMN decision TO kind")
        print("control-plane: renamed audit.decision to audit.kind (several of its "
              "values were never decisions)", flush=True)


def _step_6_persisted_pattern(conn: sqlite3.Connection) -> None:
    """v6 — ``approvals.pattern``, the rule a `persist` decision wrote (the DDL
    carries the reasoning). One nullable ``ALTER TABLE ADD COLUMN``, the cheapest
    step shape. Existing rows keep NULL: the pattern an old click stored is
    recoverable from ``rules`` only by guessing, and a guess is not a record."""
    if "pattern" not in _columns(conn, "approvals"):
        conn.execute("ALTER TABLE approvals ADD COLUMN pattern TEXT")
        print("control-plane: added pattern to approvals (existing rows keep NULL — "
              "they predate the column)", flush=True)


def _step_7_audit_actor(conn: sqlite3.Connection) -> None:
    """v7 — ``audit.actor``, who performed the recorded act (the DDL carries the
    reasoning). Existing rows keep NULL and are NOT backfilled from the "by …" in
    their ``reason``, for the reason v3 gives."""
    if "actor" not in _columns(conn, "audit"):
        conn.execute("ALTER TABLE audit ADD COLUMN actor TEXT")
        print("control-plane: added actor to audit (existing rows keep NULL — they "
              "predate the column)", flush=True)


# PINNED ALLOWS: an `ask` answered in advance, for the calls whose arguments carry
# these exact values (DESIGN.md, "A pinned allow is an ask answered in advance").
#
# ONE definition, shared by the v8 step, the v16 rebuild and the fresh-store DDL, as
# `_LEASES_DDL` is.
_TOOL_PINS_DDL = """
    CREATE TABLE IF NOT EXISTS tool_pins (
        -- Never reused: the audit and a revoke name a pin by it.
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        server      TEXT NOT NULL,
        tool        TEXT NOT NULL,
        -- The pinned fields and their values, as ONE canonical JSON object
        -- (policy._canonical_pins), so that equal pins are equal strings and the
        -- UNIQUE below means what it says.
        pins_json   TEXT NOT NULL,
        -- The card this was pinned from, as on `leases`.
        approval_id TEXT NOT NULL,
        created_at  REAL NOT NULL,
        granted_by  TEXT NOT NULL,   -- provenance of the resolver (provenance._actor)
        -- NULL for a permanent pin (`allow_pinned`), the deadline for a timed one
        -- (`allow_pinned_lease`). Nothing else can be stored, a hand edit included:
        -- SQLite orders text above every number, so a text deadline would read as
        -- live in every query here.
        expires_at  REAL CHECK (expires_at IS NULL OR typeof(expires_at) = 'real'),
        -- The digest of the tool's arguments the card was raised under
        -- (`tool_approvals.schema_digest`). The pin answers only a call made under
        -- the same one, and NULL answers nothing (policy._answering_pin).
        schema_digest TEXT,
        -- WHICH sandbox a timed pin answers: the id its card recorded
        -- (`tool_approvals.sandbox`). '' on a permanent pin, which answers every
        -- sandbox, and only there: the CHECK pairs it with `expires_at`. '' rather
        -- than NULL, because SQLite counts NULLs as distinct under the UNIQUE, so
        -- two equal permanent pins would both insert.
        sandbox     TEXT NOT NULL DEFAULT '',
        CHECK ((expires_at IS NULL) = (sandbox = '')),
        -- One permanent row per pin set, and one timed row per sandbox beside it.
        UNIQUE(server, tool, pins_json, sandbox)
    )"""


def _step_8_timed_pins(conn: sqlite3.Connection) -> None:
    """v8 — ``tool_pins`` is dropped and created again (``_TOOL_PINS_DDL``), with
    ``expires_at`` and AUTOINCREMENT ids. Without AUTOINCREMENT the expiry sweep hands
    a swept pin's id to the next pin, while an audit row or an open page still names
    the old one. The sequence starts past the dropped ids, for the same reason.

    Dropped, not rebuilt: SQLite cannot add AUTOINCREMENT by ALTER, and a pin is the
    one policy row a migration may discard (control-plane/DESIGN.md, "A timed pin is a
    column"). Each dropped pin is audited in this transaction, since ``_audit`` would
    wait on the write lock it holds.

    The table may be ABSENT: ``tool_pins`` came in with no step of its own, so a store
    stamped v7 before it existed reaches here without one."""
    if not _columns(conn, "tool_pins"):
        return
    now = time.time()
    dropped = conn.execute(
        "SELECT id, server, tool, approval_id FROM tool_pins").fetchall()
    last_id = max((pin["id"] for pin in dropped), default=None)
    for pin in dropped:
        conn.execute(
            "INSERT INTO audit(ts, kind, stage, server, tool, approval_id, reason) "
            "VALUES (?, 'revoke', 'tool-policy', ?, ?, ?, ?)",
            (now, pin["server"], pin["tool"], pin["approval_id"],
             f"pin {pin['id']} dropped by schema v8, which recreates the pins table; "
             f"{pin['tool']} on {pin['server']} raises a card again until it is "
             f"pinned anew"))
    conn.execute("DROP TABLE tool_pins")
    conn.execute(_TOOL_PINS_DDL)
    if last_id is not None:
        conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('tool_pins', ?)",
                     (last_id,))
    print(f"control-plane: dropped tool_pins ({len(dropped)} pin(s), each audited as "
          f"revoked) — recreated with expiry and ids that are never reused", flush=True)


def _step_9_lease_ids(conn: sqlite3.Connection) -> None:
    """v9 — ``leases`` is rebuilt from ``_LEASES_DDL`` with AUTOINCREMENT ids, for
    v8's reason: the grant path sweeps expired leases and a revoke deletes one, so
    without it the next lease can take the highest freed id while an open page still
    offers to revoke the old one.

    Copied, not dropped as v8 dropped the pins: the columns are unchanged, so every row
    keeps its id and nothing is narrowed. Copying the ids sets the sequence too, so
    numbering continues past them.

    The OLD table is renamed aside, where v1 builds the new one under a temporary name,
    so that the new one comes from the shared string. Safe because nothing refers to
    ``leases``: no foreign key, trigger or view follows the rename.

    The table may be ABSENT, though only on a damaged store: a fresh one stopped after
    its stamp but before its DDL, or a partial restore. The DDL after ``_migrate``
    creates it then, where a rename here would refuse to boot."""
    if not _columns(conn, "leases"):
        return
    conn.execute("ALTER TABLE leases RENAME TO leases_v8")
    conn.execute(_LEASES_DDL)
    copied = conn.execute(
        "INSERT INTO leases(id, host, client_class, approval_id, created_at, "
        "expires_at, granted_by) SELECT id, host, client_class, approval_id, "
        "created_at, expires_at, granted_by FROM leases_v8").rowcount
    conn.execute("DROP TABLE leases_v8")
    print(f"control-plane: rebuilt leases ({copied} row(s) copied) with ids that are "
          f"never reused", flush=True)


def _step_10_server_endpoint(conn: sqlite3.Connection) -> None:
    """v10 — ``mcp_servers.port`` and ``.path``, where the gateway dials each server,
    replacing the gateway's one GATEWAY_MCP_PORT and GATEWAY_MCP_PATH. Existing rows
    take that pair's defaults, which is where every one of them was being dialled.

    The table may be ABSENT: it came in with no step of its own, and the DDL after
    ``_migrate`` creates it with both columns."""
    cols = _columns(conn, "mcp_servers")
    if not cols:
        return
    if "port" not in cols:
        conn.execute("ALTER TABLE mcp_servers ADD COLUMN "
                     "port INTEGER NOT NULL DEFAULT 8082")
    if "path" not in cols:
        conn.execute("ALTER TABLE mcp_servers ADD COLUMN "
                     "path TEXT NOT NULL DEFAULT '/mcp'")
    print("control-plane: added port and path to mcp_servers (existing servers keep "
          "8082 and /mcp, where they were dialled)", flush=True)


# STANDING EGRESS POLICY. ONE definition, shared by the v11 rebuild and the fresh-store
# DDL, as ``_LEASES_DDL`` is, and with its rule: v11 copies rows into whatever this
# says, so a column added later needs a default, and its step must skip a table that
# already has it.
_RULES_DDL = """
    CREATE TABLE IF NOT EXISTS rules (
        -- Never reused: an edit or a revoke from an open page names a rule by it.
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        pattern    TEXT NOT NULL,          -- host or .suffix (see _match)
        action     TEXT NOT NULL,          -- 'allow' | 'block'
        source     TEXT NOT NULL,          -- 'seed' | 'operator'
        created_at REAL NOT NULL,
        -- WHICH client population this rule decides for (policy._client_class).
        -- A rule is scoped, so the same pattern can be allowed for one class
        -- and unknown to another — which is the point, and why uniqueness is
        -- the PAIR. The default is the class v1 gave every rule that
        -- predates the column.
        client_class TEXT NOT NULL DEFAULT '%s',
        UNIQUE(pattern, client_class)
    )""" % LEGACY_CLIENT_CLASS

# The OTHER policy table, for the MCP gateway's surface. It is a separate table rather
# than a scope on `rules` because the rows are a different kind, not a differently
# keyed one — the reasoning is in control-plane/DESIGN.md, "Tool policy gets its own
# table". `action` is the only column the two share. Shared as ``_RULES_DDL`` is, under
# the same rule for a column added later.
_TOOL_RULES_DDL = """
    CREATE TABLE IF NOT EXISTS tool_rules (
        -- Never reused, as on `rules`.
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        -- The server the gateway DIALLED, by name. Not an address and not a
        -- client_class: those name a network and are derived from a peer
        -- address, which is the OTHER of the two identities (DESIGN.md,
        -- "Per-server identity has two different answers"). Nothing here is
        -- derived — the gateway knows the name because it used it.
        server     TEXT NOT NULL,
        -- One exact tool name. There is no wildcard and no breadth ladder:
        -- `policy._match`'s leading dot describes a host namespace, and a
        -- tool name has no hierarchy to widen along.
        tool       TEXT NOT NULL,
        action     TEXT NOT NULL,          -- 'allow' | 'deny' | 'ask'
        -- 'operator' is the only value today, and the column is here anyway:
        -- provenance on a policy row is what the rules view labels, and a
        -- COLUMN is the expensive kind to add to a long-lived store (the NOTE
        -- below `_init_db`) where this whole table was free.
        source     TEXT NOT NULL,
        created_at REAL NOT NULL,
        -- 1 to make the call before its card is raised and show its held
        -- result there (api_tool._runs_first), read only under 'ask' and only
        -- for a tool its server flags readOnlyHint; 0 otherwise. Read as
        -- exactly 1, so any other value a hand edit leaves runs nothing first.
        run_first  INTEGER NOT NULL DEFAULT 0,
        -- Uniqueness is the PAIR, because tool names are not namespaced
        -- across servers: two servers can each expose an `issue_read`, and
        -- the server half is what stops one server's policy deciding for
        -- the other's identically named tool.
        UNIQUE(server, tool)
    )"""


def _step_11_rule_ids(conn: sqlite3.Connection) -> None:
    """v11 — ``rules`` and ``tool_rules`` are rebuilt from ``_RULES_DDL`` and
    ``_TOOL_RULES_DDL`` with AUTOINCREMENT ids, for v9's reason with a worse outcome.
    The UI edits a rule by id, so once the highest-id rule was revoked the next rule
    created took its id, and an edit from a page still showing the old rule landed on
    the new one. An `allow` meant for one tool then allowed another.

    Copied as v9 copies, keeping every id, since both tables are standing policy.

    ``tool_rules`` may be ABSENT: it came in with no step of its own, so a store
    stamped before it existed reaches here without one. ``rules`` is absent only on a
    damaged store, as v9 says of ``leases``. Either way the DDL after ``_migrate``
    creates the table."""
    for table, ddl, columns in (
            ("rules", _RULES_DDL,
             "id, pattern, action, source, created_at, client_class"),
            ("tool_rules", _TOOL_RULES_DDL,
             "id, server, tool, action, source, created_at")):
        if not _columns(conn, table):
            continue
        conn.execute(f"ALTER TABLE {table} RENAME TO {table}_v10")
        conn.execute(ddl)
        copied = conn.execute(            # every name is a literal from the tuple above
            f"INSERT INTO {table}({columns}) SELECT {columns} FROM {table}_v10"  # noqa: S608
        ).rowcount
        conn.execute(f"DROP TABLE {table}_v10")
        print(f"control-plane: rebuilt {table} ({copied} row(s) copied) with ids "
              f"that are never reused", flush=True)


def _step_12_schema_digest(conn: sqlite3.Connection) -> None:
    """v12 — ``tool_pins`` and ``tool_approvals`` gain ``schema_digest``, and every
    existing pin is dropped, each audited, as v8 dropped them.

    A pin from before the column was made under no recorded arguments, and nothing can
    bind it now: the digest of the first call to meet it may already be the widened
    schema. Dropping it only sends its calls back to a card, where the operator pins
    again (control-plane/DESIGN.md, "A timed pin is a column"). Deleted, not dropped
    with its table, so the AUTOINCREMENT sequence keeps counting past the ids.

    An asks row keeps NULL, which no pin can be made from.

    Either table may be ABSENT (a store stamped before it existed), and a table may
    already HAVE the column: v8 recreates ``tool_pins`` from ``_TOOL_PINS_DDL``, so a
    store below v8 arrives here with the column and no pin made without it."""
    pins = _columns(conn, "tool_pins")
    if pins and "schema_digest" not in pins:
        now = time.time()
        dropped = conn.execute(
            "SELECT id, server, tool, approval_id FROM tool_pins").fetchall()
        for pin in dropped:
            conn.execute(
                "INSERT INTO audit(ts, kind, stage, server, tool, approval_id, reason) "
                "VALUES (?, 'revoke', 'tool-policy', ?, ?, ?, ?)",
                (now, pin["server"], pin["tool"], pin["approval_id"],
                 f"pin {pin['id']} dropped by schema v12, which binds a pin to the "
                 f"tool's arguments it was made under and has no record of this one's; "
                 f"{pin['tool']} on {pin['server']} raises a card again until it is "
                 f"pinned anew"))
        conn.execute("DELETE FROM tool_pins")
        conn.execute("ALTER TABLE tool_pins ADD COLUMN schema_digest TEXT")
        print(f"control-plane: dropped {len(dropped)} pin(s), each audited as revoked, "
              f"and bound tool_pins to the tool's arguments", flush=True)
    asks = _columns(conn, "tool_approvals")
    if asks and "schema_digest" not in asks:
        conn.execute("ALTER TABLE tool_approvals ADD COLUMN schema_digest TEXT")
        print("control-plane: added schema_digest to tool_approvals (existing asks "
              "keep NULL, and no pin can be made from one)", flush=True)


# The tool surface's approvals, which split from `approvals` for the reason the rules
# did: the rows are egress-shaped there — host, port, proto, method, url — against a
# server, a tool and a payload here (control-plane/DESIGN.md, "``approvals`` splits
# the same way"). What does NOT split is the operator's pending queue; these rows,
# those, the repo cards (`_REPO_APPROVALS_DDL`) and the push cards
# (`_PUSH_APPROVALS_DDL`) are builders behind one list.
#
# ONE definition, shared by the v16 rebuild and the fresh-store DDL, as `_LEASES_DDL`
# is and with its rule for a column added later.
_TOOL_APPROVALS_DDL = """
    CREATE TABLE IF NOT EXISTS tool_approvals (
        id          TEXT PRIMARY KEY,
        ts          REAL NOT NULL,
        server      TEXT NOT NULL,
        tool        TEXT NOT NULL,
        -- The complete arguments, in the ONE canonical form that is also what
        -- `args_digest` covers and what the human is shown
        -- (holds._canonical_args). Nothing is dropped, summarized or
        -- truncated: this is what someone reads to decide, so a payload
        -- trimmed on the way in would hide exactly the part worth hiding. An
        -- oversized one is refused instead (holds.TOOL_ARGS_MAX).
        args_json   TEXT NOT NULL,
        -- What the grant is BOUND to, and the key an identical retry joins on.
        -- Over the canonical form of the arguments, so a payload that differs
        -- only in key order is the same ask, while one that differs in any
        -- VALUE is a different ask and cannot ride this approval.
        args_digest TEXT NOT NULL,
        client      TEXT,
        -- preparing | pending | allowed | denied | expired | withdrawn. A
        -- `preparing` ask is one whose call runs first: it waits for the
        -- gateway's report of the held result, and only that makes it pending.
        status      TEXT NOT NULL,
        -- Durable, where the egress deadline lives only in
        -- `holds._PENDING_DEADLINE`. Nothing blocks on a tool ask, so expiry is
        -- decided by reading this column (`holds._expire_tool_asks`), and a
        -- restart cannot resurrect an ask as pending forever. A number and nothing
        -- else, for the reason `leases.expires_at` is: a text deadline would never
        -- fall due.
        deadline    REAL NOT NULL CHECK (typeof(deadline) = 'real'),
        -- A deadline too, for an approved ask nobody has claimed: its grant lapses
        -- `holds.TOOL_GRANT_TIMEOUT` after this. A number or NULL, for the reason
        -- `deadline` is: a text value would leave the grant claimable forever.
        resolved_at REAL CHECK (resolved_at IS NULL OR typeof(resolved_at) = 'real'),
        resolved_by TEXT,            -- provenance of the resolver (provenance._actor)
        -- Set when the gateway EXECUTES this ask, which happens on resumption
        -- rather than at the human's click. It is what makes an approval
        -- single-use: the claim is a conditional UPDATE, so two resumptions
        -- of one approved ask cannot both run the side effect.
        claimed_at  REAL,
        -- The digest of the tool's arguments the gateway served when the call
        -- was made (discovery.schema_digest), or NULL when it had none. A pin
        -- made from this card is bound to it, and an identical retry joins
        -- only under the same one.
        schema_digest TEXT,
        -- The AGENT's handle on this ask: what the pending result carries and
        -- what claim and withdraw take. Independent of `id`, which is the
        -- operator's and never leaves the control plane. NULL on a row no
        -- token was issued for (one closed before v13).
        resume_token  TEXT,
        -- The id the calling sandbox sent (claude-sandbox/tier-setup.sh mints
        -- it per boot), or NULL when it sent none in the shape. Part of the
        -- join key; an operator view shows only its first 8 characters
        -- (policy.SANDBOX_PREFIX). DESIGN.md, "A card names its sandbox by an
        -- id the sandbox mints".
        sandbox       TEXT,
        -- When a claim of this ask, approved and unclaimed, was refused because
        -- policy now denies its call (api_tool._refused_by_policy), so its agent
        -- was told it will not run; NULL if none was. The first such refusal only.
        -- Not the audit's `deny` rows, which `_own_ask` writes too, for claims
        -- that leave the ask claimable. Read by the operator's card
        -- (holds._list_granted).
        refused_at    REAL,
        -- For an ask whose call ran first (api_tool.tool_result): what the
        -- gateway reported of the result it holds. `result_view` is a cut of
        -- its text for the card, server-authored, and is cleared by every
        -- write that closes the ask; `result_view_cut` is 1 when it does not show the
        -- whole result. `result_bytes` and `result_sha256` are the size and hash
        -- of the result as the agent would receive it, and stay: a release is
        -- checked against the hash. NULL on every other ask.
        result_view     TEXT,
        result_view_cut INTEGER,
        result_bytes    INTEGER,
        result_sha256   TEXT
    )"""

# UNIQUE, because a token is a lookup key: two rows under one would let a claim land
# on an ask its agent never raised. SQLite counts NULLs as distinct, so the rows no
# token was issued for do not collide. An index rather than a column constraint, since
# ADD COLUMN cannot add one, so a fresh store and a migrated one get the same thing.
_TOOL_APPROVALS_RESUME_INDEX = (
    "CREATE UNIQUE INDEX IF NOT EXISTS tool_approvals_resume_token "
    "ON tool_approvals(resume_token)")

# Every index on `tool_approvals`, created by the fresh-store DDL and again by the v16
# rebuild, whose aside table takes the old ones with it.
_TOOL_APPROVALS_INDEXES = (
    "CREATE INDEX IF NOT EXISTS tool_approvals_status ON tool_approvals(status)",
    # ``holds._list_withdrawn`` reads the newest withdrawals once per listener per
    # second, and this table is never pruned: without the index that is a scan and a
    # sort of every withdrawn row, growing with each one.
    "CREATE INDEX IF NOT EXISTS tool_approvals_status_resolved "
    "ON tool_approvals(status, resolved_at)",
    _TOOL_APPROVALS_RESUME_INDEX,
)


def _new_resume_token() -> str:
    """A fresh resume token: 32 random hex characters, the shape the gateway checks.

    Stored PLAIN, not hashed, unlike the task registry's claim tokens: an agent that
    joins a pending ask must be handed the same token again, which a hash cannot give
    back. Hashing would also buy little, since redeeming one needs the gateway's
    network and the raising client's address, and a store reader already holds the
    ids the token stands in for."""
    return secrets.token_hex(16)


def _step_13_resume_token(conn: sqlite3.Connection) -> None:
    """v13 — ``tool_approvals`` gains ``resume_token``, the agent's handle on an ask,
    so the row's ``id`` stops leaving the control plane.

    A row still PENDING gets a fresh token, so an identical retry joins its card and
    leaves with a handle that works. Every other row keeps NULL: no token was ever
    issued for it, and the handle its agent holds is the id, which claim and withdraw
    no longer accept. So an ask approved and not yet claimed lapses at its grant
    window, and a pre-upgrade handle is answered as unknown (the operator chose to
    fail closed here rather than keep the id redeemable until those windows close).
    An ask pending at the upgrade keeps an id its agent already holds until it
    closes, since that id was handed out before this step ran: the id is blind only
    for asks raised after it.

    The table may be ABSENT, on a store stamped before it existed; ``_init_db``
    creates it with the column."""
    asks = _columns(conn, "tool_approvals")
    if not asks or "resume_token" in asks:
        return
    conn.execute("ALTER TABLE tool_approvals ADD COLUMN resume_token TEXT")
    pending = [r["id"] for r in conn.execute(
        "SELECT id FROM tool_approvals WHERE status='pending'")]
    for approval_id in pending:
        conn.execute("UPDATE tool_approvals SET resume_token=? WHERE id=?",
                     (_new_resume_token(), approval_id))
    conn.execute(_TOOL_APPROVALS_RESUME_INDEX)
    print(f"control-plane: added resume_token to tool_approvals ({len(pending)} "
          f"pending ask(s) given one; every other ask keeps NULL, and a handle from "
          f"before the upgrade is answered as unknown)", flush=True)


def _step_14_result_facts(conn: sqlite3.Connection) -> None:
    """v14 — ``audit`` gains ``result_bytes``, ``result_sha256`` and ``duration``, what
    a tool call returned as the gateway measured it (the DDL carries the reasoning).
    Existing rows keep NULL: nothing measured them."""
    added = [(column, kind) for column, kind in (("result_bytes", "INTEGER"),
                                                 ("result_sha256", "TEXT"),
                                                 ("duration", "REAL"))
             if column not in _columns(conn, "audit")]
    for column, kind in added:
        conn.execute(f"ALTER TABLE audit ADD COLUMN {column} {kind}")
    if added:
        print(f"control-plane: added {', '.join(c for c, _ in added)} to audit "
              f"(existing rows keep NULL — they predate the gateway measuring results)",
              flush=True)


def _step_15_ask_sandbox(conn: sqlite3.Connection) -> None:
    """v15 — ``tool_approvals`` gains ``sandbox``, the id the calling sandbox sent.
    Existing asks keep NULL: none was sent before the gateway relayed one.

    The table may be ABSENT, on a store stamped before it existed; ``_init_db``
    creates it with the column."""
    asks = _columns(conn, "tool_approvals")
    if not asks or "sandbox" in asks:
        return
    conn.execute("ALTER TABLE tool_approvals ADD COLUMN sandbox TEXT")
    print("control-plane: added sandbox to tool_approvals (existing asks keep NULL — "
          "they were raised before the gateway relayed one)", flush=True)


def _carry_sequence(conn: sqlite3.Connection, table: str, aside: str) -> None:
    """Continue ``table``'s AUTOINCREMENT numbering past every id its ``aside`` copy
    used, before the aside is dropped and takes its ``sqlite_sequence`` row with it.

    Copying rows with their ids sets the new table's row only to the largest id
    copied. The old sequence may be past that (the highest row was revoked or
    swept), and a rebuild may copy fewer rows than it read, so the row is raised to
    the larger of the two. The copy made one row unless it copied nothing, and then
    one is inserted: one row per table, never two."""
    old = conn.execute("SELECT seq FROM sqlite_sequence WHERE name=?",
                       (aside,)).fetchone()
    top = max(old[0] if old is not None else 0,
              conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {aside}"  # noqa: S608
                           ).fetchone()[0])                # a literal of the caller's
    if not top:
        return
    if not conn.execute("UPDATE sqlite_sequence SET seq=? WHERE name=?",
                        (top, table)).rowcount:
        conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)",
                     (table, top))


def _deadline_or_zero(column: str) -> str:
    """``column`` as copied by v16 into a table that refuses a text deadline: as it is
    when it is a number or NULL, else 0.0, which is long past. Not CAST, which reads a
    numeric prefix, so '9999999999abc' would become a live deadline."""
    return (f"CASE WHEN {column} IS NULL OR typeof({column}) = 'real' THEN {column} "
            f"ELSE 0.0 END")


def _step_16_scoped_pins(conn: sqlite3.Connection) -> None:
    """v16 — a timed pin answers only the sandbox whose card it was made from:
    ``tool_pins`` gains ``sandbox`` and its UNIQUE widens to include it, so the table
    is rebuilt. ``leases`` and ``tool_approvals`` are rebuilt too, for task 182's
    ``typeof = 'real'`` CHECK on their deadlines. 182 asked for "the next migration";
    that was v15, which stayed a plain ALTER so the change that first carried the
    sandbox id had no rebuild in it, so the CHECKs land here instead. 182 named
    ``leases.expires_at`` and ``tool_approvals.deadline``; ``tool_approvals.resolved_at``
    is a third, since an approved ask's grant lapses from it, and it takes the CHECK
    with NULL still allowed. A text deadline is copied as 0.0 (``_deadline_or_zero``):
    a lease lapses, an ask falls due, a grant lapses.

    Each rebuild has v9's rename-aside shape, so the new table comes from the shared
    DDL, and ``_carry_sequence`` keeps an AUTOINCREMENT id from coming back.
    ``tool_pins`` goes first, so its copy reads each pin's card in ``tool_approvals``
    before that is renamed aside. The ``tool_approvals`` indexes leave with its aside
    table and are made again after it is dropped.

    A pin is copied with its id, ``pins_json`` and ``schema_digest``:

    - a permanent pin with ``sandbox`` '', still answering every sandbox;
    - a live timed pin scoped to the sandbox its card recorded. One whose card
      recorded none, or is not in the store, answers nobody now: it is dropped with a
      `revoke` audit row in this transaction, as v8 and v12 drop pins;
    - a lapsed timed pin is dropped unaudited, as the sweep would have dropped it.

    Any of the three tables may be ABSENT, on a store stamped before it existed or a
    damaged one, and the DDL after ``_migrate`` creates it. ``tool_pins`` may already
    have ``sandbox``: a store below v8 reaches here with the table v8 just made from
    ``_TOOL_PINS_DDL``, empty, and it is left alone. A ``leases`` that v9 has just
    rebuilt with the CHECK is rebuilt again, which changes nothing."""
    now = time.time()
    pins = _columns(conn, "tool_pins")
    if pins and "sandbox" not in pins:
        cards = bool(_columns(conn, "tool_approvals"))
        conn.execute("ALTER TABLE tool_pins RENAME TO tool_pins_v15")
        conn.execute(_TOOL_PINS_DDL)
        copied = dropped = 0
        for pin in conn.execute(
                "SELECT id, server, tool, pins_json, approval_id, created_at, "
                "granted_by, expires_at, schema_digest FROM tool_pins_v15 "
                "ORDER BY id").fetchall():
            if pin["expires_at"] is None:
                sandbox = ""
            elif pin["expires_at"] <= now:
                continue
            else:
                card = (conn.execute("SELECT sandbox FROM tool_approvals WHERE id=?",
                                     (pin["approval_id"],)).fetchone()
                        if cards else None)
                sandbox = card["sandbox"] if card is not None else None
                if not sandbox:
                    conn.execute(
                        "INSERT INTO audit(ts, kind, stage, server, tool, approval_id, "
                        "reason) VALUES (?, 'revoke', 'tool-policy', ?, ?, ?, ?)",
                        (now, pin["server"], pin["tool"], pin["approval_id"],
                         f"pin {pin['id']} dropped by schema v16, which scopes a timed "
                         f"pin to the sandbox its card came from, and its card recorded "
                         f"none; {pin['tool']} on {pin['server']} raises a card again "
                         f"until it is pinned anew"))
                    dropped += 1
                    continue
            conn.execute(
                "INSERT INTO tool_pins(id, server, tool, pins_json, approval_id, "
                "created_at, granted_by, expires_at, schema_digest, sandbox) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (*tuple(pin), sandbox))
            copied += 1
        _carry_sequence(conn, "tool_pins", "tool_pins_v15")
        conn.execute("DROP TABLE tool_pins_v15")
        print(f"control-plane: rebuilt tool_pins scoped by sandbox ({copied} pin(s) "
              f"copied, {dropped} timed pin(s) with no sandbox dropped, each audited "
              f"as revoked)", flush=True)
    if _columns(conn, "tool_approvals"):
        columns = ("id, ts, server, tool, args_json, args_digest, client, status, "
                   "deadline, resolved_at, resolved_by, claimed_at, schema_digest, "
                   "resume_token, sandbox")
        conn.execute("ALTER TABLE tool_approvals RENAME TO tool_approvals_v15")
        conn.execute(_TOOL_APPROVALS_DDL)
        conn.execute(
            f"INSERT INTO tool_approvals({columns}) "  # noqa: S608 (literals here)
            f"SELECT id, ts, server, tool, args_json, args_digest, client, status, "
            f"{_deadline_or_zero('deadline')}, {_deadline_or_zero('resolved_at')}, "
            f"resolved_by, claimed_at, "
            f"schema_digest, resume_token, sandbox FROM tool_approvals_v15")
        conn.execute("DROP TABLE tool_approvals_v15")
        for index in _TOOL_APPROVALS_INDEXES:
            conn.execute(index)
        print("control-plane: rebuilt tool_approvals, refusing a deadline that is "
              "not a number", flush=True)
    if _columns(conn, "leases"):
        columns = "id, host, client_class, approval_id, created_at, expires_at, granted_by"
        conn.execute("ALTER TABLE leases RENAME TO leases_v15")
        conn.execute(_LEASES_DDL)
        conn.execute(
            f"INSERT INTO leases({columns}) "  # noqa: S608 (literals here)
            f"SELECT id, host, client_class, approval_id, created_at, "
            f"{_deadline_or_zero('expires_at')}, granted_by FROM leases_v15")
        _carry_sequence(conn, "leases", "leases_v15")
        conn.execute("DROP TABLE leases_v15")
        print("control-plane: rebuilt leases, refusing a deadline that is not a "
              "number", flush=True)


# The handle that carries a pin's card from ``/tool/authorize`` to the call's outcome
# line. A call a pin answered raises no ask and so has no resume token; without this its
# outcome row could name no card. Rows are spent by ingest (``ingest._settle_tool_row``)
# and pruned by `make audit-prune` when an outcome never came to spend them.
_TOOL_CALL_TOKENS_DDL = """
    CREATE TABLE IF NOT EXISTS tool_call_tokens (
        -- What the gateway is handed with the allow and writes on the outcome line:
        -- random, like a resume token, so it carries no id and names exactly one call.
        token        TEXT PRIMARY KEY,
        -- The card of the pin that answered, from the same read as the decision
        -- (`policy._tool_ruling`), never a second lookup. The id never leaves here.
        approval_id  TEXT NOT NULL,
        -- The call the token was minted for, escaped and capped as ingest stores an
        -- outcome line's fields (`ingest._ingest_field`). The gateway caps its line's
        -- fields first, and tighter (`outcomes.FIELD_MAX`), so a value past that cap
        -- no longer matches: a mismatch only ever loses the credit, never moves it.
        -- A line naming another call spends the token and credits nothing.
        server       TEXT NOT NULL,
        tool         TEXT NOT NULL,
        client       TEXT,
        created_at   REAL NOT NULL
        -- Its own table, not an `audit` column: the audit table keeps no agent-side
        -- token, and a spent token is deleted, which an append-only trail must not do.
    )"""


def _mint_call_token(approval_id: str, server: str, tool: str,
                     client: str | None) -> str:
    """Record a call token for a call the pin from card ``approval_id`` answered, and
    return it. Raises if the row cannot be written, as ``_audit`` does, so the bridge
    answers with an error and the gateway refuses rather than run a call whose outcome
    could not be credited."""
    def field(v):
        return None if v is None else _escaped(str(v))[:DRAIN_MAX_FIELD]
    token = _new_resume_token()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO tool_call_tokens(token, approval_id, server, tool, client, "
            "created_at) VALUES (?,?,?,?,?,?)",
            (token, approval_id, field(server), field(tool), field(client),
             time.time()))
        conn.commit()
    return token


# The rows a card reads its outcome from, by card (holds._list_granted). Partial, so
# the egress rows, most of a table that is never pruned by default, cost it nothing.
_AUDIT_SETTLED_INDEX = ("CREATE INDEX IF NOT EXISTS audit_settled ON audit(approval_id) "
                        "WHERE settled_by IS NOT NULL")


def _step_17_card_outcome(conn: sqlite3.Connection) -> None:
    """v17 — what a tool card reads its call's ending from: ``audit`` gains
    ``settled_by`` and ``tool_approvals`` gains ``refused_at`` (each DDL carries its
    rule). Existing rows keep NULL: no card on screen can wait on one written before
    them. The index on ``settled_by`` is ``_init_db``'s, as ``audit_ts`` is.

    ``tool_approvals`` may be ABSENT, on a store stamped before it existed, or already
    have the column, on a store below v16, whose rebuild made it from the shared DDL;
    either is left to that DDL."""
    if "settled_by" not in _columns(conn, "audit"):
        conn.execute("ALTER TABLE audit ADD COLUMN settled_by TEXT")
        print("control-plane: added settled_by to audit (existing rows keep NULL)",
              flush=True)
    asks = _columns(conn, "tool_approvals")
    if asks and "refused_at" not in asks:
        conn.execute("ALTER TABLE tool_approvals ADD COLUMN refused_at REAL")
        print("control-plane: added refused_at to tool_approvals (existing asks keep "
              "NULL)", flush=True)


# THE REPO SURFACE: the governed git service's policy, its own three tables, as tool
# policy has its own (control-plane/DESIGN.md, "The repo surface"). Repo and egress
# policy never read each other's tables, and nothing seeds these: rules come from the
# operator's edits and the cards' answers.
#
# Each is ONE definition, shared by the v18 step and the fresh-store DDL, as
# `_LEASES_DDL` is and with its rule for a column added later.
_REPO_RULES_DDL = """
    CREATE TABLE IF NOT EXISTS repo_rules (
        -- Never reused: a revoke from an open page names a rule by it.
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        -- `github.com/owner/repo` or `github.com/owner/*`, in
        -- `policy._normalize_repo_pattern` form (see `policy._repo_covers`).
        pattern      TEXT NOT NULL,
        action       TEXT NOT NULL,          -- 'allow' | 'block'
        source       TEXT NOT NULL,          -- 'operator'
        created_at   REAL NOT NULL,
        -- WHICH client population this rule decides for, as on `rules`. No
        -- default: no repo rule predates classes.
        client_class TEXT NOT NULL,
        UNIQUE(pattern, client_class)
    )"""

_REPO_LEASES_DDL = """
    CREATE TABLE IF NOT EXISTS repo_leases (
        -- Never reused, as on `leases`.
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        -- ONE exact repo, in `policy._normalize_repo` form, matched by equality:
        -- a lease answers how wide by expiring, as on `leases`.
        repo         TEXT NOT NULL,
        client_class TEXT NOT NULL,
        approval_id  TEXT NOT NULL,          -- the repo card it was granted from
        created_at   REAL NOT NULL,
        expires_at   REAL NOT NULL CHECK (typeof(expires_at) = 'real'),
        granted_by   TEXT NOT NULL           -- provenance of the resolver
    )"""

_REPO_APPROVALS_DDL = """
    CREATE TABLE IF NOT EXISTS repo_approvals (
        id           TEXT PRIMARY KEY,
        ts           REAL NOT NULL,
        repo         TEXT NOT NULL,          -- `policy._normalize_repo` form
        client       TEXT,
        -- Settled when the hold is raised, as on `approvals`, and never
        -- unclassified: such a fetch is denied with no card.
        client_class TEXT,
        status       TEXT NOT NULL,          -- pending | allowed | denied | expired
        mode         TEXT,                   -- once | lease | persist | present
        resolved_at  REAL,
        resolved_by  TEXT,                   -- provenance of the resolver
        pattern      TEXT                    -- what a persist wrote, as on `approvals`
    )"""

_REPO_APPROVALS_INDEX = (
    "CREATE INDEX IF NOT EXISTS repo_approvals_status ON repo_approvals(status)")


def _step_18_repo_surface(conn: sqlite3.Connection) -> None:
    """v18 — the repo surface: ``repo_rules``, ``repo_leases`` and ``repo_approvals``,
    created empty, and ``audit.repo``, which existing rows keep NULL: nothing before
    this step fetched a repo through the control plane."""
    for ddl in (_REPO_RULES_DDL, _REPO_LEASES_DDL, _REPO_APPROVALS_DDL,
                _REPO_APPROVALS_INDEX):
        conn.execute(ddl)
    if "repo" not in _columns(conn, "audit"):
        conn.execute("ALTER TABLE audit ADD COLUMN repo TEXT")
        print("control-plane: added repo to audit (existing rows keep NULL — they "
              "predate the repo surface)", flush=True)


def _step_19_run_first(conn: sqlite3.Connection) -> None:
    """v19 — run then ask: ``tool_rules`` gains ``run_first``, off on every rule, and
    ``tool_approvals`` gains the held result's view, cut flag, size and hash, NULL on
    every ask (each DDL carries its rule).

    Either table may be ABSENT, on a store stamped before it existed, or already have
    the columns, on a store below v11 or v16, whose rebuild made it from the shared
    DDL; either is left to that DDL."""
    rules = _columns(conn, "tool_rules")
    if rules and "run_first" not in rules:
        conn.execute("ALTER TABLE tool_rules ADD COLUMN run_first INTEGER NOT NULL "
                     "DEFAULT 0")
        print("control-plane: added run_first to tool_rules (off on every rule)",
              flush=True)
    asks = _columns(conn, "tool_approvals")
    added = [(column, kind) for column, kind in (("result_view", "TEXT"),
                                                 ("result_view_cut", "INTEGER"),
                                                 ("result_bytes", "INTEGER"),
                                                 ("result_sha256", "TEXT"))
             if asks and column not in asks]
    for column, kind in added:
        conn.execute(f"ALTER TABLE tool_approvals ADD COLUMN {column} {kind}")
    if added:
        print(f"control-plane: added {', '.join(c for c, _ in added)} to "
              f"tool_approvals (existing asks keep NULL — none ran first)", flush=True)


# A push the governed git service asked about and nothing refused: the card and its
# answer, or the allow a push rule gave with no card, and its one upstream result
# (control-plane/DESIGN.md, "The push surface"). ONE definition, shared by the v20 step
# and the fresh-store DDL, as `_REPO_APPROVALS_DDL` is and with its rule for a column
# added later.
_PUSH_APPROVALS_DDL = """
    CREATE TABLE IF NOT EXISTS push_approvals (
        id             TEXT PRIMARY KEY,
        ts             REAL NOT NULL,
        repo           TEXT NOT NULL,        -- `policy._normalize_repo` form
        client         TEXT,
        -- Settled when the push is asked about, as on `approvals`. Unlike a repo
        -- card's it may be unclassified: a push card grants this one push, to no class.
        client_class   TEXT,
        -- The one ref update asked about: the full ref in the caller's case, and
        -- lowercase hex SHAs. An all-zero `old_sha` is a branch being created.
        ref            TEXT NOT NULL,
        old_sha        TEXT NOT NULL,
        new_sha        TEXT NOT NULL,
        -- From here to `paths`, the git service's word: the control plane has no
        -- objects to check it against.
        force          INTEGER NOT NULL,
        default_branch TEXT NOT NULL,
        commits        INTEGER NOT NULL,
        subjects       TEXT NOT NULL,        -- JSON list, the first of `commits`
        files          INTEGER NOT NULL,
        insertions     INTEGER NOT NULL,
        deletions      INTEGER NOT NULL,
        paths          TEXT NOT NULL,        -- JSON list, the first of `files`
        status         TEXT NOT NULL,        -- pending | allowed | denied | expired
        resolved_at    REAL,
        -- Provenance of the resolver; NULL on an allow a push rule gave.
        resolved_by    TEXT,
        -- Minted by the allow, in the same write, so only an allowed push has one: what
        -- the git service writes on its result line (`ingest._settle_push_row`).
        result_token   TEXT,
        -- The first result recorded for the push, `ingest.PUSH_STATUSES`, and its
        -- reason: what a line written again is told by.
        result_status  TEXT,
        result_reason  TEXT
    )"""

# The result token is a lookup key, so UNIQUE for `_TOOL_APPROVALS_RESUME_INDEX`'s
# reason.
_PUSH_APPROVALS_INDEXES = (
    "CREATE INDEX IF NOT EXISTS push_approvals_status ON push_approvals(status)",
    "CREATE UNIQUE INDEX IF NOT EXISTS push_approvals_result_token "
    "ON push_approvals(result_token)",
)


#: An all-zero SHA, git's way to say "no object": as the old one, the update creates the
#: branch, and as the new one it deletes it.
_ZERO_SHA_RE = re.compile(r"0{40}|0{64}")


def _update_words(ref: str, old: str, new: str, force: object) -> str:
    """One well-formed ref update, as every audit reason about it opens."""
    how = ("force" if force else "new branch" if _ZERO_SHA_RE.fullmatch(old)
           else "fast-forward")
    return f"{ref} {old}..{new} ({how})"


def _step_20_push_surface(conn: sqlite3.Connection) -> None:
    """v20 — the push surface: ``push_approvals``, created empty."""
    for ddl in (_PUSH_APPROVALS_DDL, *_PUSH_APPROVALS_INDEXES):
        conn.execute(ddl)


# The one standing grant for a push: a row lets a class create task branches of one repo
# with no card (`policy._is_new_task_branch`, `policy._push_rule`). A table of its own,
# not a kind of `repo_rules` row, whose readers would each have to leave it out: one that
# did not would read a push rule as a fetch allow (control-plane/DESIGN.md, "The push
# surface"). New as a table, so it needs no `_STEPS` entry; a column added later does.
_PUSH_RULES_DDL = """
    CREATE TABLE IF NOT EXISTS push_rules (
        -- Never reused, as on `repo_rules`; the audit names a rule by it too.
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        -- ONE exact repo, in `policy._normalize_repo` form, matched by equality.
        repo         TEXT NOT NULL,
        client_class TEXT NOT NULL,
        created_at   REAL NOT NULL,
        UNIQUE(repo, client_class)
    )"""


# What the policy seed allowed the agent's class before the governed git service, as the
# loader stored it (lower-cased and stripped). Frozen, as a shipped step is.
_GITHUB_SEED_PATTERNS = ("github.com", ".github.com", "codeload.github.com",
                         "objects.githubusercontent.com", "raw.githubusercontent.com")


def _step_21_github_seed(conn: sqlite3.Connection) -> None:
    """v21 — the seed's transitional GitHub rules leave the agent's class, whose fetches
    go through the governed git service. Data only. A migration because the API refuses
    to revoke a seed rule (control-plane/DESIGN.md, "Seed rules cannot be revoked").

    Each rule removed leaves one `revoke` audit row in this transaction, its class in the
    reason and this step as its actor. An operator's rule is the operator's to revoke, so
    one that still names a GitHub host for this class is kept and printed. No other class
    is read."""
    removed = [r["pattern"] for r in conn.execute(
        "SELECT pattern FROM rules WHERE source='seed' AND client_class=? "  # noqa: S608
        f"AND pattern IN ({','.join('?' * len(_GITHUB_SEED_PATTERNS))}) ORDER BY id",
        (LEGACY_CLIENT_CLASS, *_GITHUB_SEED_PATTERNS))]
    for pattern in removed:
        conn.execute("DELETE FROM rules WHERE pattern=? AND client_class=?",
                     (pattern, LEGACY_CLIENT_CLASS))
        conn.execute(
            "INSERT INTO audit(ts, kind, stage, host, actor, reason) "
            "VALUES (?, 'revoke', 'policy', ?, 'schema=v21', ?)",
            (time.time(), pattern,
             f"allow rule revoked for client class {LEGACY_CLIENT_CLASS}: the policy "
             f"seed no longer allows {pattern}, and git fetches go through the git "
             f"service"))
    print(f"control-plane: removed {len(removed)} seeded GitHub rule(s) from "
          f"{LEGACY_CLIENT_CLASS!r}, each audited as revoked", flush=True)
    for rule in conn.execute(
            "SELECT pattern, action FROM rules WHERE client_class=? ORDER BY id",
            (LEGACY_CLIENT_CLASS,)):
        if f".{rule['pattern']}".endswith((".github.com", ".githubusercontent.com")):
            print(f"control-plane: kept the {rule['action']} rule for "
                  f"{_printable(rule['pattern'])} ({LEGACY_CLIENT_CLASS!r}); revoke it "
                  f"in the rules view if it is no longer wanted", flush=True)


# Ordered, and the order is the only thing that decides what runs: a step is applied
# when its version exceeds the store's, so steps must be APPEND-ONLY and never
# renumbered, reordered or edited once shipped — a store in the field has already run
# the old body and will never run it again. Each entry is (version, label, function),
# the label being what the operator sees in the log.
_STEPS: tuple[tuple[int, str, Callable[[sqlite3.Connection], None]], ...] = (
    (1, "per-client-class policy", _step_1_client_class),
    (2, "timed grants (leases)", _step_2_leases),
    (3, "tool correlation columns", _step_3_tool_correlation),
    (4, "tool outcome status", _step_4_tool_status),
    (5, "audit.decision becomes audit.kind", _step_5_decision_to_kind),
    (6, "persisted pattern on approvals", _step_6_persisted_pattern),
    (7, "audit actor column", _step_7_audit_actor),
    (8, "timed pins: tool_pins recreated", _step_8_timed_pins),
    (9, "lease ids: leases rebuilt", _step_9_lease_ids),
    (10, "per-server MCP endpoint", _step_10_server_endpoint),
    (11, "rule ids: rules and tool_rules rebuilt", _step_11_rule_ids),
    (12, "pins bound to the tool's arguments", _step_12_schema_digest),
    (13, "resume tokens on tool asks", _step_13_resume_token),
    (14, "tool result size, hash and duration", _step_14_result_facts),
    (15, "sandbox id on tool asks", _step_15_ask_sandbox),
    (16, "timed pins scoped to a sandbox", _step_16_scoped_pins),
    (17, "a tool card's outcome: settled_by and refused_at", _step_17_card_outcome),
    (18, "the repo surface", _step_18_repo_surface),
    (19, "run then ask: run_first and the held result", _step_19_run_first),
    (20, "the push surface", _step_20_push_surface),
    (21, "the seed's GitHub rules removed", _step_21_github_seed),
)


def _migrate() -> None:
    """Bring an EXISTING store up to ``SCHEMA_VERSION``. Runs before the
    ``CREATE TABLE IF NOT EXISTS`` block, so on a fresh store it applies nothing and
    the DDL below is the whole definition.

    Why it cannot be skipped is the NOTE below ``_init_db``.

    The version lives in SQLite's own ``user_version`` header field rather than in a
    table of ours: it needs no DDL to exist (so nothing bootstraps it), it is written
    in the same transaction as the step it records, and nothing on the hot path reads
    it. Stores that predate the stamp are placed once by ``_detect_version``.

    Its own connection in AUTOCOMMIT mode with an explicit ``BEGIN``/``COMMIT``,
    which is load-bearing: Python's sqlite3 opens an implicit transaction for DML
    only, so DDL on a default connection runs outside one, and a crash inside the v1
    rules rebuild would lose the policy rules. The transaction covers the stamp too,
    so a failed step leaves the version where it was.

    A store stamped NEWER than this code is refused, and the process does not start.
    Steps run forward only, and older code can read newer policy more widely than it
    was written: a column it does not know may be the one that narrows a row. Without
    this refusal it would stamp the newer version back and serve the rows as it
    reads them."""
    with _connect() as conn:
        conn.isolation_level = None                   # explicit transaction control
        conn.execute("BEGIN IMMEDIATE")
        try:
            at = conn.execute("PRAGMA user_version").fetchone()[0]
            if at > SCHEMA_VERSION:
                raise RuntimeError(
                    f"the store is at schema v{at}, newer than this code's "
                    f"v{SCHEMA_VERSION}; refusing to start rather than read policy a "
                    f"newer version wrote. Run that version again, or `make restore` "
                    f"a backup taken before it.")
            if at == 0:                  # unstamped: placed by shape, exactly once
                at = _detect_version(conn)
            for version, label, step in _STEPS:
                if version <= at:
                    continue
                step(conn)
                print(f"control-plane: schema v{version} applied ({label})",
                      flush=True)
                at = version
            # Not parameterizable — PRAGMA takes no placeholders — so the value is
            # forced to int rather than interpolated as it arrives.
            conn.execute(f"PRAGMA user_version = {int(at)}")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


#: ``PRAGMA auto_vacuum``'s value for a store whose freed pages go back to the disk a
#: few at a time, on request.
INCREMENTAL = 2


def _make_reclaimable(conn: sqlite3.Connection) -> None:
    """Put the store in incremental auto-vacuum, so ``audit_prune`` can return space
    without a ``VACUUM`` under live decisions. A store with no pages yet needs only the
    setting; any other takes it from one ``VACUUM``, run here because no listener is
    bound yet. Not a schema step: ``VACUUM`` cannot run in ``_migrate``'s transaction,
    and code that does not know the mode still reads the store.

    A failure only costs the prune its reclaim, so boot goes on and the next one tries
    again."""
    if conn.execute("PRAGMA auto_vacuum").fetchone()[0] == INCREMENTAL:
        return
    # Read first: the setting itself writes an empty store's first page.
    empty = conn.execute("PRAGMA page_count").fetchone()[0] == 0
    conn.execute(f"PRAGMA auto_vacuum = {INCREMENTAL}")
    if empty:
        return
    print("control-plane: rebuilding the store once, so make audit-prune can return "
          "space while it is live; a large store takes a while", flush=True)
    try:
        conn.execute("VACUUM")
    except sqlite3.Error as exc:
        print(f"control-plane: the rebuild failed ({exc}); going on without it, and "
              f"the next start tries again", flush=True)


def _init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _connect() as conn:
        # Before WAL, whose switch writes a new store's first page: after that the
        # setting alone no longer takes.
        _make_reclaimable(conn)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.commit()
    # BEFORE the DDL below, so a half-applied rebuild can never meet a
    # `CREATE TABLE IF NOT EXISTS rules` that would recreate the table empty.
    _migrate()
    with _connect() as conn:
        conn.execute(_RULES_DDL)
        # The servers whose tools `tool_rules` decides for: which running servers are
        # enabled, and how the gateway authenticates to them (DESIGN.md, "The control
        # plane configures servers; it never starts them"). Configuration only — the
        # credential it describes lives outside this store.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS mcp_servers (
                -- The name the gateway dials, which is also the container's name. The
                -- natural key: the gateway has no address for a server and needs none,
                -- so there is no id for this to be looked up by instead.
                server        TEXT PRIMARY KEY,
                -- 0 until an operator says otherwise. Registering a server is not
                -- enabling it, for the reason every default here points the same way.
                enabled       INTEGER NOT NULL DEFAULT 0,
                -- The AUTH DESCRIPTOR: enough to build a request, useless to steal.
                -- 'none' is the default and the preferred case — a server holding its
                -- own env credential, which is FARTHER from the agent than one the
                -- agent-facing gateway holds. 'header' is for a server that forces
                -- per-request injection, as GitHub's does in http mode.
                auth_type     TEXT NOT NULL DEFAULT 'none',   -- 'none' | 'header'
                auth_header   TEXT,             -- e.g. 'Authorization'
                auth_template TEXT,             -- e.g. 'Bearer {secret}'
                created_at    REAL NOT NULL,
                -- Where the server listens: the gateway dials <port><path> on the
                -- server's mcp-net address, under its name. The defaults are the first
                -- catalogue server's, which every row before v10 was dialled on.
                port          INTEGER NOT NULL DEFAULT 8082,
                path          TEXT NOT NULL DEFAULT '/mcp'
                -- NOTE what is absent: any reference to the secret. The gateway reads
                -- `/run/dockade/secrets/<server>.json` (and optional non-secret
                -- `<server>.expiry`), DERIVED from the
                -- name above, because a stored file reference would let a forged
                -- config write point one server at another server's credential. Making
                -- that impossible beats validating against it — the move
                -- `_persist_candidates` already makes for egress patterns.
            )""")
        conn.execute(_TOOL_RULES_DDL)
        # Pinned allows (``_TOOL_PINS_DDL``). New as a table, so it needed no `_STEPS`
        # entry until v8 recreated it.
        conn.execute(_TOOL_PINS_DDL)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit (
                id       INTEGER PRIMARY KEY,
                ts       REAL NOT NULL,
                -- WHAT KIND of thing this row records, not what was decided: some
                -- of its values are not decisions anyone made. The vocabulary, and
                -- which of it is not a decision and why, live at `audit.KINDS`.
                --
                -- NOT the same word as the `decision` in AuthorizeResponse and on the
                -- tool bridge. That one really is a decision — the answer to a policy
                -- question — and keeps its name.
                kind     TEXT NOT NULL,
                stage    TEXT,
                host     TEXT,
                port     INTEGER,
                proto    TEXT,
                -- The SANDBOX whose request this row concerns: the peer address the
                -- proxy or the gateway observed. Never an operator and never a
                -- service; whoever else performed the act is `actor`.
                client   TEXT,
                -- The class ``client`` was placed in when the decision was made, kept
                -- rather than re-derived: the CIDR map is configuration and can change,
                -- so re-deriving would relabel history under today's topology. NULL is
                -- reachable on a migrated store (rows that predate classes), on an
                -- unclassified client, and on every row with no client — a policy row
                -- names the class its rule governs in `reason`, not here.
                client_class TEXT,
                -- WHO performed the act this row records, when that is not the client:
                -- the operator behind a click (provenance._actor), or the gateway
                -- behind an inventory push. NULL where the client asked and policy
                -- answered, where nobody acted (an expiry), and on rows older than v7.
                actor    TEXT,
                method   TEXT,
                url      TEXT,
                reason   TEXT,
                -- The TOOL columns, so the trail can be QUERIED rather than grepped:
                -- which rows concern one server, and which belong to one approval.
                --
                -- `approval_id` is the one that earns the set: it joins the rows of
                -- one card, so the UI can put an outcome on the card that produced
                -- it. The rows that carry a card's id:
                --   - an egress or repo hold's hold row, its joined duplicates, its
                --     final row, and the deny standing in for a final row never
                --     written: the boot sweep's after a dead process, or the one for
                --     a card whose last request failed;
                --   - a push hold's rows, the same three, a push refused because
                --     that card already asks about the same update, and the
                --     upstream result ingest credits to an allowed card
                --     (ingest._settle_push_row);
                --   - a push a push rule allowed, and its result, under the id of the
                --     push's own row, though no card was raised;
                --   - an allow a lease decided, and a lease's revoke, egress or repo;
                --   - a tool ask's rows: the hold, the operator's click, the claim,
                --     a withdraw or retire, the held-result rows, and the expiry deny
                --     of an ask unanswered, a grant never resumed, or a run-first
                --     call whose held result never arrived, though no card was raised;
                --   - a refused call presenting another caller's resume token or the
                --     operator's approval id, which joins that card's history on
                --     purpose, the caller as `client`;
                --   - the pin rows: an allow a pin decided, the create or edit rows
                --     the pinning click writes, a pin's revoke (a timed pin's click
                --     revoking a pin names the revoked pin's card, not the clicked
                --     one), and the revoke a schema step writes for each pin it drops;
                --   - a tool outcome ingest settles to a card, by the ask's resume
                --     token or by a pinned call's call token; `settled_by` below says
                --     which (ingest._settle_tool_row).
                -- A row's `client` need not be its card's: a lease answers its whole
                -- client class and a permanent pin every sandbox, so both credit
                -- their card on other clients' rows.
                --
                -- NULL on a row a rule decided, egress, repo or tool (a tool call no
                -- pin answered, an unencodable name's deny among them), on the egress
                -- proxy's own decisions ingested from its stream, on an ask or hold
                -- refused before it had a card, on a resume token naming no ask, on
                -- a write to a rule or an MCP server, on `observe` and `ingest` rows,
                -- on an outcome ingest could not name, a push result's among them, and
                -- on every tool row written before v3, for the reason `client_class`
                -- is nullable: these are records, not constraints, and a row that
                -- predates the column genuinely has no value for it.
                server       TEXT,
                tool         TEXT,
                approval_id  TEXT,
                -- How the call ENDED, from the gateway's own stream (ingest.py), or
                -- an allowed push, from the git service's. Its vocabulary is
                -- `ingest.TOOL_STATUSES` or `ingest.PUSH_STATUSES`, not `kind`'s: an
                -- outcome answers a different question than allow/deny/hold. NULL on
                -- every row that is not an outcome.
                status       TEXT,
                -- What a tool call RETURNED, as the gateway measured it: the size and
                -- SHA-256 of the result the agent was sent, and the seconds the dial
                -- took. Facts and never the body, which stays in the gateway's own
                -- file under this hash (tool-gateway/outcomes.py). NULL on every row
                -- that is not a tool outcome, where a fact did not arrive well formed,
                -- and `duration` where nothing was dialled.
                result_bytes  INTEGER,
                result_sha256 TEXT,
                duration      REAL,
                -- How ingest named this outcome's card: 'resume' when it took
                -- `approval_id` from the ask's resume token, so the row is the
                -- card's own call; for a call run before its card, 'held' for
                -- the run and 'discarded' for a result never released, its
                -- release being 'resume'; NULL on every other row, a call a pin
                -- answered under the same id included (ingest._settle_tool_row).
                -- Read by the operator's card (holds._list_granted).
                settled_by    TEXT,
                -- The repo a git-surface row concerns, in `policy._normalize_repo`
                -- form, or the pattern a repo rule write names. NULL on every other
                -- row. Such a row's `host` is `policy.REPO_HOST`, never NULL, so the
                -- glance never folds it as a host-less tool row (`audit.grouped`).
                repo          TEXT
            )""")
        conn.execute("CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts)")
        conn.execute(_AUDIT_SETTLED_INDEX)
        # The audit table grows without bound on purpose: only the VIEW is windowed
        # (``api_views.api_audit``), never the record. An operator thins it with
        # `make audit-prune`, which the `audit_ts` index above keeps cheap.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS approvals (
                id          TEXT PRIMARY KEY,
                ts          REAL NOT NULL,
                host        TEXT NOT NULL,
                port        INTEGER,
                proto       TEXT,
                client      TEXT,
                -- Settled when the hold is raised and read back by
                -- ``api_approvals.resolve``, so a persisted rule is scoped to the class
                -- the request was DECIDED under, not a second derivation at the click.
                client_class TEXT,
                method      TEXT,
                url         TEXT,
                status      TEXT NOT NULL,    -- pending | allowed | denied | expired
                -- How far the decision REACHED: this request, a timed lease, or
                -- standing policy. A plain TEXT column, which is why the lease needed
                -- no step of its own here — a third value costs nothing where a third
                -- column would have cost a migration.
                -- `present` is a persist that found the same rule in force and wrote
                -- nothing.
                mode        TEXT,             -- once | lease | persist | present
                resolved_at REAL,
                resolved_by TEXT,             -- provenance of the resolver (provenance._actor)
                -- WHAT a `persist` decision wrote: the rule pattern the operator chose
                -- from the breadth ladder. Without it the record of a click that
                -- changed standing policy said only which HOST was allowed, and a
                -- `.co.uk` chosen from the ladder left a trail reading
                -- "allow api.example.co.uk". On a `present` row, the rule that was
                -- already in force, which this decision did not write. NULL for
                -- once/lease and for every row that predates the column.
                pattern     TEXT
            )""")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status)")
        # Timed grants. No index: `policy._decide` reads this table only when no rule
        # decided, and it holds a handful of rows, swept on the grant path
        # (``api_approvals.resolve``'s lease branch).
        conn.execute(_LEASES_DDL)
        # The tool surface's approvals (``_TOOL_APPROVALS_DDL``) and their indexes.
        conn.execute(_TOOL_APPROVALS_DDL)
        for index in _TOOL_APPROVALS_INDEXES:
            conn.execute(index)
        # The repo surface (``_REPO_RULES_DDL`` and the two beside it).
        for ddl in (_REPO_RULES_DDL, _REPO_LEASES_DDL, _REPO_APPROVALS_DDL,
                    _REPO_APPROVALS_INDEX):
            conn.execute(ddl)
        # The push surface (``_PUSH_APPROVALS_DDL``, ``_PUSH_RULES_DDL``).
        for ddl in (_PUSH_APPROVALS_DDL, *_PUSH_APPROVALS_INDEXES, _PUSH_RULES_DDL):
            conn.execute(ddl)
        # Call tokens (``_TOOL_CALL_TOKENS_DDL``). New as a table, so it needs no
        # `_STEPS` entry: a store from before it gains it here, and its version stays.
        conn.execute(_TOOL_CALL_TOKENS_DDL)
        # Ingest cursors, one per audit file the control plane tails (``ingest._drain``:
        # the egress proxy's and the tool gateway's). `inode` tells a rotated file from
        # an appended one; without it a fresh file inherits the old offset and its
        # first N bytes are never ingested.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_cursor (
                path   TEXT PRIMARY KEY,
                inode  INTEGER NOT NULL,
                offset INTEGER NOT NULL
            )""")
        conn.commit()


# NOTE for whoever adds the next column — THREE edits, and all three are required:
#   1. the DDL above, which is what a fresh store gets;
#   2. a new `_step_N` above, which is what every store already in the field gets;
#   3. `SCHEMA_VERSION` and `_STEPS`, bumped and appended by one.
# A table defined by a shared `_*_DDL` string is also what an earlier rebuild step
# creates (v8, v9, v11, v16), so on a store below that step the column already exists
# when the new step runs: give it a default, and skip a table that has it.
# `CREATE TABLE IF NOT EXISTS` is a NO-OP on an existing table — it silently does not
# add columns — and this store is a long-lived named volume that deliberately outlives
# container and image churn, so a column added at (1) alone is MISSING on any store
# created before it and every statement naming it then fails at runtime. The only
# alternative is `make destroy`, which discards the policy rules and the audit history.
#
# The step's shape is the only real question: an additive nullable column is an
# `ALTER TABLE ADD COLUMN`; anything that changes a CONSTRAINT is a table rebuild,
# because SQLite cannot alter one in place (see `_step_1_client_class`).
#
# Take a `make backup` before deploying a step that rebuilds a table. The transaction
# makes a FAILED migration safe; it does nothing about one that succeeds and turns out
# to be wrong.


def _seed_if_empty(patterns: list[str]) -> int:
    """Write the seed's ``patterns`` into an empty rules table and return how many rows
    that made. Idempotent: once any rule exists the store is authoritative and the
    seed writes nothing.

    ``patterns`` must come from ``policy._seed_patterns``, which validates them: this
    module sits below ``policy`` and cannot, so nothing here refuses a bad one.

    Every seeded rule is scoped to ``LEGACY_CLIENT_CLASS``, written EXPLICITLY rather
    than left to the column default: the seed file is the agent's allowlist (its API
    lifeline, and the package registries pending the cache), and must not quietly become
    policy for every client population. A seed entry for another class would need a
    syntax the file does not have."""
    with _connect() as conn:
        if conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0] > 0:
            return 0
        now = time.time()
        inserted = conn.executemany(
            "INSERT OR IGNORE INTO rules(pattern, action, source, created_at, "
            "client_class) VALUES (?, 'allow', 'seed', ?, ?)",
            [(p, now, LEGACY_CLIENT_CLASS) for p in patterns]).rowcount
        conn.commit()
        return inserted


def _escaped(text: str) -> str:
    """``text`` with every lone surrogate written as its backslash-u escape, and
    otherwise unchanged. A JSON string can carry a lone surrogate and UTF-8 cannot,
    so SQLite cannot bind one: this is the form such text is stored in."""
    return text.encode("utf-8", "backslashreplace").decode()


def _unencodable(*values: object) -> bool:
    """Whether any of ``values`` is a string ``_escaped`` would change."""
    return any(isinstance(v, str) and _escaped(v) != v for v in values)


#: The reason an enforcer route gives for refusing such a field: see
#: control-plane/DESIGN.md, "A lone surrogate is refused where it is decided on".
UNENCODABLE = "a request field holds a lone surrogate, which has no UTF-8 form"


def _no_client(client: object) -> bool:
    """Whether an enforcer's request names no client: absent, null or empty."""
    return client is None or client == ""


#: The reason an enforcer route gives for refusing such a request: see
#: control-plane/DESIGN.md, "Client classes, where the control plane applies them".
NO_CLIENT = "the request names no client address"


#: What ends or rewrites a terminal line: C0 and C1 controls, DEL, the Unicode line
#: and paragraph separators, and the surrogates, which UTF-8 has no form for: printing
#: one raises or, under surrogateescape, writes a raw byte. The gateway's outcome
#: stream and roster report have the same guard.
_UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")


def _printable(value: object) -> str:
    """One field of a live-feed line, capped and on one line. The feed carries text
    from the far side of every trust boundary this store has — a host the agent
    named, a third-party server's error — and a newline in it would let that text
    append a forged `AUDIT …` line to `make logs-cp`. Escaped rather than stripped,
    so what arrived stays visible."""
    text = str(value)[:DRAIN_MAX_FIELD]
    return _UNPRINTABLE.sub(lambda m: m.group().encode("unicode_escape").decode("ascii"),
                            text)


def _audit(kind: str, *, conn: sqlite3.Connection | None = None, **fields) -> None:
    """Write one audit row, and mirror it to the live feed.

    With ``conn`` the row goes in on the caller's open transaction and commits, or
    rolls back, with it: a change to policy, a card or a tool ask records itself this
    way, before its commit, so neither stands without the other. Some such calls can
    find nothing changed, and their row is owed all the same: a joined tool ask, a
    waiter released from a blocking card already decided, and a refusal of a claim on
    an ask that had closed (``holds._mark_refused``).

    Without ``conn`` the row is a transaction of its own, for a decision, a refusal or a
    report that changes nothing. Never inside an open write transaction: it would wait
    on that transaction's own lock and raise.

    The feed's line is printed here, so one can show for a change that then rolls back;
    the table is the record."""
    # String fields are escaped, so the row can always be written, then capped at
    # DRAIN_MAX_FIELD. The ingest path does both too.
    def cap(v):
        return _escaped(v)[:DRAIN_MAX_FIELD] if isinstance(v, str) else v
    insert = ("INSERT INTO audit(ts, kind, stage, host, port, proto, client, "
              "client_class, actor, method, url, reason, server, tool, approval_id, "
              "status, repo, result_bytes, result_sha256) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    row = (time.time(), kind, cap(fields.get("stage")), cap(fields.get("host")),
           fields.get("port"), cap(fields.get("proto")), cap(fields.get("client")),
           cap(fields.get("client_class")), cap(fields.get("actor")),
           cap(fields.get("method")), cap(fields.get("url")), cap(fields.get("reason")),
           cap(fields.get("server")), cap(fields.get("tool")),
           cap(fields.get("approval_id")), cap(fields.get("status")),
           cap(fields.get("repo")), fields.get("result_bytes"),
           cap(fields.get("result_sha256")))
    if conn is not None:
        conn.execute(insert, row)
    else:
        with _connect() as own:
            own.execute(insert, row)
            own.commit()
    # Mirror every row to stdout, so `make logs-cp` is a live feed; the table stays
    # the record. One greppable line: empty fields omitted, reason after ' :: ', and
    # the tool columns included so a grep for one approval id finds all its rows.
    shown = " ".join(
        f"{k}={_printable(fields[k])}" for k in
        ("stage", "host", "port", "proto", "client", "client_class", "actor",
         "method", "url", "server", "tool", "repo", "approval_id")
        if fields.get(k) is not None)
    reason = fields.get("reason")
    print(f"AUDIT {kind} {shown}" + (f" :: {_printable(reason)}" if reason else ""),
          flush=True)
