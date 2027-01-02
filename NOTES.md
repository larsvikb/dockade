# Notes

Evidence, measurements, and environment behaviour — the **lab notebook** behind
`DESIGN.md`, split out so that document stays about *this* codebase.

The split rule: **DESIGN.md states the decision and the invariant; NOTES.md holds the
measurement or observation that justified it.** If a paragraph would still be true in
somebody else's repo on the same hardware, it belongs here. If changing it would mean
changing code in this repo, it belongs in DESIGN.md. Neither file carries the
blow-by-blow of how a bug was found — that lives in the commit that fixed it, which is
dated and cannot drift.

Nothing here is load-bearing for a change to this repo. It is here so a number never has
to be re-measured and a dead end never has to be re-explored.

## `json` gives up on nesting at one fixed depth on Python 3.13

Measured 2026-12-27 on CPython 3.13.5 in the tier-1 container: `json.loads` of nested
lists and `json.dumps` of the same value both work at 9998 levels and raise
`RecursionError` at 9999. The depth is the same under 300 extra Python frames and in a
second thread.

A tool ask is stored only if its canonical arguments fit in `holds.TOOL_ARGS_MAX`
characters, and a level costs at least two, so a stored call nests to at most half that
number, well under the limit above. A stored ask that will not parse for depth is
therefore a store edited by hand or corrupted.

Not measured: Python 3.14, which the control-plane image runs and whose guard goes by
the C stack in use rather than a count, so its depth may depend on the thread.

## SQLite: `INSERT OR IGNORE … ON CONFLICT DO UPDATE` still updates

The `OR IGNORE` is inert when an `ON CONFLICT` clause names the same constraint — the
upsert wins:

```python
c.execute("CREATE TABLE t(path TEXT PRIMARY KEY, v INT)")
c.execute("INSERT INTO t VALUES ('a', 1)")
c.execute("INSERT OR IGNORE INTO t(path, v) VALUES ('a', 2) "
          "ON CONFLICT(path) DO UPDATE SET v=excluded.v")
c.execute("SELECT v FROM t").fetchone()      # -> (2,)   not (1,)
```

Documented behaviour ("the upsert … takes precedence"), but it reads like belt-and-
braces and is not. Worth knowing in both directions: a stray `OR IGNORE` in front of an
upsert is harmless rather than a silent no-write bug — and, in the other direction, an
`OR IGNORE` added *as* a mutation to test whether something advances is not a mutation
at all. One of these was written as a mutation-testing case and reported SURVIVED before
it turned out to be a no-op.

## How long a prune keeps a SQLite writer waiting

Measured 2026-12-30 on CPython 3.13.5 / SQLite 3.46.1 in the tier-1 container, with other
work on the machine (load 12 to 13 on 8 cores), so read the figures as sizes and not
limits. A WAL store of 1 kB audit rows, half of them past the window, was pruned while a
second process inserted a row every 10 ms with a 5 s busy timeout. "Longest wait" is the
slowest of those inserts. "In batches" is 5000 rows to a transaction, then up to 2000
pages or 50 ms to a reclaim step, with 0.15 s after each.

| Store | Prune | Took | Longest wait | Inserts failed |
|---|---|---|---|---|
| 0.5 GB | one `DELETE`, then `VACUUM` | 3.1 s | 1.3 s | 0 |
| 0.5 GB | in batches | 17.3 s | 0.08 s | 0 |
| 1.4 GB, two runs | one `DELETE`, then `VACUUM` | 7.7 and 9.1 s | 5.4 and 5.0 s | 0 and 1 |
| 1.4 GB, two runs | in batches | 45.7 and 47.8 s | 0.11 and 0.10 s | 0 |

The time limit on a reclaim step matters, because equal steps take unequal time. With
2000 pages and no limit, an insert waited 0.5 s at 1.4 GB in one run and up to 1.35 s in
another, each of the longest beside one step of about that length, and 2.4 s at 5.2 GB.
Fewer pages to a step cost more than a limit did. Reclaiming half of a 1.38 GB store with
no other writer, two runs each:

| Step | Longest step | All steps |
|---|---|---|
| 2000 pages | 0.37 and 0.35 s | 20 s |
| 500 pages | 0.19 and 0.26 s | 61 s |
| 2000 pages or 50 ms | 0.12 and 0.19 s | 20 to 21 s |

Turning an existing store to incremental auto-vacuum takes one full `VACUUM`: 1.8 s at
0.5 GB, and 10.7 and 15.9 s in two runs at about 1.4 GB. It needs free disk of about twice
the store: a 1,461 MB store peaked at 4,397 MB in all.

Earlier figures, taken while the batches were being planned, with a separate script on a
busier machine (load 12 to 16): at 1.4 GB the one `DELETE` held its lock for 6.6 s and
`VACUUM` for 9.2 s, 10 inserts failed, and the conversion took 15 s.

Three things about the mode, from the same SQLite:

- `PRAGMA incremental_vacuum(N)` frees one page per row stepped, so from Python an
  `execute` whose rows are not fetched frees one page, not N. Closing the cursor partway
  commits the pages freed so far; until then the write lock is held, though
  `in_transaction` says `False`.
- `PRAGMA auto_vacuum = 2` on an empty file writes its first page, so `page_count` tells
  an empty store from an existing one only before it. After the switch to WAL the setting
  alone changes nothing; it waits for a `VACUUM`.
- `VACUUM INTO` keeps the mode in the copy.

## A cached `.pyc` can stand in for a mutant, and `-B` alone does not stop it

CPython reuses `__pycache__/<module>.cpython-*.pyc` while the source's size and
modification time, in whole seconds, match what the cache recorded. So a mutation
script that writes a mutant the same length as an earlier one within the same second
runs the earlier one's bytecode. `-B` only stops a run writing a cache; it still reads
one that is there:

```sh
echo 'X = 1' > m.py; python3 -c 'import m'                   # caches X = 1
echo 'X = 2' > m.py; python3 -B -c 'import m; print(m.X)'    # -> 1
```

Seen in a review on Python 3.13, where a mutant reported caught in fact survived.

Neither `-B` nor `PYTHONDONTWRITEBYTECODE=1` reaches an interpreter started with `-I`
or `-E`: such a child reads the tree's cache and writes one. Measured 2026-12-08 on
Python 3.13.5, re-seen 2026-12-11 and 2026-12-17. The probe uses `-E`, since `-I` also
drops the current directory from `sys.path` and the import fails:

```sh
echo 'X = 1' > m.py; PYTHONDONTWRITEBYTECODE=1 python3 -E -c 'import m'                # writes the cache
echo 'X = 2' > m.py; PYTHONDONTWRITEBYTECODE=1 python3 -E -c 'import m; print(m.X)'    # -> 1
```

The suite starts such a child importing a module from the tree:
`tests/test_control_plane_api.py` imports `control-plane/store.py` in an `-I` child. A
run under `PYTHONDONTWRITEBYTECODE=1` from a tree with no cache leaves
`control-plane/__pycache__/store.cpython-313.pyc` behind, so a delete before the first
mutant leaves every later mutant of that file, and the restored source, open to a stale
read.

`PYTHONPYCACHEPREFIX` set to a path that does not exist makes every interpreter that
reads the environment ignore the tree's caches, but an `-I` or `-E` child ignores the
variable and reads the tree's cache all the same, so it cannot stand in for the delete.

From Claude Code's Bash tool, where the shared `.bashrc`'s `rm -I` alias applies (see
"An agent CLI's shell tool sees the shared `.bashrc`'s aliases only if its shell reads
it"), the obvious `rm -r __pycache__` prompts, exits 0 and deletes nothing. Measured
2026-12-02, 2026-12-08 and 2026-12-17.

So the remedy deletes every `__pycache__` before each mutant and once more after
restoring the source, with a command no `rm` alias can skip, and runs each mutant with
`PYTHONDONTWRITEBYTECODE=1`, not `-B`; the commands are in CONTRIBUTING.md, "Tests".

## Python's `sqlite3` leaves DDL outside its implicit transaction

SQLite itself has transactional DDL — a `DROP TABLE` inside a transaction is undone by
a rollback. Python's driver in legacy mode does not put it in one: it opens an implicit
transaction before `INSERT`/`UPDATE`/`DELETE`/`REPLACE` and nothing else, so a `DROP`
issued on a legacy-mode connection runs in autocommit and is already permanent by the
time anything can roll it back.

```python
c = sqlite3.connect(":memory:", autocommit=sqlite3.LEGACY_TRANSACTION_CONTROL)
c.execute("CREATE TABLE t(x)"); c.execute("INSERT INTO t VALUES (1)"); c.commit()
c.execute("DROP TABLE t")
c.in_transaction        # -> False        (no transaction was ever opened)
c.rollback()
c.execute("SELECT * FROM t")               # -> OperationalError: no such table: t
```

Take control explicitly and the engine behaves as advertised:

```python
c.execute("CREATE TABLE t(x)"); c.execute("INSERT INTO t VALUES (1)"); c.commit()
c.isolation_level = None                   # autocommit; we issue the statements
c.execute("BEGIN IMMEDIATE")
c.execute("DROP TABLE t")
c.in_transaction        # -> True
c.execute("ROLLBACK")
c.execute("SELECT * FROM t").fetchall()     # -> [(1,)]   the table is back
```

Measured on CPython 3.13.5 / SQLite 3.46.1. This is the documented legacy
`isolation_level` behaviour rather than a version quirk, so it applies to the
control-plane image's Python, on a connection in legacy transaction control — but
only the 3.13 figure above was actually run.

The consequence is entirely about **table-rebuild migrations**, which are the only
shape here that mixes DML and DDL in one operation: copy the rows aside, drop the
original, rename. On a legacy-mode connection those three are three separate
autocommits, so a failure between the copy and the drop is not undone — on a
long-lived store that is the policy rules gone. Nothing warns; the code reads as if it
were atomic.

An additive `ALTER TABLE ADD COLUMN` needs none of this, which is why the distinction
is worth writing down rather than "always wrap migrations": the cheap shape is safe on
its own and the expensive shape silently is not.

On ext4/overlayfs, `os.remove(p)` followed immediately by recreating `p` typically
reuses the just-freed inode number, so `st_ino` is unchanged. Any rotation detection
keyed on the inode therefore cannot be tested by delete-then-recreate — the test passes
or fails on allocator luck. Write to a sibling path and `os.replace()` it over the
target instead: the new file's inode is allocated while the old one is still linked, so
it is guaranteed to differ.

## Claude Code honours `HTTPS_PROXY`, and WebFetch inherits it

What the CLI does with a proxy, per Anthropic's
[Enterprise network configuration](https://code.claude.com/docs/en/network-config)
docs, and the probe that confirmed the parts `DESIGN.md` leans on. Documented:

- It reads `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` — the docs spell them in upper
  case — Node-natively and **once at startup**; basic auth as `user:pass@` in the URL;
  no SOCKS. A plain forward proxy named in the environment is therefore enough, with
  no transparent redirect of port 443.
- WebFetch uses the same variables — the docs describe no separate mechanism — and
  fires a domain-safety **preflight to `api.anthropic.com` on every fetch**, which
  `skipWebFetchPreflight: true` disables.
- TLS interception is a documented scenario, not a hack: a custom CA via
  `NODE_EXTRA_CA_CERTS=/path/ca.pem`, `CLAUDE_CODE_CERT_STORE` (default
  `bundled,system`) to pick the trust stores, and mTLS via `CLAUDE_CODE_CLIENT_CERT` /
  `CLAUDE_CODE_CLIENT_KEY` / `CLAUDE_CODE_CLIENT_KEY_PASSPHRASE`.
- Beyond `api.anthropic.com` it reaches `downloads.claude.ai` and
  `storage.googleapis.com` (the native installer and auto-updater; the first also
  serves the official plugin marketplace's catalog),
  `raw.githubusercontent.com` (the `/release-notes` changelog) and
  `mcp-proxy.anthropic.com`, which carries the claude.ai MCP connectors and is on by
  default (`ENABLE_CLAUDEAI_MCP_SERVERS=false` turns them off). The statsig,
  feature-flag and telemetry chatter goes with
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.
- Background and supervisor processes do not reliably inherit a shell's environment,
  so the channels the docs call robust for the proxy variables are the settings `env`
  block and the real process environment.

Measured with the proxy running and the sandbox in governed mode
(`HTTPS_PROXY=http://egress-proxy:8080`, the firewall allowing only the proxy and
embedded DNS): `boundary-check.sh` reported `api.anthropic.com reachable (via proxy
http://egress-proxy:8080)`, so the CLI's own API traffic went through the proxy, and
the same run had the proxy refuse a non-allowlisted domain — `egress proxy does not
allow non-allowlisted example.com (held or denied)` — with direct egress, IPv6 and
direct external DNS all blocked. WebFetch separately: fetching an allowlisted host
(`pypi.org`) succeeded, a non-allowlisted one (`example.com`) failed with `Socket is
closed`, and the proxy's audit log showed the matching `allow` and `deny` CONNECT
rows. That is what makes WebFetch client-side and proxy-governed: had it run
server-side like WebSearch, `example.com` would have succeeded and never reached the
proxy.

## Claude Code reads a managed `CLAUDE.md` even where it ignores managed settings

The two managed tiers do not behave alike, and the asymmetry is easy to walk into.

Under org auth, a local `managed-settings.json` is ignored entirely — the org's
remote managed source is the sole managed *settings* tier. Measured in the running
container, with `CLAUDE_CONFIG_DIR=/config`: `/status` reports the setting sources
as *"User settings, Enterprise managed settings (remote)"*, with the local file
absent from the list, and a live `WebSearch` call succeeded despite that file's
`permissions.deny: ["WebSearch"]` — the deny never applied. The remote source is
cached at `/config/remote-settings.json` and `/config/policy-limits.json`, which
the sandbox cannot edit. (The consequence for this repo is in `DESIGN.md` →
"Managed settings are NOT an enforcement lever here".) A local managed
**`CLAUDE.md`** is not ignored. Dropping one in `/etc/claude-code` and running
`/context` lists it:

| Type | Path |
| --- | --- |
| Managed | `/etc/claude-code/CLAUDE.md` |
| User | `$CLAUDE_CONFIG_DIR/CLAUDE.md` |
| Project | `<repo>/CLAUDE.md` |

So `/etc/claude-code` being the natural place to bake a *template* collides with it
also being a place Claude Code *looks*: the baked copy and the installed copy both
load, and identical text enters context twice. `user-settings.json` never had this
problem only because settings are not discovered by that filename.

Two things follow. Any file baked into a managed directory as a source-of-truth
copy needs a name Claude Code does not look for — `.template` is enough. And
"managed settings are inert here" must not be generalised to "managed anything is
inert here"; the memory tier is live.

Also confirmed while establishing this: with `CLAUDE_CONFIG_DIR` set, user-scope
memory follows it (`/config/CLAUDE.md`, not `~/.claude/CLAUDE.md`), and `~/.claude`
holds only a downloads cache.

Measured in a tier-1 sandbox on Claude Code 2.1.339 (2026-12-08): in a scratch git
repo whose `CLAUDE.md` opened with `@AGENTS.md` followed by a Claude-only section,
`claude -p --settings '{}'` loaded both at launch with no approval prompt and included
the `AGENTS.md` text once.

## Claude Code records the yolo disclaimer in user settings

Measured on Claude Code 2.1.207: accepting the `--dangerously-skip-permissions`
disclaimer writes `skipDangerousModePermissionPrompt: true` into user settings
(`/config/settings.json`, under `CLAUDE_CONFIG_DIR=/config`). The older global
`bypassPermissionsModeAccepted` flag in `.claude.json` is migrated away and deleted on
startup, so it no longer persists the acceptance — a template that set only the old
flag would re-prompt on every launch.

## Which `permissions.deny` rules reach Claude Code's remote-run tools

Measured on 2026-12-30 with Claude Code 2.1.358 under `--dangerously-skip-permissions`,
against a local stub in place of the API, with a dummy token and a dead proxy; no remote
run was started. With the deny list in `claude-sandbox/user-settings.json`,
`RemoteTrigger` was gone from the session, its subagents and ToolSearch, where without
the list it was offered, and plain and worktree subagents still ran.
`Agent(isolation:worktree)`, the same rule form, refused a worktree call and let a plain
one run. A `Skill(skill:<name>)` deny leaves the skill listed and refuses the call, seen
on `loop` in place of `schedule`. Not tried: a refusal of `isolation: "remote"` or of
`schedule` itself, and the Workflow tool's `agent({isolation: 'remote'})`, which the CLI's
text calls unavailable in this build, or a remote mode of that tool, which the binary's
strings suggest. A vendor rename makes a rule stop matching: per the docs an unknown tool
name in a deny rule warns at startup, but a renamed skill or parameter value would
probably pass unnoticed, so re-check these after a CLI bump that touches them.

## Claude Code puts its session id in every Bash call's environment

Measured on Claude Code 2.1.296: `CLAUDE_CODE_SESSION_ID` holds the session's UUID, and
the session's transcript is named by it, `<id>.jsonl` beside a directory `<id>/` under
`$CLAUDE_CONFIG_DIR/projects/<workspace slug>/`. A subagent's Bash call sees the same
value and the same `CLAUDE_PID`, and the subagent's transcript sits under the parent's
`<id>/subagents/`, so a session and the subagents it starts share one id.

Measured by the operator on 2026-11-11 in the tier-1 sandbox, whose image runs Claude
Code 2.1.322:
`/clear` gives the session a new `CLAUDE_CODE_SESSION_ID`, and `--resume <id>` keeps
it — `echo $CLAUDE_CODE_SESSION_ID` printed the same id before an `/exit` and after
resuming. That matches `claude --help`, which describes `--fork-session` as "When
resuming, create a new session ID instead of reusing the original". Not measured:
`--continue` and the picker form of `--resume`.

## Claude Code's Bash tool runs each command in a `bash -c` carrying its full text

Measured on Claude Code 2.1.332 in the tier-1 sandbox, 2026-11-26: every Bash call runs
as `/bin/bash -c source <shell snapshot> … && eval '<the command>'`, so the command's
own text is in a live process's command line while it runs. `pgrep -af "<marker>"`
for a marker no other process holds exits 0 and lists that shell. A wait that polls
`pgrep -f` for a run's name therefore never sees the run end: a task 383 worker's
`until … || ! pgrep -f "tasks.test.js"; do sleep 5; done` outlived its finished
`make ui-test` by about 18 minutes. Bash's `run_in_background` notifies the agent when
the command exits, a subagent included, so no poll is needed.

## Whether an agent CLI's shell tool gives a command an open stdin

A command that reads an open stdin with no writer never sees EOF, so it hangs. The
probe is the same for every tier, one shell-tool call per case; a `grep` that exits 124
is an open stdin, and 1 is EOF at once:

    A: readlink /proc/$$/fd/0; timeout --foreground 3 grep x; echo exit=$?
    B: A, then a later `true </dev/null` in the same text (Claude Code's trigger)
    C: B, started with `exec </dev/null;`

`--foreground` matters where fd 0 is a terminal: plain `timeout` runs its command in a
background process group, which a terminal read stops, so it exits 124 there even if EOF
is sent. The A, B and C runs below, on all three CLIs, predate that and used plain
`timeout 3 grep x`. Their 124 is conclusive on a socket or a pipe, and their 1
anywhere, but a 124 on a terminal is not.

**Claude Code (tier 1): open, depending on the call's text.**
Measured on Claude Code 2.1.353 in the tier-1 sandbox, 2026-12-23, by a planning
session and again by the session that wrote the instruction, one Bash call per case:

- a call with no `<` in its text: fd 0 is `/dev/null`, and `grep` exits 1 at once;
- a call whose text holds `true </dev/null`: fd 0 is a `socket:[…]`, and `grep`
  never sees EOF, so `timeout` ends it with 124;
- a call starting `exec </dev/null`, with the same later `true </dev/null`: fd 0 is
  `/dev/null` again, and `grep` exits 1.

So the socket follows the call's text, not the command that reads it. A sibling repo met
the trap independently: a call with no `timeout` became a 120 s background job. (Its
other example, `sleep 6 | timeout 3 make help` exiting 124, shows only that a stdin
reader blocks on an open stdin: there `make`'s stdin is the pipe from `sleep`, which
stays open 6 s whatever the call's own stdin is.) Not verified: the mechanism behind the
socket and whether other Claude Code versions do the same. The move to the background is
from Claude Code's interactive-mode docs, which give two cases: in the main conversation
a command moves at its timeout, while in a background subagent it can move after 3
minutes, before its timeout. The one seen here was the second: a background subagent's
waiting loop, its stdin on `/dev/null` and its Bash `timeout` 600 s, moved after 180 s.

**opencode (tier 2): not open.** Measured 2026-12-28 on `opencode-ai@1.19.6`, the
image's pin, in the tier-1 sandbox, in a scratch dir with HOME and the XDG dirs under
`/tmp` and `SHELL=/bin/bash`. No model is needed:

    opencode debug agent build --pure --tool bash --params '{"command":"<case>","description":"probe"}'

Each case ran twice, with opencode's own stdin once `/dev/null` and once a pipe held
open past the run's end. All six runs printed `/dev/null` and `exit=1`, so the tool
does not pass its parent's stdin on. The pipe was open: the same `grep` run directly on
such a pipe, with no opencode between, exited 124. The code bundled in the released
binary agrees: the bash tool's spawn there passes `stdin:"ignore"`. Read in the bundle,
not in the source at the tag, and not run: a TUI turn. The bump procedure in
`opencode-sandbox/Dockerfile` re-runs the probe.

**agy (tier 1): open, whatever the call's text.** Measured 2026-12-28 on agy 1.6.4 by
the operator, in the `make agy` container, in print mode:

    agy -p "Use run_command once to run exactly this command, unchanged, then stop: <case>" --output-format stream-json --dangerously-skip-permissions

Each case ran once with agy's own stdin on `/dev/null` and once on a held-open pipe. The
evidence is the stream-json `run_command` event, not the model's reply; in all six its
command line was the case unchanged.

- A and B, on either stdin: fd 0 is `/dev/pts/1`, and `grep` exits 124;
- C, on either stdin: fd 0 is `/dev/null`, and `grep` exits 1.

A 124 from plain `timeout` settles nothing on a terminal, so the operator ran one more
call the same day, D: A with `--foreground`, then a print of whether stdout is a terminal
and of the pager variables. agy's own stdin was `/dev/null`, and the version was not
printed again. fd 0 is `/dev/pts/1`, and `grep` exits 124: a foreground reader saw no EOF
in 3 s, which is what the instruction rests on for agy.

So the open stdin is a terminal, not agy's own stdin passed on, and it does not follow
the call's text as Claude's does. Not measured: an interactive session, and what agy does
with a command that hangs for good. The image does not pin agy, so this holds for the
version named, and nothing re-runs the probe when a rebuild takes a later one.

D showed that the command's stdout is a terminal too, but git does not stop in a pager
there: D printed `cat` for both `PAGER` and `GIT_PAGER`, which nothing in this repo sets,
and in one more call, after `exec </dev/null`, `git log -n 200 --oneline` under
`timeout --foreground 5` printed the log and exited 0.

The instruction this backs is the
`sandbox-common/instructions/open-stdin-shell/timeout.md` fragment, which the Claude and
agy tiers include and opencode's does not. The rule for which tiers include it is in
`sandbox-common/instructions/render.py`'s docstring.

## An MCP server can be declared four ways, and `settings.json` is not one of them

Measured in-container on Claude Code 2.1.234, because the channel that looks most
natural for this repo — an `mcpServers` block in the baked `user-settings.json` —
turns out not to exist.

The probe is the useful part: give the server a command that leaves a trace and see
whether it was ever launched, rather than trusting a listing.

```
--mcp-config '{"mcpServers":{"p":{"command":"/bin/sh",
    "args":["-c","touch /tmp/probe; exec /bin/false"]}}}' -p 'reply with: ok'
```

| Channel | Server launched? |
| --- | --- |
| `--mcp-config` (inline JSON string *or* file path) | yes |
| `--settings '{"mcpServers":…}'` | **no** — silently ignored, no error |
| `claude mcp add -s user` → `$CLAUDE_CONFIG_DIR/.claude.json` | yes |
| `claude mcp add -s user` + `--strict-mcp-config` on the same run | **no** — suppressed |

The two flags are not alternatives — one supplies servers, the other changes how the
sources are resolved. With a user-scope server registered throughout:

| Invocation | user-scope server | `--mcp-config` server |
| --- | --- | --- |
| neither flag | runs | — |
| `--mcp-config X` | runs (**additive**) | runs |
| `--mcp-config X --strict-mcp-config` | suppressed | runs |
| `--strict-mcp-config` alone | suppressed | — none supplied |

The last row is the non-obvious one: strict with nothing to be strict about yields
**zero** MCP servers rather than erroring or falling back.

Four facts worth not re-deriving:

- **`mcpServers` in a settings file does nothing.** No warning, no error — the run
  succeeds and the server simply never starts. `mcpServers` and `strictMcpConfig` do
  both appear as strings in the binary, so grepping the bundle does *not* settle it;
  only the launch probe does.
- **`--mcp-config` accepts an inline JSON string**, so no file has to exist anywhere.
- **`--strict-mcp-config` really is exclusive** — the user-scope server registered a
  moment earlier did not launch under it, and `--mcp-config` on its own does *not*
  suppress it. That is the property that makes a launcher-supplied set authoritative
  for a session, and it belongs to the strict flag alone.
- **`--mcp-config` is variadic and greedy.** `claude --mcp-config '<json>' mcp list`
  consumes `mcp` and `list` as further config paths and fails with "MCP config file
  not found: mcp". It is also a main-command option only: `claude mcp list
  --mcp-config …` errors with `unknown option`. Put it before an option-shaped
  argument (`-p`), not before a subcommand.

Separately, `claude mcp get`/`list --help` state that servers from a project
`.mcp.json` show as `⏸ Pending approval` and are *not connected to* until approved —
and `enableAllProjectMcpServers` / `enabledMcpjsonServers` in settings pre-approve
it. **That gate does not hold in `-p` mode.** Same launch probe, `.mcp.json` dropped
in a fresh directory: the server started, with and without
`--dangerously-skip-permissions`, on a run that had no approval state to inherit —
no `enableAllProjectMcpServers` anywhere, empty `enabledMcpjsonServers`, no managed
settings file, and no `projects` entry for that path in `.claude.json`. So in
headless runs a directory can start a process merely by containing a file. The
interactive path was **not** tested and may well prompt; the point is that the
prompt is not what makes it safe.

## An MCP tool call has four timers, and the one that bites defaults to ~28 hours

From the Claude Code MCP documentation (`https://code.claude.com/docs/en/mcp`), read
while deciding whether a gateway `ask` may block the agent, and re-read 2026-09-23,
by which time the page had gained a fourth timer and a client feature. **Documented,
not measured** — the defaults below have not been probed in-container, and the
28-hour figure especially is worth pinning before anything depends on it.

| Timer | Scope | Default |
| --- | --- | --- |
| `MCP_TIMEOUT` | server **startup** | not stated in the docs |
| `MCP_TOOL_TIMEOUT` | per tool call, when no per-server `timeout` is set | ~28 hours |
| per-server `timeout` (ms, in the server's config entry) | per tool call | unset |
| first-response-byte, HTTP/SSE/WS servers only | per request | the greatest of 60 s, the server's `timeout` and `MCP_TIMEOUT` — "the 28-hour default of an unset `MCP_TOOL_TIMEOUT` doesn't enter that comparison" |
| idle — no response *and no progress notification* | per tool call, HTTP/SSE/WS/connector | **5 min** (30 min stdio; IDE and in-process exempt), `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT`, v2.1.187+ |

What follows, in the order it matters:

- The per-server `timeout` is a **hard wall-clock limit**, and **progress
  notifications do not extend it** — but they are **required against the idle
  timer**: a call that intends to sit quietly for more than five minutes needs them.
  Keepalive exists in this client; it buys idle time, never wall-clock time.
- **60 s is the floor a portable server has to fit inside** — the one number no
  configuration can lower. The first-byte timer is the greatest of 60 s, the server's
  `timeout` and `MCP_TIMEOUT`, so an unconfigured HTTP server gets exactly 60 s, a
  value below 60 cannot shorten it, and a server that intends to answer slowly must
  set `timeout`; there is nothing to set on the first-byte timer directly.
- Unset means ~28 hours, not "a sensible minute or two". Any design that blocks the
  caller and relies on the default to bound it hangs the agent for a day rather than
  failing — the failure mode arrives in someone else's config, not the author's.
- **One field settles the three that can be set.** A per-server `timeout` of at least
  1000 ms sets the wall clock, raises the first-byte timer to match, and (v2.1.203+)
  acts as a floor on the idle timeout.
- **Automatic backgrounding (v2.1.212+) is the real answer to blocking — in this
  client only.** "An MCP tool call in the main conversation that is still running after
  two minutes moves to a background task instead of blocking the session. Claude
  receives the task ID immediately and keeps working, and the result arrives as a task
  notification when the call settles." Threshold via
  `CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS`. **Not** applied to subagent calls, IDE servers,
  or non-interactive runs unless `CLAUDE_AUTO_BACKGROUND_TASKS=1`.
- **Elicitation is supported**, and a call waiting on an open elicitation dialog is
  explicitly *not* backgrounded — it blocks the session until the dialog closes.
- **Resumable Streamable HTTP (`Last-Event-ID`) is not documented for this client.**
  Nothing to build on.

**What Claude Code does when it gives up on a call (2026-12-28).** Measured on
Claude Code 2.1.358 with `MCP_TOOL_TIMEOUT=3000` against a loopback stand-in, one run
per revision:

- On protocol revision `2026-07-28`, it closes the connection at the timeout.
- On protocol revision `2025-06-18`, it posts `notifications/cancelled` and keeps the
  connection open until the process exits (13 s later in that run).

## Which MCP revision each agent CLI speaks, and what it does with 2026-07-28

Measured in a tier-1 container, one run per case unless said otherwise.

**Against a hand-written stand-in on loopback (2026-12-28).** It logged each request and
checked no header; it was not the gateway.

Claude Code 2.1.358 (`claude mcp list`, and `claude -p` with haiku):

- It opens with `server/discover` on `2026-07-28`, then sends `tools/list`. No
  `initialize`, no GET.
- Answered `-32022` with only handshake revisions listed, it goes on to `initialize`.
- `tools/call` carries `Mcp-Name` and, for an argument `owner` annotated with
  `x-mcp-header`, `Mcp-Param-owner`. "Grüße" went as the Base64 sentinel.
- A tool annotated under `items` was left out of its list, with a line on stderr.
- On a call, `-32020` made it list again and resend once; `-32602` in a 400 was shown to
  the model and not resent.
- With `ttlMs` 0 it sent one `tools/list` over three turns 20 s apart: 0 does not make it
  list again.
- It accepted a call result without `resultType`. A `tools/list` answer without one was
  not tried.

agy 1.6.4, not signed in, scratch HOME: `server/discover`, two OAuth discovery GETs
(answered 404) and `tools/list`. Both POSTs were on `2026-07-28` with
`X-Dockade-Sandbox`. Its tool calls, signed in, are below.

opencode 1.19.6 (`opencode mcp list`): `initialize` first, and never the new revision.

**Against the gateway itself (2026-12-29).** `tool-gateway/app.py` under the pinned
uvicorn and starlette on loopback (Python 3.13, where the image has 3.14), a stand-in
control plane and MCP server behind it, and a relay in front logging the `Mcp-*` headers
and the bodies. Claude Code 2.1.358, `claude -p` with haiku:

- `server/discover`, `tools/list` and every call went out on `2026-07-28` and were
  answered 200, with no `initialize`, GET or notification.
- It called an allowed tool with `owner` "Grüße". The server's schema annotates `owner`;
  the gateway's list does not, and no `Mcp-Param-*` header came.
- It called a tool held for approval, passed the token to `resume_tool_call` with
  `wait_seconds` 5, and got the result once the stand-in approved on the second claim.
- With `MCP_TOOL_TIMEOUT=3000` and a `wait_seconds` of 40 it closed the connection after
  3 s. The gateway had claimed four times by then and did not claim again in the seconds
  it was watched afterwards.

The review of this change ran the Python SDK's client, 2.4.1, against the same app on
loopback, in its `auto`, `2026-07-28` and `legacy` modes. All three worked, `legacy`
staying on `2025-06-18`. The client accepted the discover answer, the list, a server's
result carrying `_meta`, and an error result of the gateway's own.

**agy signed in, against the gateway (1.6.4, 2026-12-29).** On the reference machine, with
the image's gateway logging each request's method and headers: `server/discover`,
`tools/list` and four `tools/call`, all on `2026-07-28`, each call with its `Mcp-Name`, and
no `initialize` or GET on `/mcp`. An allowed call and one held, approved and resumed both
came back to the agent. It also sends `notifications/roots/list_changed`, several times a
session, which gets a 202: a 202 is no sign of the handshake.

## What Claude Code does with an MCP task

Measured on Claude Code 2.1.358 in a tier-1 container, one run per case. The extension is
`io.modelcontextprotocol/tasks`, on revision `2026-07-28`.

**Against a hand-written stand-in on loopback that answers every `tools/call` with a task**
(2026-12-28 and 2026-12-29, haiku, interactive sessions on a pty, `pollIntervalMs` 1000):

- *Who declares it.* An interactive session, on every request. `claude -p`, on none: there
  a task was refused as `Unsupported result type 'task' for tools/call`.
- *A finished task wakes an idle session.* It completed about 19 s after the turn had ended.
  The notification with the result was queued 12 ms after the poll that saw it, and the
  model started a new turn unprompted. `failed` did the same, with the error's message.
- *What the model sees of a started task:* its server task id, a local task id, and that
  `TaskStop` stops it. The `statusMessage` does not reach it.
- *Polling* starts within about 10 ms of the call. `tasks/get` and `tasks/cancel` carry the
  declaration and an `Mcp-Name` equal to the task id.
- *`TaskStop`* sent one `tasks/cancel` and no poll after it.
- *A subagent's call* waited, about 20 s, and returned the plain result.
- *Two calls answered with the same task id* became two background tasks, each polled and
  each given the result.
- *`--resume`* with the same server settings polled again about 0.5 s after connecting. With
  another `X-Dockade-Sandbox` value, as in a new container, it did not, and told the model
  the outcome is not known.
- *A server away* for 6 s was polled again by itself. One away for 20 s, and one for 90 s,
  was sent nothing more in the 5 to 6 minutes watched. About 5 minutes after the last answer
  the model was told that the client cannot follow the task, and that `/mcp` reconnects.

**Against the gateway itself** (2026-12-30): `tool-gateway/app.py` and the control plane's
own apps under the pinned uvicorn and Starlette on loopback (Python 3.13, where the images
have 3.14), and a stand-in tool server. The client was the binary with a throwaway config
directory and a dummy API key, its model a scripted stand-in for the Messages API, so this
shows what the client does and nothing of what a model makes of it.

- *Approved:* the call ran once, 2 s after the approval, and the result arrived as a task
  notification with nothing typed.
- *Denied:* the client shows a `completed` task whose result has `isError` as a failed one,
  with the result's text.
- *Stopped while waiting:* the card was withdrawn, and no request followed.
- *Client killed while waiting, then approved:* nothing ran in the 12 s watched.

Without the client, by hand: 12 polls and one `resume_tool_call` at once on each of 15
approved calls ran each call once, whichever won. On a kept-alive connection the poll that
claimed was answered in about 10 ms and the next poll served, with the call still running
for 2 s. SIGTERM during a 3 s call: uvicorn logged `Waiting for background tasks to
complete`, the call finished and was recorded, and after the restart the task ended saying
that the call may have run.

Not measured: agy's and opencode's tool calls against a server that offers tasks, and an
idle period over a minute.

## An `http` MCP server's `headers` reach the server on every request

Measured in a tier-1 container on 2026-11-20, Claude Code 2.1.329. A Python listener on
`127.0.0.1:18765` logged each request's headers, and then:

```
claude --mcp-config '{"mcpServers":{"probe":{"type":"http",
    "url":"http://127.0.0.1:18765/mcp",
    "headers":{"X-Dockade-Sandbox":"0123456789abcdef0123456789abcdef"}}}}' \
  -p 'reply with: ok'
```

Every request carried the header with its literal value: four POSTs and one GET to
`/mcp`. `claude-wrapper.sh` hands `/etc/claude-code/mcp-gateway.json` to the same
`--mcp-config` flag, so this is the path the sandbox id takes
(`claude-sandbox/tier-setup.sh` writes `X-Dockade-Sandbox` into that entry).

Why the value is written literally rather than as a `${VAR}` for Claude Code to expand:
the id is minted in tier-setup.sh's root phase and is in no environment the agent's
Claude Code inherits; and expansion has a blanking rule of its own. The docs list
specific credential variable names that read as empty in an MCP config (Claude Code's
own, the cloud providers', `HTTPS_PROXY`, `NPM_TOKEN`:
`https://code.claude.com/docs/en/mcp#credential-variables-that-read-as-empty`), and
anthropics/claude-code issue #100930 reports `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`
blanking values that look like credentials, as a 32-hex id may.

The probe shows the client half only. The whole chain (tier-setup mints an id, the
gateway relays it, a card shows the prefix that boot printed, and two sandboxes show
two) held on the reference machine on 2026-11-20, at commit 4f1db3d: two Claude
sandboxes from that commit's image printed `Sandbox id  -> c52e5e04` and `-> 6ede8175`,
each called a tool that held, and each card showed `sandbox <prefix>` with its own
sandbox's prefix. Whether the
id also reaches the shared config volume (a transcript, a debug log), where a sibling
could read it, is to be noted here when seen.

## Claude Code cuts an MCP tool description at 4096 characters up front, 16384 through tool search

Measured 2026-12-28 on Claude Code 2.1.358 (the version installed in the tier-1 image
at the time; `claude-sandbox/Dockerfile` installs `latest`). Observed in the
`/v1/messages` request body sent to a stand-in API, not read from binary strings.

Setup: the real binary (`~/.local/share/claude/versions/2.1.358`, not the wrapper)
under `env -i`, with a throwaway `HOME` and `CLAUDE_CONFIG_DIR` in `/tmp`,
`ANTHROPIC_API_KEY=dummy`, `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>`,
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, and
`-p hi --mcp-config <file> --strict-mcp-config --model <m> </dev/null` under
`timeout 60`. One Python `ThreadingHTTPServer` on that port played both sides: an
`http` MCP server at `/mcp` (`initialize`, `tools/list`) whose tools `t<n>` had a
description of exactly `n` characters, and the messages API (a canned SSE reply),
appending each `/v1/messages` body to a file. No proxy variables, no credentials, no
shared config volume, no model call. For the deferred route, the canned first reply was
a `tool_use` of `ToolSearch` with `select:mcp__gateway__t4096,...`; the next request
then carried the loaded tools with `defer_loading: true`.

Results:

- **Up front (`ENABLE_TOOL_SEARCH=false`):** 4095 and 4096 arrived whole; 4097, 5000,
  16384, 16385 and 20000 arrived as the first 4096 characters plus a 13-character
  `… [truncated]` marker (its first character is a single ellipsis), 4109 in all.
- **Through tool search (the default here; nothing in dockade sets
  `ENABLE_TOOL_SEARCH`):** the first request held no gateway tool at all; after the
  `ToolSearch` call, 4097, 16383 and 16384 arrived whole, and 16385 and 20000 were cut
  to 16384 plus the marker. Same on `claude-sonnet-4-5`, `claude-opus-5-6` and
  `claude-haiku-4-5`.
- **`CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH` overrides the cut:** set to `100` up
  front, descriptions were cut at 100 plus the marker. dockade does not set it.
- **Unit:** UTF-16 code units, not bytes. 4096 two-byte characters passed and 4097
  were cut; 2048 astral characters passed and 2049 were cut.
- **Parameter descriptions are not cut:** 20000 characters arrived whole on both
  routes.
- **Hostname vs. `127.0.0.1`:** a server addressed by the container's hostname instead
  of `127.0.0.1` (up front) was cut the same.
- **Trusted-URL exemption (not measured):** reading the earlier Claude Code 2.1.318
  binary showed the limit function returning
  `CLAUDE_CODE_MAX_MCP_DESCRIPTION_LENGTH ?? (deferred ? 16384 : 4096)`, with an
  `http`/`sse` server on a trusted URL uncut (`Infinity`). That exemption was not
  measured, and the gateway is not assumed to be on a trusted URL.
- **Not measured:** `alwaysLoad`, `ENABLE_TOOL_SEARCH=auto`, an interactive session, a
  claude.ai connector.

## A directory marketplace is used in place, and `settings.json` is the whole declaration

Measured in-container on Claude Code 2.1.236, with a fixture marketplace
(`.claude-plugin/marketplace.json` plus one plugin holding one skill) and a
throwaway `CLAUDE_CONFIG_DIR`. Four facts, each of which changed a design choice.

**A local path becomes a `directory` source, referenced in place.** `claude plugin
marketplace add /tmp/mkt/local-demo` recorded
`{"source":{"source":"directory","path":"/tmp/mkt/local-demo"}}` with
`installLocation` equal to that same path, and copied nothing into
`plugins/marketplaces/` (a *github* source is copied there: the
`claude-plugins-official` entry's source is `github`, though its copy on the reference
machine is a download, with a `.gcs-sha` and no `.git`). No network, no credential: the
add succeeded in a config dir holding no `.credentials.json`. `installLocation` being
the path as given is why the container path has to be the in-container one.

**Installing from a read-only tree works.** With the fixture `chmod -R a-w`,
`claude plugin install hello@local-demo` still succeeded — the tree is read, never
written. So `:ro` costs nothing.

**The CLI's only effect is two keys in user `settings.json`.** `marketplace add`
wrote `extraKnownMarketplaces`, `install` wrote `enabledPlugins`, both merged into
an existing file (a copy of this repo's baked template kept its `statusLine` and
`skipDangerousModePermissionPrompt`). `plugins/known_marketplaces.json` is derived
cache, not the declaration: hand-writing both keys and running a *session*
materialized it, after which `claude plugin details hello@local-demo` printed the
plugin and its skill inventory with no install ever run. The reconciliation happens
at **session** start — the `plugin` subcommands read the cache, so immediately
after hand-writing settings, `plugin list` and `plugin details` still say "not
found" while a session would load it fine. Both halves matter: settings alone are
sufficient, and the CLI is not a way to check that they are.

**The marketplace key is the manifest's `name`, not the directory name.** A
checkout at `dir-name-differs/` whose manifest said `manifest-name` was keyed
`manifest-name`. Plugin ids are `plugin@<manifest name>`, so deriving the key from
the directory yields an allowlist that silently matches nothing.

Failure modes, for a boot script that must not abort on one bad checkout: a missing
path and a directory without `.claude-plugin/marketplace.json` both exit 1;
re-adding an existing marketplace is idempotent and exits 0. And an `enabledPlugins`
id naming a marketplace that does not exist is **inert, not fatal** — a session with
`nope@unknown-marketplace` declared started and answered in 11s against 7s for the
same session without it, and triggered no fetch (nothing appeared in
`known_marketplaces.json`). Worth knowing because the opposite would have been
worse than an error: an unresolvable id that made Claude Code try to clone would
meet the proxy's hold-for-approval path. **The exception is an id of the official
marketplace**, `…@claude-plugins-official`, which has a session try to clone it (below).

**The official marketplace: what the opt-out stops and what it does not.** Measured
in-container on 2026-12-28, Claude Code 2.1.358, with every proxy variable pointed at a
loopback listener that logged each request and answered 403. Throwaway config dirs held
past-onboarding state and a dummy API key, and each start was the real binary in a PTY
from `script`, for 45 to 60 s, with the image's other hardening variables set. A system
git config rewrote github.com as `init-firewall.sh` does, to a name only the listener
answered. API hosts apart, the listener saw:

| `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL` | official id enabled in | requests |
| --- | --- | --- |
| unset | nothing | `downloads.claude.ai`, then a git clone of `anthropics/claude-plugins-official` at the rewritten URL |
| `1` | nothing | none |
| `1` | `--settings`, a project's `settings.json`, or the user one (one run each) | the git clone only |
| unset | `--settings` | `downloads.claude.ai` and the git clone |

- An enabled id is a clone by system git, not a download. With no rewrite it was a
  `CONNECT github.com:443`.
- A second start with the same config and the id enabled tried the clone again. The
  unprompted install did not try again: `.claude.json` had
  `officialMarketplaceAutoInstallNextRetryTime` two hours on.
- With the clone's answer delayed 60 s, the prompt was up and took typing meanwhile.
- A config first started with the variable set recorded
  `officialMarketplaceAutoInstallFailReason: "policy_blocked"`, and its next start with
  the variable unset requested nothing. Claude Code's docs say it does not resume;
  whether a much later start would is not measured.
- With a copy of a used volume's `plugins/` and the variable set, the `init` event of
  `claude -p` listed `session-report@claude-plugins-official`, with no such request.

Not measured: a clone approved at the git service or the proxy, and the plugin loading
after it on a new volume; a third start, or one after a held clone that expired.

**Its name is reserved.** Same version, with the variable set. `plugin marketplace add`
of a directory whose manifest names itself `claude-plugins-official` exits 1, the name
being reserved for GitHub sources in the `anthropics` organization, and `plugin install
x@claude-plugins-official` in an empty config dir exits 1 because the marketplace has not
been added.

## `--settings` is command-line scope: it outranks a project's `enabledPlugins: false`

Measured in-container on Claude Code 2.1.310, with the fixture marketplace of the
section above (one plugin, one skill), a throwaway `CLAUDE_CONFIG_DIR` and a launch
file holding `extraKnownMarketplaces` and `enabledPlugins`. Each run was `claude -p`
with `--output-format stream-json --verbose`, reading the `init` event's `plugins`.
That event is printed before the first API call, so a config dir with no
credentials is enough: the run then ends "Not logged in", having loaded everything.

**Loading.** A plugin enabled only in the file passed as `--settings <file>` loads,
and without the flag it does not. The user `settings.json` is unchanged afterwards:
the file is layered in, never written back.

**Two `--settings`: the last replaces the first.** `--settings <file> --settings
'{}'` loaded nothing, and `--settings '{}' --settings <file>` loaded the plugin.
They are not merged.

**Scope.** The file outranks every other settings scope:

| `hello@demo-mkt` enabled by | turned off by | loaded? |
| --- | --- | --- |
| user `settings.json` | nothing | yes |
| user `settings.json` | project `<repo>/.claude/settings.json` `false` | no |
| user `settings.json` | project `<repo>/.claude/settings.local.json` `false` | no |
| `--settings <file>` | project `<repo>/.claude/settings.json` `false` | **yes** |
| `--settings <file>` | project `<repo>/.claude/settings.local.json` `false` | **yes** |
| `--settings <file>` | user `settings.json` `false` | **yes** |

The file only wins per plugin: `enabledPlugins` merges across scopes. With
`hello@other-mkt: true` in user `settings.json` and `--settings` enabling
`hello@demo-mkt`, both loaded, whether or not user scope also registered
`other-mkt` (the cache already knew it).

`claude --settings <file> plugin disable --scope user` (and `--scope project`) exits
0 and writes `false` to that scope, saying "still enabled this session: --settings
keeps it on", and the next session loads the plugin anyway. The interactive
`/plugin` menu was not driven, but it writes the same scopes.

**Behind the prepends.** With `--settings <file> --mcp-config <file>
--strict-mcp-config` in front, `--version`, `plugin list`, `mcp list`, `plugin
marketplace list`, `update --help` and `--help` all exit 0. Appended instead,
`claude plugin list --settings <file>` fails with `unknown option '--settings'`.

**The cache stays shared.** A session started with the launch file wrote its
marketplace into the config dir's `plugins/known_marketplaces.json`, and `plugin
list` behind the file wrote an `installed_plugins.json` entry with scope "user"
(its `installPath` under `plugins/cache/` was never created; the plugin is read in
place). Two launch files over one config dir, as two siblings would have, each
session loaded only its own plugin, but afterwards `plugin marketplace list` showed
both marketplaces, and `plugin list` showed the other's plugin as disabled. A
launch file enabling `hello@other-mkt` without registering `other-mkt` loaded it,
through the cache the other session had written. In the fixture both paths are
visible to both sessions. Not measured: two real containers, where the cached
`/marketplaces/...` path resolves in the reader's own mount, so it reads that
container's checkout or nothing.

## A backslash-u escape typed into a tool parameter arrives as the character

Text meant to hold an escape as text (a backslash, `u` and four hex digits, as when a
change about bidi overrides names U+202E) does not survive every path the same way:

- **Claude Code's `Write` and `Edit`, and a Bash command**, a heredoc or a plain
  argument, decode it: the file gets the real character. Seen 2026-09-26 (U+0430 in a
  commit-message file written with `Write`), and three times on 2026-10-12, twice in a
  commit body written through a heredoc and once as raw characters in a fixture
  written with `Write`. Three 2026-09-19 cases, two commit messages and a PR body,
  came through a tool parameter or a quoted heredoc; which one was not recorded.
  Re-observed 2026-11-06 on Claude Code 2.1.319: an escape for U+0430 typed into
  `Write`, and into a Bash call as the quoted argument of `echo` and of `printf '%s'`,
  wrote the bytes `d0 b0`. Neither of those two decodes an escape in its argument
  (Bash's `printf` does in its format string), so the call arrived decoded.
- **The gateway's `create_pull_request` and `update_pull_request`** pass a single
  backslash through literally and a doubled one as two backslashes (2026-09-26, PR
  #160). So doubling fixes one path and breaks the other.
- **The task registry's `tasks__propose`** decoded one once (2026-11-05, task 270
  revision 1). A single observation, not a rule about the gateway.

Nothing failed any of those times; the intent and the bytes differed silently. What
works: spell a character as `U+XXXX` in prose, and where the escape itself must
appear, build the text in Python with `chr(92)` for the backslash and read the result
back. What caught every 2026-10-12 case was a scan of each changed file and of the
commit body, before anything was handed over. The command below is that scan, since
widened. It reports, by offset and code point, every character that `_hidden` in
`task-registry/export.py` counts, other than tab and newline, so a CR and a variation
selector are reported too. Tracked files also have a guard,
`tests/test_hidden_characters.py`; a commit body has only this. Run it from the repo
root, the body on stdin and the changed files as arguments. Clean means no output at
all: a traceback is a scan that did not run.

    git log -1 --format=%B | PYTHONPATH=task-registry python3 -c 'import sys, export; texts = [("body", sys.stdin.buffer.read().decode("utf-8"))] + [(f, open(f, "rb").read().decode("utf-8")) for f in sys.argv[1:]]; [print(n, i, hex(ord(c))) for n, t in texts for i, c in enumerate(t) if export._hidden(c) and c not in (chr(9), chr(10))]' <changed files>

## An MCP server container really does honour `HTTPS_PROXY` — and how to tell

Measured against `ghcr.io/github/github-mcp-server:v1.9.0` in `http` mode on an
internal network whose only reachable peer is the egress proxy. The interesting part
is the probe order, because most of the obvious checks prove less than they appear to.

**What the proxy log shows when it works.** A tool call that reaches GitHub leaves a
row naming the *server's* address, which is the only observation that distinguishes
"this server used the proxy" from "something on that network can":

```
{"decision": "allow", "host": "api.github.com", "port": 443,
 "client": "172.28.0.2", "reason": "allowed by rule (.github.com)", "central": true}
```

(When this was measured the servers' addresses were not yet pinned, and the server
took `172.28.0.2`, an address the tool gateway has held since. A server's address
today is its `ipv4_address` in `mcp-servers.yml`, or, for a server outside the
catalogue, in its own project's file.)

…and the tool returns `GET https://api.github.com/user: 401 Bad credentials`. **A 401
from GitHub is the success case**: it proves a full TLS round trip completed, so the
egress path can be verified with a deliberately bogus token and no real credential.

**Four probes, in increasing strength.** Each of the first three fails to answer the
question, which is why the order matters:

| Probe | Outcome | What it actually proves |
| --- | --- | --- |
| audit log, before any tool call | no rows | *nothing* — an idle MCP server makes no API calls |
| `curl https://api.github.com` from the network | could not resolve host | weak — only that the resolver has no upstream |
| `curl http://1.1.1.1` (literal, port 80) | `rc=7` at **0 ms** | strong — no route at all; DNS-independent |
| a real `tools/call`, then the log | row with the server's IP | the actual claim |

The 0 ms matters: an internal network has no gateway, so the kernel fails locally
rather than timing out. Same reasoning as `boundary-check.sh` probing a raw IP.

**"OAuth" means two unrelated things in this server, which is why the docs read as
contradictory.** `docs/oauth-login.md`: *"OAuth login applies to the **stdio** server
only. The remote server and the `http` command have their own authentication."* That
one is the server acting as an OAuth **client** to obtain a token for itself —
interactive, browser or device code, callback port, in-memory only. Separately, the
`http` server acts as an OAuth **resource** server: it advertises
`/.well-known/oauth-protected-resource/mcp` and verifies a bearer, which is what the
`WWW-Authenticate` below is doing and what `OAuth protected resource endpoints
registered` in its startup log means. `docs/host-integration.md` documents that
discovery dance only for GitHub's *hosted* remote server, so the self-hosted `http`
mode implementing it is undocumented rather than absent. Net effect: in `http` mode
the server never acquires a credential, only verifies one.

**Driving the server by hand needs three surprises handled.** In `http` mode it is an
**OAuth-protected resource**: an unauthenticated request gets `401` plus
`Www-Authenticate: Bearer resource_metadata=…/.well-known/oauth-protected-resource/mcp`.
The bearer is not *validated* locally, but it is **format-checked**, which is a third
refusal distinct from the two in the table below: a token that does not look like a
GitHub one is rejected with `bad request: Authorization header is badly formatted`
without anything reaching GitHub. So a dummy has to be well-formed —
`-H 'Authorization: Bearer ghp_0000…'` (36 characters after the prefix) proceeds where
`Bearer not-a-real-token` does not. It runs **stateless** — no `Mcp-Session-Id` is
issued, so no session header is needed and `tools/list` answers with no `initialize`
handshake at all. And replies arrive as **SSE** (`text/event-stream`), so the result is
a `data:` line, not a JSON body.

**`GITHUB_PERSONAL_ACCESS_TOKEN` is unused in `http` mode.** Settled with one valid
read-only PAT in the container's environment, varying only where the credential came
from — the audit log is what makes the first row unambiguous, since a local refusal
and a GitHub rejection both surface as "401":

| env token | `Authorization` header | Result | New audit row |
| --- | --- | --- | --- |
| valid | omitted | `Unauthorized` (HTTP 401) | **no** — never called GitHub |
| valid | bogus | `401 Bad credentials` *from GitHub* | yes |

So there is no env fallback, and when a bearer is present it **takes precedence** —
the valid env token was ignored in favour of a deliberately broken header.

**The upstream documentation says otherwise, and the code agrees with the
measurement.** PR github/github-mcp-server#1216 and the changelog both describe HTTP
mode as falling back to `GITHUB_PERSONAL_ACCESS_TOKEN` when no header is present.
`pkg/http/middleware/token.go` on `main` contains no such fallback: it parses the
`Authorization` header and returns 401 with `WWW-Authenticate` exactly when the header
is missing, and offers no static-token flag. The fallback was the original intent and
the docs were not updated — worth knowing before believing any account of this
server's auth that is not the middleware itself.

Two things follow, and both are favourable. A gateway fronting this server **must**
inject `Authorization`, because without it the server never reaches GitHub at all.
And the precedence runs the safe way round: a stale env credential cannot shadow the
token the gateway supplies. The container therefore needs no credential of its own,
which is why the env var was removed from `mcp-servers.yml` rather than kept as a
fallback — an ineffective credential slot still shows up in `docker inspect`.

## What `mcp-github` v1.9.0 actually exposes

Reproduce with `make mcp-tools SERVER=github`. Captured against
`ghcr.io/github/github-mcp-server:v1.9.0` with the catalogue's defaults
(`GITHUB_TOOLSETS=context,repos,issues,pull_requests`, `GITHUB_READ_ONLY=1`) and a
**dummy** `ghp_` token — enumeration never calls GitHub, so the whole tool surface is
readable before any credential is configured. A gateway can therefore build its roster
at startup without holding one.

**25 tools, every one `readOnlyHint: true` — and the flag is what does it.** Re-running
the same probe with `GITHUB_MCP_READ_ONLY=0` and nothing else changed returns **41
tools, 16 of them not read-only**, so `GITHUB_READ_ONLY` really filters in v1.9.0 rather
than being the silently inert flag it was through v0.32.0
(github/github-mcp-server#2156, fixed in v0.33.0 by #2208). The toolset selection is
not what produced the
read-only list. This is defence in depth and still not the boundary — the flag was
believed to work before, too.

**The 16 it removes are the ones that make "which governed path owns repo writes" a real
question**, because several reach ref-changing capability without ever speaking the git
wire protocol: `create_or_update_file`, `push_files`, `delete_file`, `create_branch`,
`update_pull_request_branch`, `merge_pull_request`, `fork_repository`,
`create_repository`. `merge_pull_request` is the awkward one — the ref moves
server-side, so a git proxy watching the wire never sees it. The rest are
`create_pull_request`, `update_pull_request`, `issue_write`, `sub_issue_write`,
`add_issue_comment`, `add_comment_to_pending_review`,
`add_reply_to_pull_request_comment`, `pull_request_review_write`.

**Four tools are dispatchers rather than operations**, two on each side of the flag:
`pull_request_read` takes a required `method` enum of nine values (`get`, `get_diff`,
`get_status`, `get_files`, `get_commits`, `get_review_comments`, `get_reviews`,
`get_comments`, `get_check_runs`), `issue_read` five (`get`, `get_comments`,
`get_sub_issues`, `get_parent`, `get_labels`), `pull_request_review_write` five
(`create`, `submit_pending`, `delete_pending`, `resolve_thread`, `unresolve_thread`)
and `issue_write` two (`create`, `update`). Anything keyed on the tool name alone
decides all nine together.

`make mcp-tools` surfaces these by printing any **required enum**, which is a broader
net than "dispatcher" and deliberately so — but the two are not the same thing, and
`add_comment_to_pending_review`'s `subjectType: FILE, LINE` is the case that shows it:
a parameter with two legal values, not one name standing for two operations.

**`owner` and `repo` are annotated `x-mcp-header` on 19 of the 25**, i.e. the server
accepts them as HTTP headers and not only as body fields. With the write tools exposed
it is **34 of 41** — so 15 of the 16 writes carry it too, and the annotation is not a
read-path convenience. The sole write-side exception is `create_repository`, which has
no `owner` to pin because it makes a repository rather than acting on one; nothing is
lost by it.

Whether a header *overrides* a conflicting body field is **not measured**, and that is
the whole question: 34 tools accepting a header means nothing if the body wins.
Overriding would let repo scope be pinned in the transport, for writes included, rather
than by validating arguments.

The six read tools with neither field — `get_me`, `get_teams`, `get_team_members`,
`search_code`, `search_commits`, `search_repositories` — are the ones no repo scoping
reaches at all, by either route.

**55% of the reply is icons**: 36.7 KB of a 67 KB payload, base64 PNG, two per tool
(light and dark). The share is per-tool rather than fixed overhead — the 41-tool reply is
113,844 bytes and still 55%. The result also declares `ttlMs: 0` and
`cacheScope: "public"` — the server's own answer to whether its list may be cached is no.

## `mcp-github` v1.9.0 → v1.12.2: lockdown was never on, and what else moved

Read from the upstream source and tool snapshots (`pkg/github/__toolsnaps__/`) at both
tags, not measured against a running container.

**`GITHUB_LOCKDOWN_MODE` was inert on v1.9.0.** In http mode the effective flag was
`d.lockdownMode && ghcontext.IsLockdownMode(ctx)` (`pkg/github/dependencies.go`) — the
server setting AND a per-request `X-MCP-Lockdown` header, which nothing in dockade sends.
v1.10.0 (github/github-mcp-server#3112) made it `||`, so the server setting is an upper
bound on its own. It is the same shape as the read-only flag through v0.32.0: set,
documented, and doing nothing. The consequence of the bump is that lockdown turns ON —
public-repo content from authors without push access is filtered from results.

**Tool surface within `context,repos,issues,pull_requests`**, from the snapshots:

- two new write tools in the snapshots: `update_issue_comment`, and
  `delete_repository`. The latter completes only through a multi-round-trip
  elicitation read from `req.Params.InputResponses`, which the gateway does not relay
  (it sends `name` and `arguments`, nothing else), and needs the `delete_repo` scope —
  and the running server does not list it at all (below);
- `merge_pull_request` gains optional `expectedHeadSha` (GitHub rejects the merge if the
  head moved); `issue_write` gains `parent_*` for atomic sub-issue creation;
  `create_or_update_file` gains `allow_symlink_write`, and symlink writes now need it;
- no dispatcher's `method` enum grew. `pull_request_read`, `issue_read`,
  `pull_request_review_write` and `issue_write` keep the operation sets listed above.

**With `GITHUB_MCP_TOOLSETS=all` and `GITHUB_MCP_READ_ONLY=0`** — measured with `make
mcp-tools SERVER=github` on v1.12.2: 90 tools, 34 not read-only. Against the snapshots:

- `delete_repository` is NOT listed. The server withholds it here — the snapshot has
  it, the running server does not offer it — so it is absent rather than merely
  unable to complete. The three reaction removals are absent too: they are in the
  granular toolsets, which `all` does not include;
- new write tools that ARE listed: `update_issue_comment`, and from a new Governance
  toolset `create_repository_ruleset` and `custom_properties_write`, beside
  `custom_properties_read` and `repository_ruleset_read` — the last a new
  dispatcher, five read methods under one name;
- `projects_write` gains `create_project_view`, `update_project_view` and
  `delete_project_view`, so a rule written for it on v1.9.0 now also decides deleting
  a project view; `projects_get` and `projects_list` gain view reads;
- the two notification-subscription tools now declare `destructiveHint: true`.

**Per-call OAuth scope challenges (v1.11.0) do not apply to a PAT.** The middleware acts
only on `gho_` OAuth tokens. The classic-PAT tool filter still skips itself when the
scope lookup fails, so the gateway's dummy `ghp_` enumeration is unaffected; a real
classic PAT is filtered under the rewritten visibility rules, a fine-grained one not at
all.

**The server's new request-body cap is 5 MiB** (github/github-mcp-server#3111), above
the gateway's own, so the gateway's stays the one a caller meets.

## A stateful MCP server talks back on a call's stream

Measured by 2026-11-21 in the tier-1 sandbox, against the reference Python SDK (PyPI
`mcp` 2.3.0, `MCPServer`, streamable HTTP, stateful, on loopback).

**A tool that elicits sends the request on the call's own stream and waits.** A tool
calling `ctx.elicit(...)` sent `elicitation/create`, carrying id 1, on the `tools/call`
POST's SSE stream, then held the call open until the client answered. It did so even
when the client had declared no elicitation capability. With no answer the call hung.
POSTing a JSON-RPC error back for that id, in the same session, made the server end
the call at once with an error result.

**Not every server request comes that way.** The SDK sends `sampling/createMessage` to
the standalone GET stream instead. A stateless server (`stateless_http=True`) refuses
elicitation at once with "this transport context has no back-channel".

**The SDK keys each POST's response stream by request id.** With two overlapping
`tools/call`s in one session both carrying id 1, one result was lost and its call
hung, although the tool ran. With ids 1 and 2, both returned. The spec forbids a
requestor reusing an id within a session.

**The SDK's SSE replies ping every 15 s**, so a call whose response never comes keeps
its stream busy, and a per-read timeout never fires on it.

## A stateful MCP server refuses a request without its session

Measured 2026-11-21 in the tier-1 sandbox, against the reference Python SDK (PyPI `mcp`
2.3.0, `MCPServer`, streamable HTTP, on loopback).

- **Stateful**, `tools/list` with no `Mcp-Session-Id` got **400**, JSON-RPC -32600
  "Bad Request: Missing session ID". `initialize` got 200 with an `mcp-session-id`
  header, and `notifications/initialized` under it 202. A request under an unknown or
  DELETEd session got **404**, "Session not found".
- **Stateless** (`stateless_http=True`), `tools/list` answered 200 with no session, and
  `initialize` returned no session id.

The spec says a server SHOULD answer a sessionless request with a 400, not that it
must, so another server may refuse it another way.

## The reference SDK's servers and MCP revision 2026-07-28

Measured 2026-12-29 in the tier-1 sandbox (Python 3.13.5) on loopback, against the
reference Python SDK's streamable-HTTP server, PyPI `mcp` 2.4.1 and 1.30.0, its own
`Host` check off. One tool annotated a string and an integer argument with
`x-mcp-header`. The requests came from the gateway's modules (`discovery.reconcile`,
`execute._run`) except where curl is named.

- **2.4.1, stateful:** `tools/list` with no session got 400, and the same request in the
  envelope of 2026-07-28 got 200 with no session. Calls in the envelope got 200, their
  arguments "Grüße" with a line break and a forged header after it, and text shaped like
  the Base64 marker, each arriving as sent. `42.0` with the header `42` was accepted.
- **2.4.1, stateless:** the request with no envelope got 200, for the list and for calls.
- **1.30.0, stateful:** the envelope got 400, then `initialize` and a session worked. Its
  refusal is JSON-RPC -32600 "Bad Request: Missing session ID" under the id
  `"server-error"`, not the request's (curl).
- **2.4.1's refusals** (curl) carry the request's id, as `application/json`: a missing
  `Mcp-Param-*` header 400 with -32020, an unknown version 400 with -32022 and
  `supported` `["2026-07-28"]` alone, though it serves the handshake too, and an unknown
  method 404 with -32601.

No server that speaks only 2026-07-28 was tried.

## What one tool reply costs the tool gateway in memory, by shape

The figures behind the tool gateway's settable memory cap (DESIGN.md, "Resource limits —
blast radius, not boundary"): its servers' replies decide what it holds, and the same
size costs very different amounts depending on what the reply is made of. Measured
2026-11-25, while the reply size cap was being planned.

**Over the gateway's whole path, with tracemalloc in the container.** The 2026-11-25
path figure below was taken before later changes to the read and reply path (when
`execute._run`, `outcomes._wire`, and `app.py` each encoded the result separately). At
the 16 MiB reply cap (`GATEWAY_REPLY_MAX`'s default):

- 16 MiB of base64 text peaked at about **73 MiB**, plus the 16 MiB raw read;
- 16 MiB of small JSON values (lists, objects, numbers) peaked at **420–440 MiB**, past
  the 256m default of the time, and not the costliest shape (below).

Re-measured 2026-12-23 in the container (Python 3.13.5, `tracemalloc`, 16 MiB of base64
text from fresh-bytes streams that keep no copy of the input) across the path as it now
is — `discovery.read_reply`, `execute._run` (one `protocol.encode`, returning a
`protocol.EncodedResult`), `outcomes.record` (hashing those wire bytes, with both log
paths off), and `app.mcp` (`protocol.encode` splicing the bytes verbatim into the
envelope) — before and after releasing the bytes/line references and encoding once:

- `read_reply` whole-body (`application/json`): **48.00 MiB (3.00x)** before,
  **32.00 MiB (2.00x)** after;
- `read_reply` SSE (trailing blank line): **64.08 MiB (4.00x)** before,
  **32.10 MiB (2.01x)** after;
- `read_reply` SSE (no trailing blank line): **80.07 MiB (5.00x)** before,
  **32.10 MiB (2.01x)** after;
- `read_reply` SSE-framed (`application/json`): **80.01 MiB (5.00x)** before,
  **48.03 MiB (3.00x)** after;
- end-to-end whole-body (`application/json`): **52.02 MiB (3.25x)** before,
  **52.02 MiB (3.25x)** after (the single `protocol.encode` sets the floor);
- end-to-end SSE (trailing blank line): **64.09 MiB (4.01x)** before,
  **52.02 MiB (3.25x)** after;
- end-to-end SSE (no trailing blank line): **80.08 MiB (5.01x)** before,
  **52.02 MiB (3.25x)** after.

**The costliest shapes found, for one full 16 MiB reply.** Measured 2027-01-01 in the
container (Python 3.13.5; the image runs 3.14, not measured) from `read_reply` through
`execute._run` to the final `protocol.encode`, with the outcome row stubbed and the
rejection text and the card's view bounded as they are built (below). Every reply held
one emoji, which makes Python keep a string holding it at 4 bytes a character. The first
figure is the `tracemalloc` peak plus the 47 MiB idle below; the second is the measuring
process's own peak resident size, which began at about 40 MiB, the same within 1 MiB over
at least three runs:

| Shape | `tracemalloc` + idle | process peak |
|---|---|---|
| lists nested 200 deep, `[[[…]]]`, repeated | 876 MiB | 901 MiB |
| `1e15` repeated in an array, as a non-object `structuredContent` from a server on revision 2026-07-28 | 837 MiB | 785 MiB |
| one-key objects nested 200 deep, repeated | 763 MiB | 751 MiB |
| empty content blocks, `{},{},…`, of a call run before its card (`execute._run_first`) | 563 MiB | 522 MiB |
| plain text | 255 MiB | 231 MiB |

The cost is linear in the reply's size: the first four measured the same within 1 MiB at
an eighth of the cap, times eight. `1280m` is the smallest 128m step that keeps the
highest reading under 75%. "Costliest" is of the shapes tried, not a proof.

Two places once expanded a reply past what parsing it costs, by writing text for all of it
and cutting afterwards or not at all:

- `execute._view`, the card's view of a call run first, named every block before it cut
  the text, and a 3-byte `{},` is named in 19 characters. The empty blocks above peaked
  at **1219 MiB** with idle, 1248 MiB for the process, before it stopped at the cut.
- `execute.parse_call` formatted a server's rejection whole, and Python's repr writes a
  DEL byte as four characters. 16 MiB of them and one emoji peaked at **1023 MiB** with
  idle, 934 MiB for the process, before `execute.REJECTION_SHOWN`.

**One server's tool listing, by shape,** at its own 1 MiB cap (`discovery.LISTING_MAX`).
Measured 2027-01-02 in the container (Python 3.13.5; the image runs 3.14, not measured),
through the real dial over loopback: three discovery rounds, each with the last one's
listing still held, then one agent's `tools/list` in revision 2026-07-28, built between
rounds and encoded. The server's name was 63 characters, the longest allowed, since every
served entry repeats it, and its tool was ruled `ask`. Columns as above, one run each:

| Shape | `tracemalloc` + idle | process peak |
|---|---|---|
| `{"name":"t"}` repeated, one emoji | 329 MiB | 253 MiB |
| the same with an emoji in each entry | 179 MiB | 163 MiB |
| a description that is a list of one string, an emoji and then DEL bytes | 156 MiB | 161 MiB |
| lists nested 200 deep under `items` | 143 MiB | 133 MiB |

The first is the costliest because the gateway puts its approval notice before each
entry's description: 1 MiB is served as 23 MiB. Without idle it is 282 MiB, within the
quarter of `1280m` (320 MiB) that the costliest call leaves free. At a 2 MiB cap it is
563 MiB, 610 MiB with idle, which with that call would pass the limit. A `tools/list`
built during a round, beside a new listing not yet published, costs somewhat more:
324 MiB without idle, measured while the cap was being planned, and 325 MiB in a second
measurement at full size with the session layer stubbed, which gave the same 282 MiB
between rounds. With the costliest call that adds up to about 1,200 MiB, still under the
limit.

**`json.loads` alone, by shape,** as a multiple of the reply's size: about **2x** for
long strings such as base64, **5–9x** for numbers in a list, **21–25x** for small
objects or empty lists and objects side by side, and **37–44x** for the same nested in
chains (added 2027-01-01). At most about 90 bytes of parse per structural character
(`{ [ , :`).

**Under docker stats, one large result.** The gateway sat at **47 MiB** idle, and after
brokering a 19.5 MB attachment result (19.5 MB left it, by docker stats' net I/O) it
stood at **86.6 MiB** and stayed there: about 2x the result. That was before the 16 MiB
cap, which now refuses a reply that size.

## What mcp-github costs in memory, by response shape

Measured 2026-12-19 on the reference machine (Linux `6.18.58.1-microsoft-standard-WSL2`
x86_64, Docker 29.1.3, cgroup v2 `systemd` driver) against
`ghcr.io/github/github-mcp-server:v1.12.2`
(`sha256:508a0857ec762b1ab1cece29193345b501fab1dd9d1228a7b617062954cecac6`) with
`GITHUB_TOOLSETS=context,repos,issues,pull_requests`, `GITHUB_READ_ONLY=1`,
`GITHUB_LOCKDOWN_MODE=1`, `HostConfig.Memory=268,435,456` B (`256 MiB`), `memory.max`
equal, and `memory.swap.max=0`.

**Method: kernel `memory.peak` and `memory.events`, not `docker stats`.** `docker stats`
polls current memory once a second, so a Go binary's brief spike while marshalling a
large JSON reply can fall between samples and read low. Each probe ran through
`tool-gateway` from a single container on `sandbox-net` (after a warm-up call) against a
freshly recreated `mcp-github` container — giving a fresh cgroup without needing root to
reset `memory.peak` (which is root-owned `0644` on this kernel) — and verified
`/proc/<pid>/cgroup` against `CgroupDriver`, `StartedAt` unchanged, `oom_kill`, and
`tool-gateway`'s `RestartCount`.

**Surface.** Gateway `tools/list` exposed nine `mcp-github` tools: `actions_get`,
`actions_list`, `create_pull_request`, `get_file_contents`, `get_job_logs`,
`list_commits`, `pull_request_read`, `search_pull_requests`, and `update_pull_request`.
`get_job_logs` was reachable on the surface and left unprobed (no egress grant for its
blob-storage host); `list_commits`, `actions_list`, and `actions_get` return minimized
pages far below the file and diff probes, and tools off the gateway surface (such as
`get_repository_tree` and `search_repositories`) cannot reach `mcp-github`.

**Idle baseline.** Initial idle `memory.peak` was **8,749,056 B** (`8.34 MiB`;
`memory.current` **7,766,016 B**, `7.41 MiB`). Across the nine fresh containers started
before P1–P9, idle `memory.peak` ranged from **7,979,008 B** (`7.61 MiB`) to
**9,101,312 B** (`8.68 MiB`).

**Probes.** Every probe completed with `StartedAt` unchanged, `oom=0`, `oom_kill=0`,
`mcp-github` restarts `0`, and `tool-gateway` restart delta `0`:

| Probe | Shape (upstream size) | Outcome | Gateway reply (wire / text) | `memory.peak` |
| --- | --- | --- | --- | --- |
| P1 | `get_file_contents`, text file just under 1 MiB (~996 KB) | `ok` | 1,005,381 B / 81 B (inline embedded `resource`; `text=` summed `type: "text"` only) | **20,889,600 B** (19.92 MiB, 7.8%) |
| P2 | `get_file_contents`, text file just over 1 MiB (~1.05 MB) | `tool_error` (`unsupported content encoding: none`) | 279 B / 191 B | **10,792,960 B** (10.29 MiB, 4.0%) |
| P3 | `get_file_contents`, absent path on large tree (`matchFiles` recursive tree fallback) | `tool_error` (not found) | 211 B / 122 B | **68,034,560 B** (64.88 MiB, 25.3%) |
| P4 | `get_file_contents`, directory at 1,000-entry API cap | `ok` | 648,238 B / 614,364 B | **16,588,800 B** (15.82 MiB, 6.2%) |
| P5 | `search_pull_requests`, bot-authored PRs, `perPage=100` (full bodies) | `ok` | 3,426,007 B / 3,189,040 B | **43,454,464 B** (41.44 MiB, 16.2%) |
| P6 | `pull_request_read` `get_files`, 12,989-file PR, `perPage=100` | `ok` | 84,165 B / 76,539 B | **11,403,264 B** (10.88 MiB, 4.2%) |
| P7 | `pull_request_read` `get_diff`, small PR diff (~159 KB) | `ok` | 164,008 B / 159,227 B | **11,296,768 B** (10.77 MiB, 4.2%) |
| P8 | `pull_request_read` `get_diff`, large PR diff (~14.2 MB, under 16 MiB cap) | `ok` | 15,068,084 B / 14,227,955 B | **122,556,416 B** (116.88 MiB, 45.7%) |
| P9 | `pull_request_read` `get_diff`, PR diff past 16 MiB cap (~16.4 MB raw, ~17+ MB JSON-escaped on wire; cut at `16,777,216 B`) | `tool_error` (gateway `too-large`) | 248 B / 159 B | **167,677,952 B** (159.91 MiB, 62.5%) |

**Slope and firing ceiling (extrapolated).** Every probe stayed under 75% of the `256m`
cap (`192 MiB`), so `256m` was kept for v1.12.2. Above the ~8–9 MiB idle baseline, diff
handling adds roughly **8–9.5x** the diff's byte size (`+108.8 MiB` for the `14.2 MB` /
`13.57 MiB` diff in P8, where JSON escaping grew the wire reply from `14,227,955 B` to
`15,068,084 B`; `+151.7 MiB` in P9 while streaming a ~`16.4 MB` raw diff whose
JSON-escaped reply passed `16 MiB` and was cut). Linearly extrapolated, `256m` fires
around **25–31 MiB** of diff — above the gateway's 16 MiB `GATEWAY_REPLY_MAX` ceiling
and below GitHub's served limit.

**Reachability and lockdown.** `get_file_contents` cuts off inline content at GitHub's
1 MiB Contents API threshold rather than falling back to the raw media type (`P2`);
even a tiny `not found` reply can still spike to ~65 MiB when the `matchFiles` fallback
parses a large recursive tree (`P3`). For diffs, GitHub refuses a 12,989-file PR with
HTTP 406, while a 41-file PR has been observed serving a 93.7 MB diff. Under
`GITHUB_LOCKDOWN_MODE=1`, public-repo PR content passes for trusted bots, authors with
push access, private repos, and the viewer, and **errors** for third-party authors
outside those cases (the permission lookup returns 403 before the viewer check).

**v2.4.1, measured 2026-12-28: the same probes peaked 1.3 to 2.3 times as high, and `256m`
fired.** Same machine, method and targets, with `GITHUB_READ_ONLY=0`,
`GITHUB_LOCKDOWN_MODE=1` and
`GITHUB_TOOLSETS=context,repos,issues,pull_requests,actions`, against
`ghcr.io/github/github-mcp-server:v2.4.1`
(`sha256:7eae7f2c66ead4304e5695676cdcb17469fbf3eaa557c1fcb664adb934af7bf6`) at
`memory.max` 268,435,456 B and `memory.swap.max=0`. Idle `memory.peak` before the nine
probes ranged from **23,113,728 B** (22.04 MiB) to **28,516,352 B** (27.20 MiB), about
three times v1.12.2's. `tool-gateway` did not restart.

| Probe | Outcome | Gateway reply (wire / text) | `memory.peak` |
| --- | --- | --- | --- |
| P1 | `ok` | 1,005,381 B / 81 B | **47,931,392 B** (45.71 MiB, 17.9%) |
| P2 | `tool_error` (`failed to inspect repository file`; see below) | 186 B / 98 B | **24,928,256 B** (23.77 MiB, 9.3%) |
| P3 | `tool_error` (not found) | 210 B / 122 B | **97,386,496 B** (92.88 MiB, 36.3%) |
| P4 | `ok` | 648,237 B / 614,364 B | **37,093,376 B** (35.38 MiB, 13.8%) |
| P5 | `ok` | 3,426,049 B / 3,194,959 B | **57,987,072 B** (55.30 MiB, 21.6%) |
| P6 | `ok` | 84,164 B / 76,539 B | **25,878,528 B** (24.68 MiB, 9.6%) |
| P7 | `ok` | 164,007 B / 159,227 B | **26,378,240 B** (25.16 MiB, 9.8%) |
| P8 | `ok` | 15,068,083 B / 14,227,955 B | **250,806,272 B** (239.19 MiB, 93.4%) |
| P9 | OOM-killed (1 `oom` event); the gateway lost the connection | 267 B / 179 B | none: `mcp-github` restarted, so its readings were discarded |

**Why the cap rose.** The rule both runs were read by is that every probe whose reply is
within the gateway's 16 MiB limit stays under 75% of the cap, and the cap otherwise rises
to the smallest 128m step where that holds. P8 broke it at `256m`, at 93%. P9 is outside
the rule by that size: its raw diff is under 16 MiB, but its JSON-escaped reply is over,
and the gateway refuses it. Its OOM is recorded, not counted. The next step is `384m`,
whose 75% is 301,989,888 B.

**At `384m`, measured the same day: P1, P2, P8 and P9 all stayed under 75%, the highest at
67%.** P3 to P7 were not repeated: they had peaked at 36% or less of `256m`. Same
image digest and environment, `memory.max` 402,653,184 B and `memory.swap.max=0`, a fresh
container per probe, `oom_kill` 0 and no restart. Idle `memory.peak` was 23,154,688 B to
27,131,904 B. P8 and P9 ran twice:

| Probe | Outcome | `memory.peak` |
| --- | --- | --- |
| P1 | `ok` | **43,151,360 B** (41.15 MiB, 10.7%) |
| P2, by commit rather than tag | `ok`, a `resource_link` | **26,406,912 B** (25.18 MiB, 6.6%) |
| P8 | `ok` | **270,426,112 B** (257.90 MiB, 67.2%), then **187,895,808 B** (179.19 MiB, 46.7%) |
| P9 | `tool_error` (gateway `too-large`) | **259,940,352 B** (247.90 MiB, 64.6%), then **243,798,016 B** (232.50 MiB, 60.5%) |

**One reading of a large diff is weak evidence.** The same P8 diff peaked at 251 MB in the
`256m` container, and at 270 MB and 188 MB in two fresh `384m` ones, and the larger P9
diff peaked below P8's highest. So a slope per diff byte taken from one reading (P8's
`256m` reading gives 15.9x) does not predict the next. The two `384m` readings of P8 lie
82.5 MB apart, more than the 31.6 MB left between the highest and the 75% line, so a later
run could cross that line. No diff of exactly 16 MiB was measured: P9's is about 16.4 MB
raw, and its reply passes 16 MiB once JSON-escaped. The v1.12.2 figures above, slope
included, are single readings too.

**Where the extra memory probably goes, read from source at both tags and not
profiled.** v2.x's diff handler returns the diff twice, as the text block and as typed
output. The Go SDK marshals the typed copy into structured content, and the server
then drops it for a client on a protocol older than 2026-07-28, which the gateway is to a
server that answers it without a session.
v1.12.2 returned the text alone.

**The v1.12.2 run's environment line above contradicts its own surface.** It records
`GITHUB_READ_ONLY=1` and four toolsets, but `create_pull_request` and `actions_get` were
on the surface, which that environment would not list. On 2026-12-28 the live
v1.12.2 container had the environment given for v2.4.1 here, so that is most likely what
the 2026-12-19 run had too.

## `mcp-github` v1.12.2 → v2.4.1: what moved, and what still holds

Measured 2026-12-28 on the reference machine through a script run from the host, against
`ghcr.io/github/github-mcp-server:v2.4.1`
(`sha256:7eae7f2c66ead4304e5695676cdcb17469fbf3eaa557c1fcb664adb934af7bf6`), with v1.12.2
read first as the control. "Live settings" are `GITHUB_READ_ONLY=0`,
`GITHUB_LOCKDOWN_MODE=1` and
`GITHUB_TOOLSETS=context,repos,issues,pull_requests,actions`. What was read from upstream
instead says so. Memory is in the section above.

- **Read-only still filters.** With the catalogue's defaults, 26 tools, every one
  `readOnlyHint: true`.
- **Lockdown still filters.** A public PR by `github-actions[bot]` passed on both
  versions. One by an author without push access errored on both, on the collaborator
  permission lookup (403).
- **The surface grew by two.** Under the live settings, 46 tools became 48, 19 of them
  not read-only, and none went. New are `ui_get` (read-only) and `update_issue_status`
  (a write). Neither has a rule, so the gateway denies both.
- **Two schemas moved,** `issue_write` and `pull_request_review_write`, and no
  `readOnlyHint` did. By the upstream snapshots, the first gains an optional `status` and
  the second an optional `resolutionReason`. Neither tool has a rule here.
- **The gateway's report** named no rule for a tool the server lacks. The live store held
  9 rules for this server, all for listed tools, and its one pin, on
  `create_pull_request`, had not moved.
- **Header annotations and calls.** `x-mcp-header` is on all 82 `owner` and `repo` fields.
  The gateway sends no `Mcp-Param-*` header to a server that answers without a session,
  as this one does, and `get_file_contents` and `list_commits` succeeded through it. So
  v2.0.2's check that such headers equal the body (github/github-mcp-server#3454, read)
  does not refuse a call without them. That check also bears on whether a header can
  override the body, which was not measured.
- **The server issues no session and serves the gateway no output schema.** It answered
  `tools/list` sessionless, with `outputSchema` on none of the 48 tools. v2.0.0
  advertises them only to clients on protocol 2026-07-28 or later (read).

**A file over 1 MiB now comes back as a link, but not through an annotated tag.** Given
the commit in `sha`, `get_file_contents` returned "too large to display", a download URL
and a `resource_link` block, where v1.12.2 gave a tool error. The gateway serves no
`resources/*`, so a session cannot follow the link itself, only the URL. Given an
annotated tag's name in `ref`, the same file failed: "failed to inspect repository file:
Invalid object requested. SHA must identify a commit or a tree." All through the gateway;
the link came back again in the `384m` run, with the commit given in `ref`. A file under
1 MiB read fine at the same tag. Read from source at v2.4.1: the server resolves the name
to the tag object's own SHA, does not follow it to the commit, and hands it to the Git
Trees API, which it asks only when the contents reply carries no content. A lightweight
tag points at the commit itself, so it should not fail; that was not tried.

**Also changed upstream, read and not measured:** `owner` and `repo` holding URL
delimiters, escapes, whitespace or dot segments are refused before any API call (v2.4.1,
#4126). `get_secret_scanning_alert` and `list_secret_scanning_alerts` gain an optional
`hide_secret`, and new alert, auto-merge and automation write tools exist.

**Not measured:** any toolset outside the live ones, so neither those tools nor their
schemas; `get_commit` and `list_releases`, which are off the gateway's surface; and
whether a pin on `get_job_logs` survives the bump, since the live store has none. That
tool's schema digest did not move.

## What a sandbox session and a cold build actually cost

Two sets of figures DESIGN.md used to carry inline, where they were both evidence for a
decision and a number waiting to rot. The decisions they justify — a modest memory
default plus a per-workspace override, and no Docker layer cache in CI — are in
DESIGN.md; these are the measurements behind them, taken on the reference machine
(15 GiB, WSL2).

**A tier-1 session peaks nowhere near its cap.** A measured session — linters, a
68-test project suite, ~25 compiles — peaked at **353 MB** against a 4g default. The
agent process is not what needs the headroom; a `tsc`, `jest`, `cargo` or language
server on a large tree is, which is why the cap is a launch-time override rather than a
number sized for the worst case. Tier 2 is lower still on the merits: opencode is a
thin client and the tier has no egress, so `npm install` / `pip install` cannot fetch,
and its workload cannot grow the way tier 1's can.

**The cold build is minutes, not tens of minutes.** ~**2m 22s** total with no cache: 19s
for the compose services, 68s `claude-sandbox`, 54s `opencode-sandbox`. That is the
number that settled the CI cache question — the estimate that would have justified
diverging CI from `make verify-build` was 5–15 minutes. Image sizes from the same run:
both sandbox tiers ~**1.2 GB**, the services **142–255 MB**. Both tiers were large for
the same reason, and it is the toolchain they share from `sandbox-common` rather than
anything about what either tier is allowed to do. Tier 1 has since gained a browser,
measured in the next section.

## Chromium in the tier-1 image: what it costs, and what it calls

Measured 2026-09-30 on the reference machine. The shell measured was
`154.0.8037.57-1~deb13u1`; the full browser came from the same archive the same day.

**Size.** Each Debian package installed as one layer on top of the existing 1.20 GB
`claude-sandbox`: `chromium` adds **701 MB** (42s to build the layer),
`chromium-headless-shell` **542 MB** (31s). The image this repo builds with the shell
came out 543 MB over the one without. In `antigravity-sandbox` (2026-12-13,
`156.0.8078.129-1~deb13u1`), the same `chromium-headless-shell` layer measured **552 MB**
in `docker history`. The gap is smaller than the names suggest, most
likely because most of either is the engine and the libraries they share. What the
extra 160 MB buys is the current headless mode: Chrome 132 removed the old one from
the browser, and it survives only as the separate headless-shell build, which Debian's
package description calls the "old headless shell"
([Chrome's announcement](https://developer.chrome.com/blog/removing-headless-old-from-chrome)).
It is not abandoned — it is built for every Chrome release, it gets the same Debian
security updates (one source package), and Playwright uses its own pinned copy of it
for headless runs by default — but it is a separate implementation from the browser an
operator runs. Both logged a screenful of D-Bus connection errors on every run we made
(there is no bus in the container) without being affected by it.

**Under the launcher's limits, either build leaves most of the budget.** Inside a
sandbox started by `run-claude-sandbox.sh` (no capabilities, `no-new-privileges`, 4 GiB
with no swap, 512 pids), with the browser holding the control-plane UI open — every
module loaded — and `make test` running:

| Build | Threads | Processes | PSS | Container anon, peak |
| --- | --- | --- | --- | --- |
| `chromium` | ~110 | 9 | 391 MiB | 216 MiB |
| `chromium-headless-shell` | 69 | 7 | 199 MiB | 129 MiB |

The rows are not quite like for like: the full browser ran with the quieting flags
listed below and the shell with none, though the full browser's one unflagged run came
out much the same (113 threads in 9 processes). Claude Code adds 13 threads of its own;
with it and the full browser the container peaked at **139 of 512** tasks. The pids
limit counts threads, so what would reach it is concurrent browsers: with Claude Code
and `make test` holding about 24, seven shells fit and an eighth would not, four full
browsers and not a fifth. PSS came out higher than everything the container was
charged, most likely because it counts the browser's share of its mapped binary, whose
page cache the kernel had charged to an earlier container that loaded it first. The
anon column is the whole container, `make test` included, Claude Code not.

**Full Chromium calls Google at start, and flags do not stop it.** Through `https_proxy`
each call is a held request — `www.google.com`, `update.googleapis.com`,
`redirector.gvt1.com` and `clients2.google.com` arrived as approval cards on the first
run. With the standard quieting flags (`--disable-background-networking`,
`--disable-component-update`, `--disable-sync`, `--disable-default-apps`,
`--disable-domain-reliability`, `--no-first-run`, `--metrics-recording-only`) its netlog
still names `accounts.google.com`, `android.clients.google.com`,
`content-autofill.googleapis.com`, `optimizationguide-pa.googleapis.com`,
`update.googleapis.com`, `clients2.google.com` and `www.google.com`; with
`--no-proxy-server` those went direct and failed at DNS. Part of the reason is
`/etc/chromium.d/`, which Debian's `/usr/bin/chromium` wrapper sources on every launch:
it exports Debian's public Google API keys, presumably what switches on the signed-in
services among those hosts. The same directory adds `--disable-dev-shm-usage` whenever
`/dev/shm` is under 3.8 GB, which covers the sandbox's 64 MB.

**The headless shell calls nothing.** The same netlog, the same page, named no host
but the page's, and 20 seconds of an idle shell under the real proxy settings raised no
approval card. It gets neither half of the above: `/usr/bin/chromium-headless-shell` is
a script that does not source `/etc/chromium.d/`, and the package installs nothing
there — so no API keys, and no automatic `--disable-dev-shm-usage`, which a caller must
pass itself inside a 64 MB `/dev/shm`.

**The shell ignores `--no-proxy-server`.** It takes its proxy from the environment:
`https_proxy` for the outside (asked for `https://1.1.1.1/` with `--no-proxy-server`
set, it raised an approval card for 1.1.1.1) and `no_proxy` for the local page, which
loaded direct. Two things do keep it off the proxy, each checked by the absence of a
card for the same URL: `--proxy-server=direct://`, and running it with the four proxy
variables unset. So the netlog run above, flag and all, was already under the real
proxy settings.

**Playwright drives Debian's shell without its own download.** Measured 2026-10-01:
`playwright-core` 1.63.0, which pins Chromium 153, launched Debian's
`chromium-headless-shell` 154 through `executablePath` with
`PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1` set, with `--no-sandbox` (its reason is in
`claude-sandbox/Dockerfile`) and the two flags above, and loaded a page in about 0.3 s.
The package is a single one with no dependencies, 14 MB installed. Through one version
of skew, 1.63 drives the 154 shell through the whole UI harness scenario.

**The browser the pinned version names agrees with Debian's on the expected-value tests.**
Measured 2026-11-08, on the first `ui-e2e` run in CI (`make ui-test` on
`ubuntu-latest`, node 24.22.2): `playwright-core` 1.63.0's own install fetched Google
Chrome for Testing's headless shell 153.0.8010.12, a 114.3 MiB download, plus a 2.3 MiB
FFmpeg the tests do not use. The whole install step, its apt libraries included, took
15 s. The 19 tests in `tests/ui-harness/approval.test.js` passed in 20.2 s. The same
tests pass on the tier-1 image's Debian shell, since moved to 156.0.8078.79, so three
versions of skew changed no verdict. The tests assert on DOM, text and requests, never
pixels.

Measured 2026-12-13: `playwright-core` 1.65.2 (Chromium 159.0.8154.6) drives Debian's
`chromium-headless-shell` 156.0.8078.129 through `make ui-test` with all tests passing,
showing the driver three majors ahead of the browser works for this harness as well.

Measured 2026-12-18: `playwright-core` 1.66.0 (Chromium 160.0.8195.19) drives Debian's
`chromium-headless-shell` 156.0.8078.149 through `make ui-test` with all tests passing,
showing four majors of skew between driver and browser works for this harness as well.

## The UI harness had three races, all between it and the page

Measured 2026-11-04 and again 2026-11-05 on `playwright-core` 1.63.0 and the Debian
shell above, with the harness as it was before it queued answers. No page reads a time
the clock does not fake: every read in `control-plane-ui/`, `tasks-ui/` and
`ui-common/` is `Date.now()` or `new Date(n)`, which `page.clock` covers. The
differences between runs came from three races, each made visible by delaying every
answer at the route by a random 0–60 ms:

- **A step could end between an answer and the request it causes.** A settle that
  counts only requests open at the route sees nothing in the turns where the page is
  reading a body or deciding what to send next, and the request then went into the
  next step's events or, if it arrived while a snapshot was taken, nowhere. In 6 of
  12 undelayed sequential tasks runs a read moved or went missing, mostly a
  `GET /api/notes/flagged` after a write, and in one the read answered late changed
  the title's count. Under the delay the approval page lost the refreshes after
  "server enabled" (two steps before the one reported) or "tool rule widened", and the
  tasks page lost reads at most of its steps.
- **Concurrent reads are answered in the order the network gives.** The page's
  module files arrive in any order, so of 20 undelayed sequential approval runs 6
  differed only in the order the modules were listed. Under the delay the tool picker
  was drawn from the servers and inventory before the tool rules arrived, chose
  `get_me` as its first unruled option, and kept that choice when the rules came (2 of
  10 runs): the state reported at "tool rule picked", there from the first step.
- **`page.clock.runFor` is not atomic.** It yields a real task turn after each timer
  it fires, so an answer that arrives during the run is handled at whatever fake time
  the run has reached. A lease row drawn mid-run and one drawn after it floored a
  second apart; under the delay every one of 10 approval runs read its countdowns a
  second off the undelayed ones at the clock steps after the lease steps.

Playwright's clock offers `runFor`, `fastForward` and `pauseAt`, and nothing that stops
at the next timer. Holding every answer to quiet costs about 50 ms of real time per API
request: an approval run went from about 7 s to about 15 s, a tasks run from about 8 s
to about 21 s (10 sequential runs each, 2026-11-06).

In 8-way parallel runs the harness failed or hung (task 236); 4 at once is the most
these measurements used.

## The JDK variant: what it costs, and what its JUnit jar bundles

Measured 2026-11-01 on the reference machine: `openjdk-21-jdk-headless` (`javac
21.0.13`) and `junit-platform-console-standalone` 1.13.4.

**Size.** `claude-sandbox-jdk21` came out 2012 MiB against the default image's
1721 MiB: **291 MiB** for the JDK and the jar.

**Memory stays small at the sizes measured.** Each run was a `docker run` of the
variant with the launcher's resource flags (4 GiB with no swap, `--cpus` at most 4,
512 pids) and `--network none`, not a launcher session.
`memory.peak` is the container cgroup's peak, page cache included.
- Compiling a 4-test JUnit 5 sample and running it with the console launcher peaked at
  **108 MiB**.
- Compiling a real libGDX `core` module (4 source files against 3 dependency jars,
  copied by Gradle on the host; it had no tests) peaked at **85 MiB**.

Neither run approaches the JVM's default heap, a quarter of the container's limit;
no larger suite was measured.

**The console jar bundles JUnit 4, not only JUnit 5.** Its
`META-INF/shadowed-artifacts` lists the same artifacts in 1.13.4, 1.14.4 and 1.14.5, the Jupiter,
Platform and Vintage ones each at its own release's version:
- `junit:junit:4.13.2` and `org.hamcrest:hamcrest-core:1.3`;
- of its release, the Jupiter api, engine and params; eight Platform artifacts
  (commons, console, engine, launcher, reporting, suite-api, suite-commons,
  suite-engine); and the Vintage engine, but not `junit-platform-testkit`;
- `opentest4j`, `apiguardian-api` and `open-test-reporting-tooling-spi`.

A project's own copies of these would sit on the classpath beside the bundled ones,
which is why the README's Maven copy excludes `junit` and `hamcrest-core` along with
the JUnit 5 groups.

## Publishing a host port: the private range is the wrong instinct on WSL2

Choosing a port for Docker to publish on the host, the principled-looking answer is
IANA's dynamic/private range (49152–65535) — no registered service claims it. On a
Windows host running WSL2 it is the worst band available, for two independent reasons:

- **It overlaps the Linux ephemeral range.** `cat /proc/sys/net/ipv4/ip_local_port_range`
  reports `32768 60999` here, so anything from 32768 up can already be held by some
  outbound connection's source port at the moment the daemon tries to bind. The failure
  is intermittent and load-dependent, which is the expensive kind.
- **Windows reserves blocks inside it.** Hyper-V / WinNAT take ranges out of 49152–65535
  for their own use; `netsh interface ipv4 show excludedportrange protocol=tcp` lists
  them. A publish that lands in one fails with "An attempt was made to access a socket
  in a way forbidden by its access permissions" — which reads like a permissions problem
  and is nothing of the kind.

So the usable band is *above* the crowded 8000–9000 development block and *below* the
ephemeral floor: roughly 20000–32767.

## WSL2 in mirrored networking mode accepts a connection to a closed loopback port

On the development host (`wslinfo --networking-mode` prints `mirrored`), binding an
ephemeral port on `127.0.0.1`, closing it, and connecting to it succeeds:
`connect_ex` returns `0` where Linux returns `111` (`ECONNREFUSED`). An HTTP request
sent over that connection then fails with `ECONNRESET` when the response is read.
Measured 2026-09-24.

So on this host "nothing listens there" cannot produce a refused connection, and
anything that treats a refusal as proof nothing was delivered sees a reset instead.
The gateway's `_ask_control` reads that as "maybe delivered" (`Unanswered`), and
`_dial` reads the accept-then-reset as "may have run", which is the safe reading of
what each observed. The tests that need a real refusal —
`test_a_refused_connection_is_not_delivered`,
`test_a_refused_connect_stays_unreachable`,
`test_a_refused_answer_is_logged_and_the_call_still_returns`, and
`test_refusals_and_undelivered_answers_share_one_cap` — check for this first and skip.
Traffic between the containers crosses Docker bridge networks rather than the
distro's loopback, so this concerns tests and tools run on the host distro.

## A worktree made in the sandbox is unreadable to git on the host

The sandbox sees the checkout at `/workspace/<folder-name>`; the development host has
it on a case-insensitive `/mnt/c`. A `git worktree add` in the sandbox writes absolute
paths both ways (the worktree's `.git` says
`gitdir: /workspace/<folder-name>/.git/worktrees/<name>`), and
container git (2.47.3) predates `worktree add --relative-paths` (2.48). On the host,
every git command inside such a worktree fails, so the doc guards' `_tracked()` returns
nothing and each fails its `checked > 0` assertion. Seen 2026-09-30.

- **Host git can delete them.** It lists the sandbox's worktrees as `prunable`, since
  their `/workspace/...` paths do not exist there, and `git worktree prune` deletes their
  `.git/worktrees/<name>` entries, which breaks them inside the sandbox. Reproduced
  2026-10-01 in a throwaway repo with a gitdir pointed at a missing path: `prune -v`
  printed `Removing worktrees/wt: gitdir file points to non-existent location`. `git
  gc` left that entry alone while it was fresh, and removed it once its index file was
  backdated past `gc.worktreePruneExpire` (three months by default), so a sandbox
  worktree idle that long goes at the next host `gc`, the automatic one included.
- **The other direction fails the same way.** A worktree made on the host and
  launched as the workspace has a `.git` file naming a `/mnt/c/...` gitdir the
  container does not have, so every git command run inside it fails in the sandbox.
  Seen 2026-10-01, when such a launch died at boot in the entrypoint's git identity
  block; that block now runs from `/` (see its comment).
- **A move of the mount breaks them, and `git worktree repair` mends them.** Probed
  2026-11-09 with git 2.47.3, while planning the move from `/workspace` to
  `/workspace/<folder-name>`, and re-run 2026-11-17: once the checkout is at its new
  path, `git worktree repair` run in it, given each worktree's *new* path, exits 0 and
  repairs it, and the worktree no longer shows `prunable`. Given the old path, the one
  `git worktree list` still shows, it fails with "Invalid path" and exit 128. A locked
  worktree needs no unlock first, and stays locked. A worktree made on the host keeps
  showing `prunable` from inside the container whatever is repaired, for the reason
  above.
- **A worktree carries only tracked files.** The main checkout's `.env` (the LLM
  model, the GitHub server's toolsets and read-only flag) and `models/` are not in it.
  The Makefile's compose reads `.env` from the directory it runs in, so compose run
  from a worktree falls back to the defaults (`mcp-servers.yml`'s read-only, four
  toolsets), and `DOCKADE_MODELS_DIR` to the worktree's empty `./models`. The compose
  file names the project `dockade` wherever it runs, so the containers it starts
  replace the live stack's and outlive the worktree; and it names its volumes
  (`dockade-control-state` among them), so the branch's code runs against the live
  policy and audit store. A branch that migrates the store past `main`'s schema
  leaves `main`'s control plane refusing to start ("newer than this code's"). That is
  compose's documented lookup, read against `.env`'s keys, the compose file and
  `control-plane/store.py`; Docker was not run.
- The host has no node. Under strict mode (`DOCKADE_REQUIRE_TOOLS=1`) the `app.js`
  tests error there instead of skipping, which stops `make check` before
  `verify-build`; they run in the sandbox instead.

## A worktree-isolated session refuses a command that might run git elsewhere

In a session isolated to a worktree, Claude Code reads each Bash command before it
runs and refuses one where it cannot show that git stays in that worktree, with a
message naming the reason. Nothing runs. Which forms it refuses has differed between
observations; see below.

**2026-11-06, Claude Code 2.1.319**, a subagent launched with `isolation: "worktree"`
(how this repo's workers run), in bypass-permissions mode, with git run only on
throwaway repositories under `/tmp`:

- Refused: setting `HOME` before git ("injecting git configuration"); `$(…)` around
  `git worktree list`; a `for` loop whose body runs `git -C "$d"`; an unquoted
  variable as a `sed` argument, with no git in the command; `bash -c '… source x'`; a
  Python heredoc whose text contains the word git; `git status --short; echo $X`,
  where `echo $X` alone was allowed.
- Allowed: `git -C` on a repository under `/tmp`; `cd /tmp/… && git …`; `git init` and
  `git clone` to a path under `/tmp`; two git commands chained with `&&`; `D=…; git
  -C "$D" …`; a `for` loop whose body runs `git worktree list` with literal arguments;
  a double-quoted variable as a `sed` argument; `git diff A B > /tmp/file`; `git log
  … | python3 -c '…'` whose Python text does not name git; `head` and `sed` on another
  checkout's files. Python tests that spawn git themselves (`make test`) are not
  inspected.
- Not re-checked: `git -C` on the shared repository or another checkout, and a
  session moved into a worktree with the `EnterWorktree` tool, which a subagent
  pinned to its own worktree can only use to switch into another existing one.

**2026-10-01**, a session in a named worktree under the shared repo, most likely moved
there with `EnterWorktree`; release and permission mode not recorded. Refused then:
`git -C <other path>`, `cd <tmp> && git …`, setting `HOME` before git, a `for` loop or
`$(…)` around `git worktree list`, a variable as a `sed` argument, `bash -c '… source
x'`, and a Python heredoc naming git. Of those, `cd /tmp/… && git …`, `git -C` on a
`/tmp` path, and a `for` loop around a literal `git worktree list` passed on
2026-11-06 in a subagent; whether the change is the release or the setup is open.

What held both times: one plain command per call, run from the worktree; literal
paths in place of variables; `git diff A B > /tmp/file` for each side, then `diff`
the files; reading another checkout's files with `cat` or `sed`. Outside Bash,
the `Edit` tool made the edits a Python rewrite naming git would have been refused
for; git in another checkout is left to the maintainer.

## Stock WSL2 kernels ship `ip_set` without the `xt_set` match

`ipset create` succeeds, and `iptables -m set --match-set` then fails with `Can't open
socket to ipset`: the kernel carries enough of `ip_set` for the userspace tool and not
the `xt_set` match module. It is a kernel gap, not a container one — `ipset` and
xtables need `NET_ADMIN`, which the firewall step holds, and never `NET_RAW` — so no
capability makes the match work. The first `--match-set` rule is the probe that tells
the two apart (`init-firewall.sh`); the fix is a kernel with the module, or a path
that needs no ipset at all, which is what governed mode is.

## Docker's dynamic IP is the lowest free one, so it collides with `.2`

A container attached to a user-defined bridge without an `ipv4_address` is not given
an arbitrary address: the allocator walks the subnet and hands out the lowest free
one. On a `/24` the gateway takes `.1`, so the first dynamic member gets `.2` — the
same address a hand-pinned member is most likely to have been given, because `.2` is
also the obvious thing to write down. A network that mixes a pinned member with a
dynamic one is therefore not "mostly fine": the two want the identical address.

Which one gets it is start order, and `depends_on` does not decide that after a host
reboot. It orders `compose up`; a reboot has the daemon bring `restart: always`
containers back on its own, in an order that need not match. So the collision is
invisible in every tested path and appears only on a reboot, as:

    "Error": "failed to set up container networking: Address already in use"

That message reads like a published *host port* conflict, which is the expensive part
— the stack it appeared in published exactly one port, from a container that started
fine. It is container-side IPAM, and the container it collides with is whoever is
holding the address:

    docker network inspect <net> \
      --format '{{range .Containers}}{{printf "  %-18s %s\n" .Name .IPv4Address}}{{end}}'

That view is the allocator's own record, so it also shows an address held by a stale
endpoint with no live container — the other way this fails after an unclean shutdown,
cured with `docker network disconnect -f` or by recreating the network.

## A `/30` `ip_range` hands out all four addresses, fails closed on the fifth, and Compose's recreate-on-`up` drops pins

Measured on the reference machine on 2026-12-19 against `mcp-net` (`subnet:
172.28.0.0/24`, `ip_range: 172.28.0.4/30`, `gateway: 172.28.0.1`):

- **All four `/30` addresses are usable.** After a full teardown and fresh `make up`
  (`docker network inspect mcp-net` reported `Subnet=172.28.0.0/24 IPRange=172.28.0.4/30
  Gateway=172.28.0.1`, with `tool-gateway` at `.2` and `egress-proxy` at `.10`), four
  unpinned throwaway containers on `mcp-net` received `172.28.0.4`, `172.28.0.5`,
  `172.28.0.6` and `172.28.0.7`. Docker reserves only the `/24` subnet's network
  (`.0`) and broadcast (`.255`) addresses, not the `/30` sub-range's own ends.
- **Pool exhaustion fails closed.** Starting a fifth unpinned container while those four
  held `.4`–`.7` failed with exit `125` (`failed to set up container networking: no
  available IPv4 addresses on this network's address pools: mcp-net (...)`), without
  falling back to the rest of the `/24` subnet.
- **Compose's IPAM-change handling drops pins (measured on `mcp-net`; expected on
  `sandbox-net` by the same Compose path).** Running `make up` over an existing
  network whose IPAM differs from the compose file was unsafe in both measured cases
  on `mcp-net` (`sandbox-net` was not changed or inspected):
  - *With profiled containers attached (measured on upgrade):* with `mcp-github` (`.11`)
    and `tasks` (`.3`) running on the pre-pool `mcp-net`, `make up` stopped
    `tool-gateway` and `egress-proxy` and aborted removing `mcp-net` (exit `2`,
    `network mcp-net has active endpoints` naming `mcp-github` and `tasks`), leaving
    `mcp-net` with its old IPAM (`"IPRange":""`) and `egress-proxy` and `tool-gateway`
    stopped while `mcp-github` and `tasks` stayed attached.
  - *With no profiled containers attached (measured on rollback):* running `make up` from
    `main` over the pooled `mcp-net` exited `0`, stopped `egress-proxy` and
    `tool-gateway`, removed and recreated `mcp-net` (`"IPRange":""`), and reconnected
    both — **dropping `egress-proxy`'s `.10` pin** and landing it on `172.28.0.3/24`
    (the task registry's pinned address, which would collide once `tasks` started).
    `tool-gateway` started before `egress-proxy` and took `.2`, which is equally
    consistent with dropped-pin lowest-free allocation (above) rather than proving its
    pin survived.

A full teardown before `make up` is therefore required for both upgrade and rollback
on `mcp-net`, and by inference for any future IPAM change on `sandbox-net`: take
extension stacks attached to the network down first, stop any running sandbox
containers on `sandbox-net`, run `make mcp-down SERVER=<each>` for running catalogue
servers, `make tasks-down` if the registry is running, stop any active `llm-*` profile
service (`llm-intel`, `llm-nvidia`, `llm-vulkan`), then run `make down` and `make up`.
Running that full teardown and `make up` from `main` restored `egress-proxy`
(`172.28.0.10/24`) and `tool-gateway` (`172.28.0.2/24`) cleanly.

## Docker's embedded resolver refuses to forward off an internal network — and `dig` exits 0 saying so

Measured inside a governed tier-1 sandbox on `sandbox-net` (`internal: true`), Docker
Engine on WSL2, dig 9.20.29. `/etc/resolv.conf` names `127.0.0.11` and *does* list the
host's upstreams in its comment block — `ExtServers: [192.168.1.1 192.168.68.1]` — so
the file reads as though forwarding were configured. It is not:

    $ dig example.com
    ;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 47537
    ;; WARNING: recursion requested but not available
    ;; Query time: 0 msec

    $ echo $?
    0

Two things worth keeping. First, the refusal is immediate (0 ms) and comes from the
embedded resolver itself, which answers but will not recurse for a container whose only
network is internal — the engine's behaviour, not anything configured here. The
`ExtServers` comment describes what the resolver *knows*, not what it will *do*.

Second, and the trap: **`dig` exits 0 on SERVFAIL.** It exits non-zero only when it
reaches no server at all (rc 9). So `if dig name >/dev/null; then` reads a working
refusal as a successful lookup — precisely backwards for a leak check. The three
usable signals:

| probe | forwarding works | refused (SERVFAIL) | no resolver |
|---|---|---|---|
| `getent hosts NAME` | rc 0 | rc 2 | rc 2 |
| `dig +short NAME` | address on stdout | empty | empty |
| `dig NAME` \| `status:` | `NOERROR` | `SERVFAIL` | line absent |

`getent` is the one to assert a leak on: it walks the same NSS path curl, git and ssh
do, and it separates "resolved" from "did not" by exit status. It cannot, though,
separate a resolver that refuses from one that is absent — both are rc 2 — so a leak
check built on it alone passes vacuously in a container with no DNS. The `status:`
line is what distinguishes those, which is why `boundary-check.sh` reads both.

Note also that the container's own hostname resolves from `/etc/hosts` (Docker writes
it there), so resolving it proves nothing about the resolver being alive.

## A same-named service on mcp-net answers to the server's name

Measured on the reference machine on 2026-11-27. `container_name` is unique per Docker
host, but compose also gives every service its service name as a network alias, and an
alias is not unique. A second compose project (`-p acme`) ran one service named
`mcp-github` (the tool-gateway image, entrypoint `sleep`) on the external `mcp-net`. In
each phase `socket.getaddrinfo('mcp-github', 80, type=SOCK_STREAM)` ran five times
inside `tool-gateway` through `docker exec`, the resolver path the gateway dials by:

| phase | answers |
|---|---|
| catalogue server alone | `172.28.0.11` (its pin) every time |
| the other service beside it | both, in varying order: `172.28.0.4` first twice, `172.28.0.11` first three times |
| catalogue server stopped | `172.28.0.4` every time |
| after cleanup | `172.28.0.11` again |

So the embedded resolver returns every container holding the name, not one of them, and
while the catalogue server is stopped it returns only the other one's. The other
service got `172.28.0.4` from Docker's dynamic range ("Docker's dynamic IP is the
lowest free one, so it collides with `.2`"), not a pin. A Docker release that returned
one holder at random would make the second phase look like the third; a re-run of this
method is what would show it.

## Docker drops a packet routed to another network's address on a shared neighbour

Measured on the maintainer's host (rootful Docker Engine on WSL2) on 2026-10-12, by the
task registry's host check. A throwaway `alpine:3` container on `mcp-net`, given
`--cap-add NET_ADMIN`, routed the operator network through the registry, whose other
leg is on it, and dialled the registry's operator listener there:

    ip route add 172.26.0.0/24 via 172.28.0.3
    wget -T 4 -O- http://172.26.0.2:8111/api/repos
    Connecting to 172.26.0.2:8111 (172.26.0.2:8111)
    wget: download timed out

The kernel inside the registry would take such a packet (Linux answers for any of its
addresses on any interface), so the drop is the engine's, on this host; which rule does
it, the bridge's netfilter or an internal network's isolation, was not looked for. One
host, and nothing here leans on it: the registry refuses an off-network peer
(`task-registry/serve.py`, `OnlyFrom`), and every service drops the capabilities that
routing or forging such a packet takes (`EveryServiceDropsEveryCapabilityTests`).

## A unix socket under a read-only bind mount still accepts connections

Read-only stops writes to regular files, directories and symlinks; a unix socket's
`connect()` and a FIFO's `write()` only need write permission on the inode, which a
read-only mount does not take away. Measured on the development host (WSL2) on
2026-10-01: a host process listened on `/tmp/sockref/s`, and a container run with
the host uid and `-v /tmp/sockref:/r:ro` connected to `/r/s` and sent a message,
which the host process received (`host got: b'through ro'`).

So mounting a directory read-only does not make it safe to hand over if it holds a
socket a host process serves — a tmux server or an ssh-agent takes commands from any
peer with the same uid. This is why the read-only mount guard refuses the runtime
directories and directories with sockets near the top (`_sc_ro_mount_reason` in
`sandbox-lib.sh`).

## An allowed read directory loads nothing from it

Measured in-container on Claude Code 2.1.319, 2026-11-06. Each run was a nested
`claude -p --permission-mode default --output-format stream-json --verbose
--strict-mcp-config`, with real credentials copied into a scratch
`CLAUDE_CONFIG_DIR` (deleted after the run), a scratch cwd, and the repo's
`claude-sandbox/user-settings.json` as the scratch `settings.json`, its `/refs`
rewritten to a scratch refs root. Unless a row says otherwise, a launch-shaped
`--settings` file was in front: `extraKnownMarketplaces` and `enabledPlugins`, plus
one `SessionStart` hook so its loading shows. The fixture ref `<root>/demo/` held
`.claude/` with a canary skill, agent and command and a `settings.json` hooking
`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse` and `Stop`, and a
canary `CLAUDE.md` in `demo/` and `demo/src/`. Each run read `demo/x.txt` (and where
it says so `demo/src/y.txt`), then was asked to list any canary skill, agent or
command, so the answer comes after the reads. "Loaded" is the canaries in the
`init` event and the final answer; "fired" is the files the hooks touched; the
`CLAUDE.md` canary asked for a marker word that appeared only in the control.

| run | the allow | reads | loaded | hooks fired |
| --- | --- | --- | --- | --- |
| no allow | none | refused: "Claude requested permissions to read from …, but you haven't granted it yet." | nothing | launch `SessionStart` |
| user scope | the template's key naming `<root>` | both run | nothing | launch `SessionStart` |
| user scope, naming `demo/` itself | the key naming `<root>/demo` | both run | nothing | launch `SessionStart` |
| project scope, untrusted cwd | the key in `<cwd>/.claude/settings.json` | refused | nothing | launch `SessionStart` |
| project scope, trusted cwd | the same | both run | nothing | launch `SessionStart` |
| command-line flag on `demo/` | the flag, no key | runs | skill, agent, command; not `CLAUDE.md` | launch `SessionStart` |
| control: cwd is `demo/` | none | runs | all, and `CLAUDE.md` | launch, and all five of the ref's |

- **Untrusted, the project key is ignored aloud.** Stderr: "Ignoring 1
  permissions.additionalDirectories entry from .claude/settings.json: this workspace
  has not been trusted." Trusted, it works but is missing from the `init` event's
  `additional_directories`, which lists user-scope and flag entries.
- **An allowed directory that does not exist is dropped** from `additional_directories`
  with nothing on stderr, under `-p`. Interactive startup in the real image with no
  refs mounted showed no warning either (host check below).
- **A caller's own `--settings` merges this key; it does not replace it.** With the
  template's allow at user scope and a `--settings` file (no hook) allowing a second
  root, `additional_directories` listed both and both reads ran; the launch hook did
  not fire, since that file was not given. So "the last `--settings` replaces the
  first" (above, "`--settings` is command-line scope") is between flag files: user
  scope's allow survives a caller's file whatever it carries.
- **Interactive, in the real images, on the host (2026-11-06).** Tier 1, Claude Code
  2.1.319, plain `claude` behind the wrapper, with a canary ref of the same shape
  mounted at `/refs/canary`: neither read asked, no ref hook fired, no canary skill,
  agent or command was in the reply or the `/` menu, and the `CLAUDE.md` marker
  never appeared. With no refs mounted, startup showed no warning. Tier 2, opencode
  1.19.5, with the ref also holding a canary `AGENTS.md`: the config loaded without
  error, listing `/refs` and both reads asked nothing, and neither the `AGENTS.md`
  marker nor the canary skill loaded.

## `curl` reads `http_proxy` in lower case only

Same host, same shell, curl 8.14.1. `example.com` carries a **block** rule, so reaching
the proxy yields a fast 403 and not reaching it yields a DNS failure — which
discriminates cleanly without raising a hold:

| proxy specified via | reached the proxy? | result |
|---|---|---|
| `HTTP_PROXY` (upper) | **no** — resolved the target itself | `Could not resolve host`, ~1 ms |
| `http_proxy` (lower) | yes — `GET http://example.com/` | `403` from the block rule |
| `HTTPS_PROXY` (upper) | yes — `CONNECT example.com:443` | `403` from the block rule |
| `--proxy` (explicit) | yes | `403` from the block rule |

The giveaway is that curl **was** doing proxy-environment resolution in the first row —
it printed `Uses proxy env variable NO_PROXY == '…'` — and then resolved the target
anyway. So it consults the proxy env vars and declines to use the uppercase
`HTTP_PROXY` specifically. `HTTPS_PROXY` and `NO_PROXY` are honoured in either case.

**It is a security mitigation, so it will not change.** Under CGI a client-supplied
`Proxy:` request header arrives in the environment as `HTTP_PROXY`; honouring it would
let a remote caller redirect a server's outbound HTTP through a proxy of their choosing
(httpoxy, CVE-2016-5385). Setting the lowercase variable is the only fix — and setting
both cases is the conventional pairing, since other tools split the other way.

No man page ships in the sandbox image, so the above is the measurement rather than a
quote from the documentation.

## Node's fetch reads the proxy variables only with `NODE_USE_ENV_PROXY`

Measured 2026-11-17 in the tier-1 sandbox, Node 24.22.3 (the image's nodesource
`setup_24.x`), against the governed proxy (mitmproxy 12.2.3) and against a stub proxy
on loopback. Without `NODE_USE_ENV_PROXY=1` (or `--use-env-proxy`, also through
`NODE_OPTIONS`), Node's `fetch` and its `http`/`https` agents read none of the proxy
variables: a fetch of allowlisted `api.anthropic.com` resolves the name itself and
fails `getaddrinfo EAI_AGAIN`, with no hold and no audit row. With it, the same fetch
gets the origin's 404 through the proxy; `sc_governed_egress` in `sandbox-lib.sh` sets
it. Both cases of the variables work, and `NO_PROXY` is honoured.

- **Plain `http://` with `fetch` is tunnelled**, as `CONNECT host:80`, so the port
  gate refuses it even for an allowed host (#348). `http.get` sends an absolute-form
  `GET`, governed as curl's is.
- **A local server** answers at `localhost` and `127.0.0.1`, which are in `NO_PROXY`.
  At the container's hostname or `0.0.0.0`, fetch and curl both go to the proxy and
  get its 403 (#350).
- **A refused `https.get` never exited**, though its error printed at once; `fetch`
  exits either way, and `https.get` to an allowed host exits. Two halves: after a
  non-200 CONNECT Node keeps its socket to the proxy open (`lib/https.js` destroys it
  only for an error without a status code; the same on Node's main branch, read; no
  upstream issue found), and mitmproxy keeps a refused CONNECT's connection open for a
  next request. Against the stub, a 403 or 503 left open held `https.get` until a 15 s
  `timeout` killed it; the same response with `Connection: close` and a close let it
  exit at once. No Node variable or option changes it. mitmproxy closes the client
  connection after a response carrying `Connection: close`, which every refusal from
  `_deny` in `proxies/egress/addon.py` now does.
- **The close, run against the governed proxy** with a raw socket: `CONNECT
  api.anthropic.com:8443` (the port gate's local 403, needing no rule or card) with
  `Connection: close` on the request got the 403 and EOF at once, by the same
  mitmproxy rule; without it the connection was still open 15 s later.
  `boundary-check.sh`'s port-gate probe requires the header on the refusal.
- **The close, run against the addon itself**: mitmproxy 12.2.3 from PyPI (the
  version then pinned, not its digest) running `mitmdump -s proxies/egress/addon.py` on
  loopback, as the image's entrypoint does, with the control plane unreachable. The
  port gate's 403 (`CONNECT api.anthropic.com:8443`), the relay guard's 403
  (`CONNECT control-plane:443`), the 503 for an unreachable control plane and a
  plain-HTTP port-gate 403 each came back with `Connection: close` and then EOF
  within 0.02 s, with no header on the request. Node's `https.get` with the variable
  printed the 403 or 503 and exited 0, and the port-gate probe passed. The same run
  against the addon before the header: no EOF in 5 s, `https.get` killed by a 10 s
  `timeout`, and the probe failed. Re-measured 2026-12-28 on mitmproxy 12.3.2 under
  Python 3.15.3, from PyPI again and with the raw socket only: the same four
  refusals, each with the header, and EOF within 0.01 s of the response.
- **Claude Code under the variable**: `claude -p` (2.1.325) with
  `NODE_USE_ENV_PROXY=1` showed the `gateway` MCP server `connected` and answered.

What Node shows of a held host was not measured: it costs the operator a card.

## What a client shows of the proxy's two refusals

Measured 2026-11-16 in the tier-1 sandbox, against a stub proxy on loopback that
answers exactly as `_deny` in `proxies/egress/addon.py` does: the policy 403 (`egress
denied by policy`, `x-proxy-error: blocked-by-allowlist`) and the not-decided 503
(`egress not decided: … - retry later`, `Retry-After: 60`), each with a
`content-length` and the connection left open, as mitmproxy left it before every
refusal carried `Connection: close`. Every proxy variable, both cases, pointed at the
stub; the stub counted the requests, which is the "tries" column. The Node rows were
measured 2026-11-17 with `NODE_USE_ENV_PROXY=1`, both with the connection left open
and with the close.

| client | refused CONNECT, 403 / 503 | plain-HTTP 403 / 503 | tries (CONNECT; plain HTTP) |
|---|---|---|---|
| curl 8.14.1 | `CONNECT tunnel failed, response 403` (or `503`), exit 56; no body | the body, exit 0 (no `-f`) | 1; 1 |
| GNU Wget 1.25.0 | `Proxy tunneling failed: Forbidden` (or `Service Unavailable`), exit 4 | `ERROR 403: Forbidden.` (or `503: Service Unavailable.`), exit 8; no body | 1; 1 |
| git 2.47.3 | `CONNECT tunnel failed, response 403` (or `503`) | `remote: <the body>`, then `The requested URL returned error: 403` (or `503`) | 1; 1 |
| pip 25.1.1 | `ProxyError('Cannot connect to proxy.', OSError('Tunnel connection failed: 403 Forbidden'))` (or `503 Service Unavailable`), then `No matching distribution` | `No matching distribution` alone, for either status (needs `--trusted-host`) | 6 over ~8-11 s for either status; 403: 1, 503: 6 over ~319 s, a minute apart as `Retry-After` asks |
| npm 11.19.1 | `E403 403 Forbidden - GET https://…` (or `E503 503 Service Unavailable`): it reports the CONNECT status as the server's | the same words | 403: 2 at once, no retry; 503: 3 over ~75 s. Plain HTTP: 403: 1; 503: 3 over ~76 s |
| Python 3.13.5 `urllib` | `URLError: Tunnel connection failed: 403 Forbidden` (or `503 Service Unavailable`); no headers, no body | `HTTPError` with the status, the headers and the body | 1; 1 |
| Node 24.22.3 `fetch` | `fetch failed`, cause `Request was cancelled.`, its cause `Proxy response (403) !== 200 when HTTP Tunneling` (or `503`) | tunnelled as `CONNECT host:80`, so the CONNECT column | 1; 1 |
| Node 24.22.3 `https.get` | `Failed to establish tunnel to <host>:443 via <proxy>: HTTP/1.1 403 Forbidden` (or `503 Service Unavailable`); left open, the process never exits | (sends no plain HTTP) | 1; - |
| Node 24.22.3 `http.get` | (sends no CONNECT) | the response, with its status; exits either way | -; 1 |
| Chromium headless shell 156.0.8078.79 | `net::ERR_TUNNEL_CONNECTION_FAILED` for either status | renders the body as the page | 1; 1 |
| WebFetch, Claude Code 2.1.325 | 403 with the header: `Access to <host> is blocked by the network egress proxy.` (`error_type` `EGRESS_BLOCKED`); 403 without it, and 503: `proxy refused the connection` | upgrades `http://` to `https://`, so the CONNECT column | 1; 1 |

So only a plain-HTTP response shows the body (a Node `fetch` has none, since it
tunnels plain HTTP too), and over HTTPS, which is nearly everything, the status is
what a client has: curl, wget, git, pip, npm, urllib and Node print it, Chromium and
WebFetch do not. WebFetch is the one client that reads the
header, and it reads only the header: the pre-change 403, which had none, and the 503
both reach it as `proxy refused the connection`. Its domain preflight goes to
`api.anthropic.com`, which the proxy passes on the lifeline.

**WebFetch on a held host fails after 30 s without data, and so does its retry.**
Measured 2026-12-28 on Claude Code 2.1.358 in the tier-1 sandbox, against the live proxy
with `hold_timeout` 120 s, on two public hosts with no rule or lease, whose cards the
operator left unanswered. All four fetches showed the same message:

    No data for 30s. The site or this network isn't answering.

Times are in seconds from each card's `held for approval` audit row. The CONNECTs and the
expiries are audit rows too. "Given up by" is the next Bash call's clock, so it is an upper
bound that includes some seconds of model latency: A's 122 does not say that the fetch
outlasted the expiry.

| Host | Retry timed from | Retry's CONNECT | First fetch, retry given up by | Expiry rows: first request, retry |
|---|---|---|---|---|
| A | about a minute after the first failure | 88, `joined hold` | 31; 122 | 116 and 119 |
| B | a minute after the first fetch began | 59, `joined hold` | 32; 92 | 116 and 118 |

So each host raised one card: the retry joined it (`_group_key` in
`control-plane/holds.py`) and waited out only its remainder. No other card was answered
meanwhile, which would have left an audit row.

- A retry timed as the instructions say, a minute after the failure (A), meets its own
  limit within a few seconds of the card's expiry. It showed the silence message, not the
  503, which the table's WebFetch row says would read `proxy refused the connection`. The
  clock (below) held that retry about 2.7 s past the real 120 s; on a steady clock it
  would have had about 29 s left, so the 503 is at least as likely there.
- A retry a minute after the first fetch began (B) gives up well before the expiry.
- Not measured: a card answered while a fetch or its retry waits. By the code, the waiting
  request gets that answer. The control plane goes on holding a request WebFetch has given
  up on, as the first requests' expiry rows show, so an allow-once clicked between the
  first failure and the retry is spent on it, and the retry raises a new card. A lease or
  a rule still covers the retry.

The seconds are good to a few only. The sandbox's wall clock was being set back during the
run: a `sleep 57` spanned 55.2 s of it, a `sleep 38` 37.1 s. That is also why a 120 s hold
reads as 116 to 119, and why the two expiry rows of one card differ: at the time, each
request worked out its remaining wait from the wall clock when it started waiting, then
waited it on a steady one, so a clock set back before the retry joined made the retry wake
later. Both now use a steady clock (`holds._PENDING_DEADLINE`).

The limit is documented (code.claude.com/docs/en/env-vars, read 2026-12-21 and
2026-12-23): `CLAUDE_CODE_WEBFETCH_SILENCE_MS`, default `30000` on v2.1.336 or later; with
`0` or above `60000` "a fetch can still time out after 60 seconds with no data".
`CLAUDE_CODE_WEBFETCH_DEADLINE_MS` bounds the whole download, default `300000`. Neither was
set, as seen from a Bash call.

Retrying by itself: pip's urllib3 retries a refused CONNECT whatever the status, so
over HTTPS the 503 changes nothing for it; over plain HTTP it retries the 503 five
times, waiting the `Retry-After` minute each time. npm retries a 503, over either
transport, twice with backoff, and never a 403. Nothing else retried. On a real proxy
each retry after an expiry is a new request, so it raises a new card.

A site's own 403 is a third shape, and it is not the proxy's: the CONNECT succeeds and
the 403 comes over TLS. Seen 2026-11-10 on a site behind a Cloudflare bot
challenge (`server: cloudflare`, `cf-mitigated: challenge`): WebFetch showed `The
server returned HTTP 403 Forbidden`, and `curl -D -` showed the `200 Connection
established` and then the origin's `403`. Neither carries `x-proxy-error`.

## mitmproxy decodes IDNA on the authority it parses, but not on the Host header or SNI

Measured against `mitmproxy 12.2.3` — the version then pinned by digest in
`proxies/egress/Dockerfile`. A client sending `CONNECT xn--bcher-kva.de:443` (the
A-label of `bücher.de`, which is what curl and browsers put on the wire) produces:

| property | value | why |
|---|---|---|
| `request.host` | `bücher.de` | **decoded** |
| `request.pretty_host` | `xn--bcher-kva.de` | not decoded |
| `request.authority` | `bücher.de:443` | decoded |
| `ClientHello.sni` | `xn--bcher-kva.de` | ASCII only |

The asymmetry is one function taking two types. `url.parse_authority` decodes when
handed **bytes** and does not when handed **str**: the HTTP/1 reader passes the raw
wire bytes (`net/http/http1/read.py`, both the authority-form and absolute-form
branches), whereas `pretty_host` re-parses the Host header, which `Headers` has
already turned into a `str`. `ClientHello.sni` is `.decode("ascii")` with no IDNA
path at all (`mitmproxy/tls.py`). Under HTTP/2 the split moves: `host_header` returns
`authority`, which *is* decoded, so `pretty_host` is Unicode there too.

Sending raw UTF-8 on the wire instead of the A-label is **not** an alternative route
to the same state — the request line fails to parse (`ValueError: Bad HTTP request
line`) before any of this.

Measured by installing the same version and parsing synthetic request heads through
`mitmproxy.net.http.http1.read_request_head`, not by reading the changelog.

Re-measured 2026-12-28 the same way on mitmproxy 12.3.2 under Python 3.15.3: the three
`request` rows and the raw UTF-8 refusal are unchanged. The `ClientHello.sni` row was
measured in a running `mitmdump` with the egress addon, on loopback: a client that sent
the SNI `xn--bcher-kva.de` reached the `tls_clienthello` hook with that ASCII string.

A trailing dot is kept in both `request.host` and `ClientHello.sni`, measured on 12.3.2
under Python 3.13 in the same kind of run. Clients differ: `curl https://localhost./`
sends the dot in the CONNECT but not in the SNI, and Python's `ssl` sends it in the SNI.

## mitmproxy picks a tunnel's next layer from its first bytes

Measured 2027-01-01 on mitmproxy 12.3.2 from PyPI, Python 3.13.5, on loopback, with a
stub `/authorize`, `connection_strategy=lazy` and no addon hook on `next_layer`. After a
CONNECT, and again on what it decrypts inside one, mitmproxy's own addon looks at the
first bytes the client sent, once, and keeps the layer it picks
(`mitmproxy/addons/next_layer.py`):

| The client's first bytes | Layer | What an addon still sees |
|---|---|---|
| a TLS record: `16 03`, then `00` to `03` | TLS | `tls_clienthello`, if a ClientHello parses |
| decrypted, and HTTP was agreed by ALPN | HTTP | `request` |
| fewer than three, or not like an HTTP request line | raw TCP | the `tcp_*` hooks, no name |
| anything else | HTTP | `request` |

A record that holds no parseable ClientHello, such as an empty one, is closed by the TLS
layer with no hook an addon could refuse in and nothing dialled. One that announces more
than it sends is waited on.

The raw layer dials the CONNECT's address and relays both ways. So each of these reached
the upstream with no `tls_clienthello` and no `request`:

- a ClientHello whose first two bytes came in a segment of their own, and one in a record
  of version `03 04`. The upstream completed both handshakes;
- a request led by an empty line, and an SSH banner, in the clear;
- after a handshake with mitmproxy's own certificate: a request led by an empty line, one
  whose first two bytes came alone, and a second ClientHello. Here mitmproxy's own TLS
  connection to the upstream carries them.

A request decrypted after a handshake does reach `request`, and if that allows it,
mitmproxy dials with the SNI the client sent in the handshake, not the request's host.

`rawtcp=false` removes the raw layer, and with it a 101 upgrade of plain HTTP.

A tunnel passed through undecrypted (`ignore_connection`) reaches no hook after
`tls_clienthello`, which runs for its first ClientHello only. A second one, which the
client sends when the server answers the first with a HelloRetryRequest, was relayed
unseen. With an upstream that forced the retry (Python's `ssl`, its only group secp521r1)
and a second hello naming another host than the first, the upstream called its SNI
callback with the new name, completed the handshake and answered the request. That held
with the second hello

- whole, or in records of 1 byte;
- in a record of version `03 04`, which mitmproxy's own test for a record does not know;
- in two records with a change_cipher_spec between them.

After an application-data record the upstream gave up before it read a name, as the first
hello had not offered early data. Where it had, the upstream skipped the record and read
the new name; the commit review saw that, and not a completed handshake. Two hellos in the
client's first write reached the upstream too, where the second, a copy of the first but
for the name, was not taken.

mitmproxy's own way to see such bytes is to relay the tunnel with a flow (`TCPLayer`
without `ignore`), which calls `tcp_message` for each read and keeps every message. On
one mitmdump process, two transfers of 600 MB each way and 200 handshakes, each with a
request:

| The relay | 600 MB down | 600 MB up | 200 handshakes | Peak memory |
|---|---|---|---|---|
| mitmproxy's, no flow | 0.4 to 0.5 s | 0.4 s | 1.2 to 1.4 s | 78 MB |
| one that reads records until the server answers | 0.4 to 0.5 s | 0.4 to 0.5 s | 1.3 to 1.4 s | 79 MB |
| mitmproxy's, with a flow and an empty `tcp_message` | 1.3 to 1.5 s | 1.1 to 1.5 s | 1.3 to 1.4 s | 1,880 to 2,033 MB |

Inside a CONNECT, mitmproxy relays a half-close by either side as a full close of the
other (`HttpStream.passthrough` in `mitmproxy/proxy/layers/http/__init__.py`).

A layer that closes the client as soon as it is set can leave the socket open. The close
cancels mitmproxy's handler of the connection, and while that waits for the lock in
`server_event` (`mitmproxy/proxy/server.py`) to report a read or the client's half-close,
nothing closes the socket after it. Clients that finished a refused handshake, sent a
request and half-closed at once, still connected after 1.5 s:

| The close | Sent | Still connected |
|---|---|---|
| at once | a short request | 37 of 60 |
| after `RequestWakeup(0)` | a short request | 0 of 100 |
| after `RequestWakeup(0)` | 70,000 and 130,000 bytes | 8 and 10 of 30 |
| after `RequestWakeup(0.01)` | 24 shapes, 30 clients each | 0 of 720 |

The last two rows are the commit review's. A read takes at most 65,535 bytes, so a longer
request has a second report waiting when a wakeup of 0 fires. The review also saw
mitmproxy's own close of a bad TLS record leave sockets open the same way, with or without
the addon's hook.

What curl reports of a tunnel closed by the addon, 8.14.1, four runs each: exit 56 after a
handshake, 52 in plain text, `%{http_connect}` 200 and `%{http_code}` 000. With ALPN left
on, a method that starts with an empty line is exit 3 and never sent, since curl then
speaks HTTP/2.

## Encrypted Client Hello: who sends it, and a mismatched outer name completes

Measured 2027-01-01, on loopback only. With Encrypted Client Hello (ECH), a ClientHello
has a readable outer SNI and, in the extension of type `0xfe0d`, an encrypted inner hello
with a name of its own.

**A mismatched outer name completes.** Through this repo's addon on mitmproxy 12.3.2 from
PyPI, Python 3.13.5, a client CONNECTed to the allowed name, put that name outside and
another inside. Three servers that held the ECH key took the inner name and answered 200,
and the audit showed only the CONNECT's `allow`: OpenSSL 4.1.1, Go 1.27.5 and AWS-LC
5.19.0 (a BoringSSL fork). None requires the outer name to be the one its ECH
configuration publishes; Go's source says the specification makes that check optional. An
ordinary ECH client puts the published name outside, so where that is not the CONNECT's
name the proxy refuses it as a mismatch.

**Who sends the extension,** read from the ClientHello at a loopback listener:

| Client | Extension `0xfe0d` |
|---|---|
| agy 1.6.7 | in every hello seen: its model host, `www.googleapis.com`, telemetry, updater |
| chromium-headless-shell 156.0.8078.159 | in every hello |
| Claude Code 2.1.358, opencode 1.19.6 | no |
| curl 8.14.1, git 2.47.3, wget, OpenSSL 3.5.10, Node 24.24.0 (`https`, `fetch`), npm, Python 3.13.5, pip, a Go 1.27.5 program | no |

What agy and Chromium send is a dummy (GREASE), built to look like a real one. agy was not
signed in: it ran with a made-up token against the listener, reached its model host's
first call, `loadCodeAssist`, and gave up when that connection closed.

**Refusing it.** With a trial check for the extension in the addon, the fronted hello was
refused, and so was Chromium's page load. agy was not run against the trial check: that it
would stop is inferred from the extension being in its hello to its model host.

**Turning it off in Chromium.** `--disable-features=EncryptedClientHello` appears to do
nothing in this build: the extension was still sent. The policy name
`EncryptedClientHelloEnabled` is absent from the headless shell's binary. Full Chromium is
reported to drop the extension under that policy, which was not tried; it is a route if
refusing is ever wanted.

**Not measured:** a signed-in agy session, its sign-in host, Chromium's enterprise policy,
and any real CDN.

## mitmproxy decodes a raw path byte to a lone surrogate

Measured against `mitmproxy 12.2.3`, the version then pinned in
`proxies/egress/Dockerfile`, by parsing synthetic request heads through
`read_request_head` in a venv.

An origin-form request line with a raw `0xff` in its path, `GET /a<0xff>b HTTP/1.1`,
parses. That is the form a request takes inside an intercepted CONNECT tunnel, so the
agent can send it to any host it may reach. The path is decoded with
`surrogateescape`, so `path` and `pretty_url` carry the lone surrogate U+DCFF where the
byte was. `json.dumps` writes it as an ASCII escape, and `json.loads` turns the escape
back into the surrogate, which UTF-8, and so SQLite, cannot encode. The proxy sends
`pretty_url` to `/authorize` as `url` and writes it to its audit line.

The absolute form, `GET http://example.com/a<0xff>b HTTP/1.1`, is refused at parse
with `ValueError: Bad HTTP request line`.

Re-measured 2026-12-28 the same way on mitmproxy 12.3.2 under Python 3.15.3: both
forms are unchanged.

## mitmproxy binds an IP-literal listener before any script loads, and swallows an exception from `load`

Measured against `mitmproxy 12.2.3`, the version then pinned in
`proxies/egress/Dockerfile`, by running `mitmdump` with the egress addon and its
entrypoint flags, except that it listened on `127.0.0.1:18080` rather than
`0.0.0.0:8080`, with `socket.listen` and `script.load_script` wrapped to log when they
run.

**With an IP-literal `--listen-host`, the listener is bound before the addon exists.**
`Master.run` turns on asyncio's eager task factory, and `setup_servers` runs eagerly
while the script loader's watcher task has yielded once and not yet loaded the script.
With an IP literal, `asyncio`'s `create_server` skips `getaddrinfo` and reaches
`listen()` without suspending. `listen()` came before `load_script` in 20 runs out of
20 on `127.0.0.1`, and in 10 out of 10 on `0.0.0.0`, the Dockerfile's host. With a
hostname (`localhost`) or mitmdump's default empty host, `create_server` waits on
`getaddrinfo` in an executor, and the script loaded first in 10 runs out of 10. So with
the image's flags nothing in an addon's `load` can keep the port from opening; a check
that must run before the bind belongs before `mitmdump` starts. The
`HTTP(S) proxy listening` log line lags the bind, so its absence does not mean nothing
bound.

**An `Exception` from `load` does not stop mitmproxy.** `Script.loadscript` wraps
`addons.register` (which calls `load`) in `addonmanager.safecall()`, which re-raises
only `AddonHalt` and `OptionsError` and logs anything else as "Addon error". The
script's namespace is never kept, so none of its hooks is registered. An exception
while the module is imported is caught earlier, in `load_script`, and logged as
"error in script". Either way, what ends the process is a separate addon:
every master (mitmdump, `mitmproxy`, `mitmweb`) installs `ErrorCheck`, which records
ERROR-level log lines during startup. `Master.run` awaits its `shutdown_if_errored`
after the listeners are set up, and that calls `sys.exit(1)` on finding one.

**A `BaseException` from `load` passes `safecall`** and ends the event loop from
inside the script loader, with the exception's message as the last line on stderr.
The same holds while the module is imported: `load_script` catches only
`ImportError` and `Exception`, so a `SystemExit` raised at import passes it and
`safecall` both. Measured with a typo in each of four of the addon's settings
(`EGRESS_FORBIDDEN_CIDRS`, `EGRESS_CONNECT_PORTS`, `EGRESS_CONTROL_TIMEOUT`,
`EGRESS_AUDIT_BACKUPS`): exit 1, "Loading script" and then the message, nothing else.

What the window between bind and exit does, on `127.0.0.1` with a client that sends a
proxied `GET` to a local backend the moment `listen()` returns, 20 runs each:

| what fails | client connects | request reaches the backend |
|---|---|---|
| `load` raises `RuntimeError` (exits via `ErrorCheck`) | yes | 0 of 20 |
| `load` raises `SystemExit` | yes | 0 of 20 |
| import-time `ValueError`, from `int("44x")` (exits via `ErrorCheck`) | yes | 0 of 20 |

The process exits 1 every time. The control, a no-op script in place of the addon, did
forward, about 36 ms after `listen()`: the probe sees forwarding when it happens. The
zeros are measured, not structural. The paths through `ErrorCheck` run a few more loop
iterations before exiting, and nothing but timing keeps a request from getting through.

Re-measured 2026-12-28 on mitmproxy 12.3.2 under Python 3.15.3, on a free port, at the
same run counts: `listen()` first in 20 of 20 on `127.0.0.1` and 10 of 10 on `0.0.0.0`,
the script first in 10 of 10 on `localhost` and on the empty host; the four typos exit 1
with the same two lines; and each row of the table connects in 20 of 20 and forwards in
0 of 20, exiting 1. The no-op control forwarded in 20 of 20, 49 to 112 ms after
`listen()`; 12.2.3 on the same Python, run next, gave the same zeros and a control of 40
to 68 ms. The container was loaded (a one-minute load average of 12 to 16), so those
times are not comparable with the 36 ms above.

## In the C locale, `curl` rejects a literal IDN even with `libidn2` linked in

`curl https://bücher.de` fails with `(3) URL using bad/illegal format` in ~6 ms —
before any request leaves, so in a terminal it reads exactly like a proxy denial and
is not one. curl has `libidn2`; what it lacked was a UTF-8 locale to convert *from*.
Bypassing the proxy separates parsing from egress, since error 3 means curl never
built a URL and error 6 means it did:

| `LC_ALL` | result |
|---|---|
| unset (C locale) | `(3)` — not parsed |
| `C.UTF-8` | `(6) Could not resolve host: bücher.de` — parsed fine |
| `en_US.UTF-8` | `(3)` — not installed in the image, so it falls back to C |

Debian 13's glibc carries `C.utf8` built in, so the fix was one `ENV LANG=C.UTF-8`
(now in both sandbox Dockerfiles) and not a `locales` package — the locale was always
there, only the variable was missing. Worth knowing anyway when reaching for a
national locale in a slim image: `en_US.UTF-8` is *not* present and silently degrades
to C rather than erroring.

Probing an internationalized host with its **A-label** (`xn--bcher-kva.de`) sidesteps
the question entirely, and is the more faithful test regardless — the A-label is what
any client puts on the wire.

## Several `uvicorn.Server`s in one event loop all stop on SIGTERM

Running two servers from one `asyncio.gather` looks like it should break signal
handling, and the reasoning is sound as far as it goes: `serve()` wraps itself in
`capture_signals()`, which calls `signal.signal(sig, self.handle_exit)`, so the
second server installs over the first and only the second's `handle_exit` runs.

It works anyway, because `capture_signals()` is a context manager that cleans up
after itself in two steps. On exit it restores the handler it displaced — the
first server's — and then re-raises the signals it captured
(`signal.raise_signal`, LIFO). The re-raised SIGTERM lands on the restored
handler, so the first server shuts down too.

Measured on uvicorn **0.34.0**, two servers on one loop, `kill -TERM` on the
process: two `Finished server process` lines and the process gone in about 500 ms.

Re-measured on uvicorn **0.53.0** (2026-09-23, the bump from 0.34.0) with the
control plane's real three listeners, run from a venv rather than the image: three
`Finished server process` lines and the process gone in about 520 ms, against about
620 ms for 0.34.0 on the same three-listener run. `capture_signals` is unchanged
between the two versions — restore, then `signal.raise_signal` LIFO — so the chain
nests one level per `serve()` rather than pairwise.

Re-measured on uvicorn **0.54.0** (2026-11-21, the bump from 0.53.0), the same way,
five runs against five on 0.53.0 in the same session: three `Finished server
process` lines every run, and timings indistinguishable between the two: both land
in the same band of about 565 to 616 ms, on the same ~50 ms steps.
`capture_signals` is identical between the two; 0.54.0's changes are HTTP/2-only.

Re-measured on uvicorn **0.58.0** (2026-12-18, the bump from 0.54.0), the same way,
five runs against five on 0.54.0 on the control plane's three listeners and two runs
against two on the task registry's two: three and two `Finished server process` lines
every run with no errors or warnings, and timings in the same band (561 to 604 ms on
0.58.0 against 563 to 579 ms on 0.54.0 for the control plane; 369 to 376 ms against
362 to 394 ms for the registry). `capture_signals` is byte-identical between 0.54.0
and 0.58.0, and the opt-in `timeout_lame_duck` defaults to `0`.

Re-measured on uvicorn **0.58.0** (2026-12-25) with the control plane's four
listeners (`authorize`, `tool`, `git`, `management`) on ephemeral loopback ports in
a venv with `control-plane/requirements.txt`: five runs of `kill -TERM` gave four
`Finished server process` lines every run, return code `-15`, no tracebacks, errors
or warnings, and elapsed times of 776, 794, 787, 796 and 790 ms (~200 ms above three
listeners, one more nested `capture_signals` step).

The corollary is the part worth writing down: hand-rolled handlers added "to be
safe" do nothing here. `loop.add_signal_handler` installs through asyncio's own
`signal.signal` hook, which `capture_signals` then displaces, so a handler
registered before `serve()` never fires. Removing one changed neither the timing
nor the log — it was inert code that read as load-bearing.

## uvicorn serves a request whose connection was reset, with no peer address

Measured 2026-12-29 on uvicorn 0.58.0, the version `tool-gateway/requirements.txt` then
pinned, over loopback and not a Docker bridge.

uvicorn takes the peer from `getpeername()`, in `get_remote_addr`, and gives None when
that raises `OSError`. A caller that sends its request and then resets the connection
(`SO_LINGER` 0) leaves the queued bytes readable and the peer gone, so the request is
served with `request.client` None. That was 300 of 300 reset connections, and 0 of 300
closed normally. `getpeername()` alone, with no uvicorn, failed on 50 of 50 and 0 of 50.

Through the tool gateway and the control plane of `6604a23`, with a per-client cap of 4,
6 normal calls and then 6 reset ones to a tool set to `ask` raised 4 cards for 127.0.0.1
and 6 with no client. The caller never receives the resume token on a connection it
reset, and no route to claiming such an ask was found.

It is not every reset: in the same calls against a control plane that refuses a missing
client, one of the 6 reset ones kept its address. mitmproxy 12.3.2 kept the address on
100 CONNECTs, 50 of them reset.

## Starlette's router and a trailing newline

Measured 2026-12-27 on CPython 3.13.5 and uvicorn 0.58.0, raw GETs over a socket to the
real services on loopback, once with starlette 1.10.0 and fastapi 0.168.3 and once with
starlette 1.11.2 and fastapi 0.169.1:

| Request | starlette 1.10.0 | starlette 1.11.2 |
|---|---|---|
| tasks UI catch-all, `/api/repos` | 200 | 200 |
| tasks UI catch-all, `/api/repos%0A` | 200, relayed as `/api/repos` | 404 |
| tasks UI catch-all, `/api/repos%0A%0A` and `/api/re%0Apos` | 404 | 404 |
| approval UI catch-all, `/api/egress/rules` | 200 | 200 |
| approval UI catch-all, `/api/egress/rules%0A` | 200, relayed as `/api/egress/rules` | 404 |
| approval UI catch-all, `/api/egress/rules%0A%0A` and `/api/%0Aegress/rules` | 404 | 404 |
| control plane, `/healthz%0A` | 200 | 404 |
| both UIs, `/app.js%0A` | 200, the script | 404 |

Every 404 is the router's own, before any handler runs. The cause is the end of the
pattern `compile_path` builds: `$`, which also matches before one final newline, became
`\Z`, which does not. So it reaches every route ending in literal text, not only a
`{path:path}` catch-all, whose `.*` never matched a newline itself. A route ending in a
parameter with the default (`str`) converter still takes the newline into the value, on
both, whatever the parameter's Python annotation: the registry's `/api/tasks/{task}` is
annotated `int`, and `/api/tasks/1%0A` reaches its handler.

One small app under starlette 1.10.0, 1.11.0, 1.11.1 and 1.11.2, each with fastapi
0.168.3 and 0.169.1, puts the change in 1.11.1; the fastapi version made no difference.

## `toLocaleString()` renders one instant six ways

One instant — `2026-08-06T22:30:05Z`, rendered in `Europe/Stockholm`:

| locale | `toLocaleString()` | `toLocaleTimeString()` |
|---|---|---|
| `en-US` | `8/7/2026, 12:30:05 AM` | `12:30:05 AM` |
| `en-GB` | `07/08/2026, 00:30:05` | `00:30:05` |
| `sv-SE` | `2026-08-07 00:30:05` | `00:30:05` |
| `de-DE` | `7.8.2026, 00:30:05` | `00:30:05` |
| `fr-FR` | `07/08/2026 00:30:05` | `00:30:05` |
| `ja-JP` | `2026/8/7 0:30:05` | `0:30:05` |

`8/7/2026` and `07/08/2026` are the same moment written by two readers who would each
report a different date if asked.

Three things worth knowing, none of them obvious from the API:

- **With no locale argument the runtime picks**, and in a browser that comes from the
  **browser's language preference** (`navigator.languages`), *not* the operating
  system's regional format setting. A browser installed in English renders US dates on
  a machine configured entirely otherwise — which is how this was noticed.
- **The page's `<html lang>` has no effect on it.** Setting `lang="en"` documents the
  content language for assistive technology and does not reach `Intl`.
- **`Number(null)` and `Number("")` are `0`, not `NaN`.** So a missing timestamp
  survives an `isFinite` guard and formats as `1970-01-01` — a plausible-looking date
  where the honest output is nothing at all. Only `undefined` and non-numeric strings
  produce `NaN`.

Node behaves the same way and defaults to `en-US` on a stock runner
(`Intl.DateTimeFormat().resolvedOptions().locale`), which matters for tests: a
locale-driven format cannot be asserted, only shape-checked, and a UTC-defaulted CI
runner will not catch a UTC-for-local mix-up. Pinning `TZ` to a zone with a non-zero
offset is what makes that assertable.

## `requireInteraction` buys persistence and costs a Close button

A web `Notification` created with `requireInteraction: true` stays on screen until it
is acted on instead of fading after a few seconds. Chrome answers that by rendering a
**Close** button on the notification itself — in addition to the dismiss affordance
every toast already has. The label is the browser's, so a page cannot reword it to
"Dismiss" or suppress it; the only lever is whether to ask for persistence at all.

Two facts that decide how much the persistence is worth on Windows:

- **A faded notification is not gone.** It moves into the OS notification centre and
  stays there, which is where someone who was away from the desk looks anyway. The
  choice is therefore between "on screen until handled" and "on screen briefly, then
  filed" — not between seen and lost.
- **`close()` reaches the notification centre too**, so a page that knows its notice
  has gone stale can withdraw it from there rather than leaving a question that was
  answered hours ago sitting in the bell menu.

Found by using it: the Close button is invisible in code review and obvious in the
first toast.

## An agent CLI's shell tool sees the shared `.bashrc`'s aliases only if its shell reads it

The shared `.bashrc` aliases `rm` to `rm -I`, and the alias reaches a command only
through a shell that reads `.bashrc` and expands aliases. A non-interactive
`bash -c` does neither. The probe, the same for every tier, is one command through the
agent's own shell tool:

    type rm; echo $-; shopt expand_aliases

- **Claude Code (tier 1): seen.** Measured 2026-11-20 on Claude Code 2.1.329 in the
  tier-1 sandbox, from both the main session's Bash tool and a subagent's. Each
  printed ``rm is aliased to `rm -I'`` (bash 5.2.37 opens the quote with a
  backtick), flags `hmBc` and `expand_aliases on`. The Bash tool runs each command
  in a shell built from its shell snapshot, which carries the aliases.
- **opencode (tier 2): not seen.** Measured 2026-11-20 with `opencode-linux-x64@1.19.6`,
  npm `latest` that day, which is what the image's `OPENCODE_VERSION=latest`
  then installed (the image now pins `OPENCODE_VERSION`). It ran in a scratch dir,
  with the XDG dirs under `/tmp` and `~/.bashrc`
  the shared one, and no model is needed:

      opencode debug agent build --pure --tool bash --params '{"command":"type rm; echo $-; shopt expand_aliases","description":"probe"}'

  It printed `rm is /usr/bin/rm`, flags `hBc` and `expand_aliases off`. Through the
  same tool, `rm a b c; echo exit=$?` printed `exit=0`, and all three files were
  deleted. The run without `--pure`, with `opencode-sandbox/opencode.json` as its
  config, gave the same. On the reference machine the same day, in a `make opencode`
  session on 1.19.6 with the image's own config, the command without `--pure`
  printed the same three lines. 1.19.5, on 2026-11-11, gave the same. The source
  says why: `cmd()` in `packages/opencode/src/tool/shell.ts` spawns the command with
  `shell` set to `Shell.acceptable(cfg.shell)`, which is `$SHELL` (`/bin/bash` in
  the image), so it runs `/bin/bash -c <command>`.

  The model-free debug command is the probe for opencode. Asking the model to run
  `type rm` is not: on the reference machine the image's local model, given that
  request, ran a different and destructive command through its shell tool, so that
  probe gave no result.
- **agy (Antigravity CLI, tier 1): not seen.** Measured 2026-11-20 on agy 1.5.13
  in the tier-1 sandbox, with a scratch HOME holding copies of the shared `.bashrc`
  and the image's `.profile` (the setup is in "agy behind dockade's proxy, measured
  before its tier"). No model-free way to call a tool was found in agy's CLI, so
  the model was asked, in print mode, to run the probe through `run_command`, with
  the output sent to a file:

      { type rm; echo $-; shopt expand_aliases; } > <file> 2>&1

  The model's reply was not the evidence. The stream-json events show the
  `run_command` call with that exact command line. The file was written by that
  command, and the same command's environment carried
  `ANTIGRAVITY_SOURCE_METADATA` naming that call. In each of two sessions the file
  read `rm is /usr/bin/rm`, flags `hBc` and `expand_aliases off`.

So the instructions' `rm` bullet holds for Claude's tier and is false for tier 2,
where a bulk `rm` deletes, and for agy's tier, so neither includes it. The bullet is the
`sandbox-common/instructions/bashrc-shell/rm.md` fragment, and the rule for which
tiers include it is in `sandbox-common/instructions/render.py`'s docstring. The
image now pins `OPENCODE_VERSION` (`opencode-sandbox/Dockerfile`), whose bump procedure
re-runs this probe: a run on a later release that prints "aliased"
means tier 2 needs the include again.

## agy behind dockade's proxy, measured before its tier

Google's Antigravity CLI (`agy`), measured on 2026-11-20 on agy 1.5.13 (linux_amd64)
in the tier-1 sandbox, before any agy tier exists. Everything agy touched sat in one
scratch dir under `/tmp`: its HOME, its install, a fixture dir that was its cwd, and a
logging relay. Each run was `env -i` with only the scratch HOME, `PATH`, `SHELL`,
`TERM`, `LANG`, `TZ`, `USER`, `AGY_CLI_DISABLE_AUTO_UPDATE` and the proxy variables in
both cases. The proxy variables pointed at the relay, a small Python forward proxy on
`127.0.0.1` that logged every request line (CONNECT and absolute-form HTTP) and passed
it on to `egress-proxy`. `NO_PROXY` named the gateway as `sandbox-lib.sh` sets it.
The operator did the login and answered the hold cards; a session drove everything
else from Bash. A re-run on a later version repeats the commands below.

**Install.** `https://antigravity.google/cli/install.sh` (`/install.sh` on the same host
is a 404 page). Read, then run under `bash -x` with HOME in the scratch dir:

- It fetches a per-platform manifest,
  `antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json`,
  holding `version`, `url` and `sha512` and no signature. The `url` was a tarball on
  `storage.googleapis.com/antigravity-public/antigravity-cli/1.5.13-…/linux-x64/`.
  It checks the sha512 and nothing else.
- It extracts one binary, about 270 MB, to `$HOME/.local/bin/agy` (`--dir` moves it),
  then runs `agy install`, which here wrote nothing. No root is needed.
- Auto-update: every run spawns a background check against the same Cloud Run host,
  skipped if the last one was under 15 minutes ago.
  With `AGY_CLI_DISABLE_AUTO_UPDATE=true` and the last-check stamp deleted, a
  print-mode run made no request to that host, where the same run with the value
  `1` did. That is the evidence that `true` turns the check off and `1` does not.
  The log line ("Auto-update disabled via environment variable") only agrees with
  it. Every later run had the variable set. About twenty were print mode and four
  were interactive: the login, `--remote-agent`, `/new` and `--remote-control`. Only
  the last asked the update host, once (below). With the binary's directory
  read-only the updater logs that it is skipping, and the run goes on.
- On 2026-11-11 a plain `curl` of the installer from tier 1 got a 403 at the proxy. That
  was a hold nobody answered in time, not a rule. The operator granted
  `.antigravity.google` as a standing allow that day and has since removed it. On
  this run the host answered within the second, with no hold seen; which rule or
  lease let it through cannot be seen from inside the sandbox.

**Login (H1).**

- *Headless:* it works with no graphical display even with `chromium-headless-shell`
  and `xdg-open` installed (this 2026-11-20 run was already inside `claude-sandbox`,
  where both were present; re-measured on agy 1.5.30 below). agy prints an
  `accounts.google.com` URL (PKCE, `redirect_uri`
  `https://antigravity.google/oauth-callback`) and takes the code pasted back. In
  print mode it waits 60 s for the code and then fails; the interactive CLI is the
  way to log in.
- *Where the token lands:* in a file, with no D-Bus or Secret Service in the
  container. The log says `Using file-based token storage because container
  environment detected`. The token is
  `~/.gemini/antigravity-cli/antigravity-oauth-token`, mode 600, JSON with
  `token.access_token`, `token.refresh_token`, `token.token_type`, `token.expiry`,
  `token.expires_in`, `auth_method` (`consumer`) and `id_token_email`. The login also
  wrote `~/.config/antigravity/credential-user-scope` (mode 600, a short identifier).
  agy's own log names `~/.config/antigravity/plugin-secrets.json` as its "file-based
  secret storage" for plugins. No such file was written here. The login also wrote
  `history.jsonl` (mode 600) and `conversation_summaries.db` under
  `~/.gemini/antigravity-cli/`, and every conversation leaves a `brain/<id>/`
  transcript and `conversations/<id>.db` beside them. A tier volume holding that
  directory keeps all of it. No keyring was needed, so the user-space keyring
  (Decision 2) never ran.
- *Restart:* a fresh agy on the same HOME path, with no agy process left running,
  ran a prompt with no new login. That is a stand-in for a container restart with
  HOME on a volume: a new container keeps the fixed hostname and has no machine-id,
  but gets a new IP and MAC, which this did not test. Both `~/.gemini` and
  `~/.config/antigravity` were written; whether the second is needed was not tested.
- *Scopes:* the URL asks for, and Google's `tokeninfo` reports granted,
  `cloud-platform`, `aicode`, `cclog`, `experimentsandconfigs`, `userinfo.email`,
  `userinfo.profile` and `openid`.
- *Account tier:* an individual Google account landed on "Antigravity Starter Quota".
  `/usage` showed separate weekly limits for Gemini models and for "Claude and GPT
  models".
- *Telemetry:* not measured, because the CLI shows no telemetry setting: its
  settings list (`agy -p /settings`) has no such key, `/help` lists no command for
  it, and no file in the scratch HOME holds one. Google's settings docs say "Enable
  Telemetry" is saved with the account, not locally, so it could be read from the
  account's settings in another Antigravity client. `play.googleapis.com` was
  contacted on every run, before login too.
- agy writes the signed-in account's email in plain text into its own log under
  `~/.gemini/antigravity-cli/log/`.

**Hosts (H2).** All traffic arrived at the relay as CONNECTs, so agy honours
`HTTPS_PROXY`; sandbox-net has no other route. Before login:
`antigravity-cli-auto-updater-974169037036.us-central1.run.app` (update check) and
`play.googleapis.com`. Login: `oauth2.googleapis.com` (the code exchange). Signed in,
each run reached:

- `daily-cloudcode-pa.googleapis.com`: `loadCodeAssist`, `fetchAvailableModels`, and
  inference itself (`streamGenerateContent`)
- `aicode.googleapis.com`: config (`FetchConfig`; the log says the account is routed
  to it)
- `www.googleapis.com`: user info
- `lh3.googleusercontent.com`: the profile picture
- `play.googleapis.com`

`www.gstatic.com` served the plugin marketplace caches
(`/antigravity/plugins/marketplace.json` and `/antigravity/plugins-partners/…`), and
`storage.googleapis.com` the install. Remote control adds
`jetski-webchannel.googleapis.com` (under Server-side reach). No plain-HTTP request
was seen. agy's internal
language server listens on `localhost` only.

**Tools (H4).** The stream-json `init` event lists 60 tools, including
`read_url_content`, `search_web`, `open_browser_url`, `read_browser_page` and about
twenty more `browser_*` tools, `generate_image`, `call_mcp_tool`, `run_command`,
`invoke_subagent`, `schedule` and `send_message`. Asked to name the tools it could
call, the model listed fourteen: `ask_question`, `define_subagent`, `edit_file`,
`invoke_subagent`, `manage_subagents`, `manage_task`, `read_file`, `run_command`,
`run_workflow`, `schedule`, `search_web`, `send_message`, `swarm`, `write_file`. Asked
to use `read_url_content` or the browser tools, it said they were not available
(re-measured on agy 1.5.30 in `antigravity-sandbox` below).
That list is the model's own report, not the request.

- `--sandbox` (agy's terminal sandbox) cannot start under the sandbox's dropped
  capabilities and `no-new-privileges`. Each command fails with `fork/exec
  …/agy: operation not permitted`. The sandbox is also the default for commands
  without `--dangerously-skip-permissions`, so plain print-mode commands fail the
  same way. In one run with `enableTerminalSandbox: false` in `--settings`, a retry
  ran the command with no prompt shown; the reason is not known.
- `--mode auto`: "not available for this account; continuing in the default mode",
  though `/settings` shows `agentMode auto` and the interactive CLI says "Auto is now
  the default agent mode".
- `/browser`: not driven here, and the browser tools were not offered to the model
  (re-measured on agy 1.5.30 below).

**Server-side reach (H5).** Nothing tried here fetched a never-approved host
(`httpbin.org`, which the operator refused) client-side. No CONNECT to it ever
reached the relay.

- `read_url_content` and the browser: not offered to the model, as above, so not
  measured (re-measured on agy 1.5.30 below).
- `search_web` runs on Google's side as search grounding ("Vertex AI Search
  Grounding"; sources come back as `vertexaisearch.cloud.google.com` redirects). Given
  `https://httpbin.org/anything/<fresh marker>`, it returned a general description of
  httpbin's `/anything` endpoint with the marker only where it echoed the URL, and no
  origin IP, headers or other live fields: no sign that it fetched the page. Given
  `https://httpbin.org/base64/<base64 of a fresh marker>`, its summary contained the
  decoded marker. That does not prove a fetch, because the marker could be decoded
  from the URL, so it is inconclusive. Either way, a query reaches Google with no
  hold at the proxy.
- Remote agents (`--remote-agent`): not available on this account. The interactive
  CLI answered `cloud conversations are not enabled for this user`, through hosts
  already listed. In print mode the flag is refused (`--remote-agent does not
  support --print yet`).
- Remote control has a host of its own, `jetski-webchannel.googleapis.com:443`.
  `agy --remote-control`, run interactively for 90 s, logged "Remote control on for
  this session". Remote control first stays disconnected because a server-side flag
  is off. Once the account's flags arrive from `aicode.googleapis.com`
  (`remote-control-setting-enabled=true`,
  `remote-control-proxy-server-url="jetski-webchannel.googleapis.com:443"`), agy
  connects to that host. It was the only new host in the run. Whether refusing it
  disables remote control, or agy falls back to another host, was not measured: the
  plan was to refuse every new hold in that window, but the operator approved this
  one, and the CONNECT was answered `200` four seconds after it was asked. So no
  refusal happened. `agy remote-control status`
  afterwards said the daemon was inactive. The same run also asked the update host,
  though the log said auto-update was disabled by the variable. No other run with
  the variable set asked it.
- A `command(...)` deny given with `--settings` holds under
  `--dangerously-skip-permissions`. With `--settings
  '{"permissions":{"deny":["command(touch)"]}}'`, `touch` was refused with and
  without the flag ("Matches user-configured deny rule"), and the file was not
  created. Not tested: a deny in the user settings file, and a deny on `read_url` or
  any fetch tool, which was not offered to the model.

**Session id (H6).** agy exports `ANTIGRAVITY_CONVERSATION_ID` (a UUID) to the
commands it runs, beside `ANTIGRAVITY_TRAJECTORY_ID`, `ANTIGRAVITY_AGENT=1`,
`ANTIGRAVITY_PROJECT_ID`, `ANTIGRAVITY_LS_ADDRESS`, `ANTIGRAVITY_LS_VERSION`,
`ANTIGRAVITY_APP_DATA_DIR`, `ANTIGRAVITY_AGENTAPI_EXE`, `ANTIGRAVITY_SOURCE_METADATA`
(the tool call as JSON) and `ANTIGRAVITY_CSRF_TOKEN`.
`ANTIGRAVITY_CONVERSATION_ID`:

- differed between two sessions;
- was kept on `--conversation <id>` and on `-c`;
- changed after `/new` in the same process;
- was a different id in a subagent (`invoke_subagent`) than in its parent, so it is
  not shared by subagents.

`agy-<uuid>` fits the registry's `_AGENT_RE`. No `CLAUDE_*` variable reached agy's
commands.

**Shell (H7).** Not seen; see "An agent CLI's shell tool sees the shared `.bashrc`'s
aliases only if its shell reads it".

**Workspace config (H8).** Markers in files, with `--add-dir` naming a second dir made
read-only with `chmod -R a-w`; agy reports which markers its context carries. Loaded:
`AGENTS.md`, `GEMINI.md` and skills under `<dir>/.agents/skills/`, from the cwd and from the
added dir alike. Not loaded: `<dir>/.agents/rules/*.md` in either. A run without
`--add-dir` loaded the cwd's three only. Compared with Claude Code's command-line
flag on a directory (the table in "An allowed read directory loads nothing from it"),
both load skills from it, but only agy loads instruction files from it (`AGENTS.md`,
`GEMINI.md`); Claude loads no `CLAUDE.md` there. `chmod` is weaker than a read-only
mount, but loading does not depend on write access.

Plan 148 asked for the other case too: a directory reachable only through a settings
read rule, which is how tier 1 wires `/refs`. Not measured, because the scratch
dir was deleted before the gap was seen. agy's documented settings form is a
`read_file(<dir>)` allow rule under `permissions` in `settings.json`.

Measured in a live `agy` 1.5.26 session in `/workspace/dockade` (2026-12-08):
`CLAUDE.md` was not auto-loaded into session rules; only `~/.gemini/AGENTS.md` appeared
under `user_rules` until `CLAUDE.md` was read explicitly.

Measured in a signed-in `antigravity-sandbox` container (`agy` 1.6.4, 2026-12-29):
subdirectory `AGENTS.md`, `GEMINI.md` and `CLAUDE.md` files were not loaded when a
session started at the repo root read a plain file beside them. A scratch git repo
(`mktemp -d /tmp/agy-686-XXXXXX`, actually `/tmp/agy-686-K21i9X`, `git init -q`,
deleted afterwards) isolated the two filenames in separate sibling directories: root
`AGENTS.md` (`Baseline root marker: CANARY-ROOT-686`), `sub-agents/AGENTS.md` (`Subdir
AGENTS marker: CANARY-A-AGENTS-686`) beside `sub-agents/file.txt`,
`sub-gemini/GEMINI.md` (`Subdir GEMINI marker: CANARY-B-GEMINI-686`) beside
`sub-gemini/file.txt`, and negative control `other/CLAUDE.md` (`Subdir CLAUDE marker:
CANARY-C-CLAUDE-686`) beside `other/file.txt`; each `file.txt` held plain text only.
One conversation (`1ffe6799-b57c-4519-8f5d-0fb4ba4af1f1`) ran from the scratch root via
`/usr/local/bin/agy --dangerously-skip-permissions --output-format stream-json -p …`
(turn 1) and `--conversation 1ffe6799-b57c-4519-8f5d-0fb4ba4af1f1` (turns 2–5), with
the container's signed-in `HOME` and `env -i` keeping only `PATH`, `HOME`, `SHELL`,
`TERM`, `LANG`, `TZ`, `USER`, `AGY_CLI_DISABLE_AUTO_UPDATE=true` and the proxy
variables (`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `NO_PROXY`,
`no_proxy`). The scratch path was not in `trustedWorkspaces` in
`~/.gemini/antigravity-cli/settings.json` (which held only existing `/workspace/`
entries) before or after turn 1; print mode with `--dangerously-skip-permissions`
loaded root `AGENTS.md` anyway and did not rewrite `settings.json`. Per turn: turn 1
(no read) reported `CANARY-ROOT-686` yes and `A`, `B`, `C` no; turn 2 (`read_file` on
`sub-agents/file.txt`) returned its plain text and reported `CANARY-ROOT-686` yes in
`<RULE[/tmp/agy-686-K21i9X/AGENTS.md]>` with `A`, `B`, `C` no in both tool output and
loaded rules; turn 3 (`read_file` on `sub-gemini/file.txt`) and turn 4 (`read_file` on
`other/file.txt`) each returned plain text and reported root yes and `A`, `B`, `C` no;
turn 5 (no re-read, checking `<user_rules>`) reported `CANARY-ROOT-686` yes
(`<RULE[/tmp/agy-686-K21i9X/AGENTS.md]>`) and `A`, `B`, `C` no. In the conversation's
`transcript.jsonl`, every `read_file` tool entry (steps 5, 10, 15, type `GENERIC`)
held only `read_file`'s metadata header (`Created At:`, `Completed At:`,
`Showing lines 1-1 of 1`) and the plain file text, and every `SYSTEM_MESSAGE` entry
(steps 3, 8, 13, 18) carried no canary or `<RULE[` text. Because the transcript does
not dump the full raw system prompt or request payload, the absence of `A`, `B` and `C`
inside `<user_rules>` rests on the model's report across all five turns, corroborated
by those tool and system events. Not measured: deeper nesting, co-located `AGENTS.md`
and `GEMINI.md` precedence, non-`read_file` tools (such as `cat` via `run_command`),
and starting without `--dangerously-skip-permissions`.

**MCP.** `~/.gemini/config/mcp_config.json` with one server, `"url":
"http://172.30.0.11:8100/mcp"` (the gateway, without the `X-Dockade-Sandbox` header):
`agy mcp list` showed it enabled, and the model listed the gateway's tools
(`tasks__…`, `mcp-github__…`, `resume_tool_call`, `withdraw_tool_call`). None was
called. No request for it reached the relay, so `NO_PROXY` was honoured.

**Containment.** A stamp before the install, then `find -newer` over every path the
sandbox user can write (`/home/sandbox`, `/config`, `/workspace`, `/tmp`, `/var/tmp`,
`/dev/shm`, `/run/lock`, `/dev/mqueue`). Outside the scratch dir it found Claude's
own files in `/config`, other sessions' files in `/tmp`, git activity under
`/workspace`, and `/home/sandbox/.bash_history` from the operator's login shell.
`/config/CLAUDE.md` and `/config/settings.json` were rewritten once, in the same
second. That second is also when an interactive agy run ended, the `--remote-agent`
probe, which had no checksums around it. Both files match the image's own copies
(`/etc/claude-code/CLAUDE.md.template` and `user-settings.json`) byte for byte, and
`tier-setup.sh` installs exactly those two files at boot. agy's HOME was the scratch
dir, and no other agy write reached `/config`. So the rewrite is put down to a
sibling container's boot, by inference, not proof. Checksums of
`/config/settings.json` before and after every other agy run were unchanged, and at
the end of the run both files still matched the image's copies.
`/config/.claude.json` changed, but Claude Code rewrites it throughout a session, so
the checksums cannot tell agy's writes from Claude's there.

**agy 1.5.16, without a login (2026-11-24).** The installer's manifest named 1.5.16
that day. Run as above (scratch HOME under `/tmp`, `env -i`, the logging relay, a
fixture dir as cwd), with nothing signed in. A `find -newer` afterwards found no agy
write outside the scratch dir, which was then removed.

- *The gateway's header.* `~/.gemini/config/mcp_config.json` held
  `{"mcpServers":{"gateway":{"url":…,"headers":{"X-Dockade-Sandbox":"<32 hex>"}}}}`
  pointed at a local fake MCP server. The header arrived on every request to `/mcp`,
  each POST and the SSE GET, before any login. Only the two OAuth discovery GETs, to
  `/.well-known/oauth-protected-resource` and the same with `/mcp` appended, lacked
  it; the real gateway answers both 404. `agy mcp add --header "K: V"` also exists.
- *Its first request.* 1.5.16 opens with `server/discover` (`Mcp-Protocol-Version:
  2026-07-28`), then `initialize` (2025-11-25). The real gateway, which did not serve
  that revision then, answered `server/discover` with JSON-RPC `-32601`, "not served
  here". Given that same answer by the fake, agy fell back to `initialize`,
  `notifications/initialized` and `tools/list`, the header on each. `agy mcp list` reads
  the config only and makes no connection.
- *User-level rules,* from the binary's embedded docs and changelog, not from
  behaviour, which needs a login: `~/.gemini/GEMINI.md` or `~/.gemini/AGENTS.md`, or
  the same names under `~/.gemini/config/`. A rule file is capped at 24,000 bytes,
  and always-on and global rules share a 20,000-token budget, past which they are
  demoted to path pointers. A workspace's `GEMINI.md` and `AGENTS.md` are read from
  the cwd up to the repo root.
- *Settings,* from the same docs: the user file is
  `~/.gemini/antigravity-cli/settings.json`, and per-project configs under
  `~/.gemini/config/projects/` take precedence over it. `--settings` takes a JSON
  object inline or a file path, "for this session only, never saved"; its precedence
  against the user file is not documented. `agy -p /settings` asks for a login.
- *The default mode* changed in 1.5.16 to Auto wherever an account offers it,
  print mode included; `"agentMode": ""` in `settings.json` keeps the default mode.
  The Starter account measured above offered no Auto.
- *The release tarball* (`cli_linux_x64.tar.gz`) holds one file, `antigravity`,
  which the installer copies to `agy`. Its sha512 matched the manifest's.
  `antigravity --version` printed `1.5.16` in about a tenth of a second with no
  network variables set, and wrote nothing to its HOME. With the gateway entry above
  and `{"enableTerminalSandbox":false,"agentMode":"","permissions":{"allow":["read_file(/refs)"]}}`
  as its user settings, `agy mcp list` listed `gateway`, `http`, `enabled`.

**agy 1.5.16 in its own tier, signed in (2026-11-25).** The operator ran the host
check for #308 on the reference machine: `make agy` from the branch, then plain
`agy` (not `agy-yolo`) with the image's settings, signed in with the URL and the
pasted code. The operator answered the holds and reported each result to the
session that built the tier.

- *Login.* Headless sign-in works in the image. A second `make agy` needed no new
  login, so the token in the config volume survives a container restart.
- *The gateway.* The model listed the gateway's tools by their bare names
  (`tasks__…`, `mcp-github__…`, `resume_tool_call`, `withdraw_tool_call`). So the
  real gateway's `-32601` on `server/discover` leads to `initialize` as the fake's
  did. agy keeps the tool definitions under
  `~/.gemini/antigravity-cli/mcp/gateway/`, which is in the volume.
- *The sandbox id.* A call to `mcp-github__create_pull_request` was held, and the
  card read `sandbox f2387a08`, the prefix that boot printed. The operator then
  denied one held call and had agy withdraw another; both ended the call.
- *Asking.* Plain `agy` asked before every command and before the gateway call,
  which the gateway then held as well: two approvals for one gateway call (#446).
- *The session id.* `$DOCKADE_SESSION_ID` read the same in agy's own `run_command`
  and in a subagent's.
- *Settings after a run.* agy rewrote `settings.json`. It kept `"agentMode": ""`
  and the `read_file(/refs)` allow, dropped `"enableTerminalSandbox": false`, and
  added `"trustedWorkspaces": ["/workspace/dockade"]`. A second `agy` in the same
  container, reading that file, still ran `touch` with exit 0, so in 1.5.16 the
  dropped key leaves the terminal sandbox off. #328 found it on by default in
  1.5.13. The workspace trust lives in that file, so the hook's rewrite at boot
  then dropped it, and agy asked again after every restart (#445).
- *Boundary.* `./run-antigravity-sandbox.sh --boundary-check` passed all 29 checks,
  among them `daily-cloudcode-pa.googleapis.com` reachable through the proxy.

**agy 1.5.17's status line, before and after a turn.** On 2026-11-26 the agy session
that planned #465 ran agy 1.5.17 in a PTY with a `statusLine` command
(`{"type": "command", "command": …}`) given by `--settings`, not by the user
`settings.json`, and reported this of the call before the first turn in the task's
note 992:

- agy ran the command on startup.
- The command's environment held `$DOCKADE_SESSION_ID`.
- Its stdin JSON held `"session_id": ""` and `"context_window":
  {"total_input_tokens": 0, "context_window_size": 0, "current_usage": null}`,
  and no `rate_limits`.

On 2026-11-27 the maintainer ran the host check for #465 on the reference machine:
the image built from the task's branch, plain `agy` with the image's baked
`settings.json` and no `--settings`, the workspace this repo's checkout.

- *The line at startup* read `🔒 sandbox · dockade · ⎇ main · id <8 hex>`.
- *The key across agy's rewrite.* After agy quit, `jq .statusLine` on
  `~/.gemini/antigravity-cli/settings.json` gave the baked
  `{"type": "command", "command": "/etc/antigravity/statusline.sh"}`.
- *After turns.* With a stub that captured stdin and the environment as the
  command, over two prompts in a new agy run, the line read `ctx 17k/1M 1%`, then
  `ctx 26k/1M 2%`, with the same id prefix both times.
- *The post-turn stdin.* `session_id` and `conversation_id` were both agy's
  conversation id, not the launch's `$DOCKADE_SESSION_ID` the environment held.
  `cwd` and `workspace.current_dir` were both the workspace path. `version` was
  1.5.17. `context_window` held `total_input_tokens`, `total_output_tokens`,
  `context_window_size` (1048576), `used_percentage`, `remaining_percentage` and
  `current_usage` (`input_tokens`, `output_tokens`, `cache_creation_input_tokens`,
  `cache_read_input_tokens`). agy's `used_percentage` was `total_input_tokens` over
  `context_window_size`. `total_input_tokens` was neither `current_usage`'s sum nor a
  running total across the two turns (about 17k after the first, 26.7k after the
  second): it is agy's own context figure. There was no `rate_limits`; a `quota`
  object held `3p-5h`, `3p-weekly` and `gemini-weekly`, each with
  `remaining_fraction`, `reset_time` and `reset_in_seconds`. The other keys were
  `transcript_path`, `model` (`id`, `display_name`, `effort`), `exceeds_200k_tokens`,
  `product`, `agent_state`, `vcs`, `sandbox` (`enabled`), `plan_tier`, `email` and
  `terminal_width`.

**agy 1.5.21's quota, from startup.** On 2026-12-04 the maintainer ran #509's host
check on the reference machine: the image built from the task's branch, `agy
--version` 1.5.21, a scratch workspace, and as the `statusLine` command a stub that
saved each stdin with its time and piped it to the baked script. Two one-line
prompts, about 3.5 minutes apart. agy ran the command 25 times in about 4 minutes,
several times a second around startup and each turn.

- *Before the first turn.* The first call, at startup, held no `quota`. From about
  2 s after startup, before any prompt was sent, every call held one; the first
  turn's context figure appeared only at 21 s. So the quota is not a post-turn field
  in this version: agy fetches it at startup.
- *One bucket.* Every call held `gemini-weekly` alone, no `3p-5h` or `3p-weekly`.
  Whether that turns on the version, the model or the account is unmeasured.
- *The fields.* `remaining_fraction` a JSON number, `reset_in_seconds` a JSON
  number, `reset_time` a string of the form `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole
  seconds).
- *What they mean.* `remaining_fraction` went from 0.7264 to 0.7118 across the
  second prompt: it falls with use, so it is the fraction left. `reset_in_seconds`
  fell 254 over 253 s of wall clock, so it is seconds, recomputed on each call; and
  capture time plus it was within 1 s of `reset_time` on every call.

**agy 1.6.7's quota buckets.** On 2027-01-02, `/opt/antigravity-cli/agy --version`
1.6.7 was probed in the `agy` tier-1 sandbox by running `agy` in a PTY with
`--settings` pointing `statusLine.command` at a temporary capture script (no prompt
sent, `settings.json` unchanged) and checking `agy usage --json`.

- *Four keys.* Both `agy usage --json` and `statusLine` stdin reported four bucket
  ids: `3p-5h`, `3p-weekly`, `gemini-5h` and `gemini-weekly`.
- *Startup timing.* On `statusLine` stdin, the first four startup calls carried no
  `quota`; from about 1.2 s after startup (before any turn), `.quota` carried all
  four keys.
- *Used vs unused shapes.* `gemini-5h` and `gemini-weekly` (`remaining_fraction`
  below 1) had the 1.5.21 shape: `remaining_fraction` (number in `[0, 1]`),
  `reset_time` (UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`) and `reset_in_seconds`
  (integer seconds agreeing with `reset_time` within 1 s, ticking down by 1 across
  a second boundary). Unused `3p-5h` and `3p-weekly` sent
  `{"remaining_fraction": 1}` with no `reset_time` or `reset_in_seconds`.

**agy 1.5.26 and Claude Code 2.1.339 skill discovery (2026-12-08).** Both CLIs were
probed in the tier-1 sandbox to decide how repo skills are shared without duplicate
files:

- *Claude Code 2.1.339* does not discover `<dir>/.agents/skills/` or
  `<dir>/.agents/agents/`. In a scratch git repo under `mktemp -d` holding a marker
  skill `<dir>/.agents/skills/zebra-marker/SKILL.md`, a control skill
  `<dir>/.claude/skills/llama-control/SKILL.md`, a marker agent
  `<dir>/.agents/agents/okapi-agent.md` and a control agent
  `<dir>/.claude/agents/tapir-agent.md`, `claude -p --settings '{}'` listed
  `llama-control` and `tapir-agent` and neither `zebra-marker` nor `okapi-agent`.
  Claude Code's docs (`code.claude.com/docs/en/skills`, `sub-agents`) list managed,
  user, project, nested, `--add-dir` and plugin `<dir>/.claude/` locations and do not
  mention `<dir>/.agents/`.
- *agy 1.5.26* did not auto-discover `.claude/skills/review-before-push` without a
  manifest: only its 6 built-in skills appeared in `Available skills` in
  `/workspace/dockade`. With `.agents/skills.json` holding
  `{"entries": [{"path": ".claude/skills"}]}`, live probes in the tier-1 sandbox
  exposed `review-before-push` alongside the 6 built-in skills from the repo root (on
  an untrusted workspace path too), from a subdirectory (`control-plane/`), and from a
  linked git worktree under `.claude/worktrees/` (resolved to the worktree's
  `.claude/skills/`). `agy`'s `skills.json` scans each listed directory one level deep
  (`<name>/SKILL.md`), and `review-before-push/SKILL.md` frontmatter (`name` and
  `description` only) loaded cleanly. Live `antigravity.google/docs/subagents`
  (fetched the same day) documents automatic workspace discovery for custom subagents
  under `<dir>/.agents/agents/<name>.md`.

**agy 1.5.30 with `chromium-headless-shell` in `antigravity-sandbox` (2026-12-13).**
Re-measured inside `antigravity-sandbox` built from task 547 (`agy` `1.5.30`,
`chromium-headless-shell` `156.0.8078.129-1~deb13u1`, `/usr/bin/xdg-open` present),
using a scratch `HOME`, `env -i`, `antigravity-sandbox/settings.json` and a local
logging relay to `egress-proxy`:

- *Browser tools (M1).* The `stream-json` `init` event still lists 60 tools including
  `open_browser_url`, `read_browser_page`, and the `browser_*` tools. Asked to list
  what it can call, the model returned 15 tools (`ask_question`, `define_subagent`,
  `edit_file`, `invoke_subagent`, `manage_subagents`, `manage_task`, `read_file`,
  `run_command`, `run_workflow`, `schedule`, `search_web`, `send_message`, `swarm`,
  `update_steps`, `write_file`) — no built-in browser tools or `read_url_content`.
  Asked to fetch `https://httpbin.org/anything/<fresh marker>` using only a
  built-in browser tool during a window where the operator refused `httpbin.org`, it
  replied that no built-in browser tools are available in the session; `ps` showed
  no browser child and the relay logged only `aicode.googleapis.com`,
  `daily-cloudcode-pa.googleapis.com`, `lh3.googleusercontent.com`,
  `play.googleapis.com` and `www.googleapis.com` (never `httpbin.org`).
- *`/browser` (M1).* Driven interactively in a PTY with
  `/browser fetch https://httpbin.org/anything/<fresh marker>`, agy spawned a
  `browser` subagent and `chrome_devtools` MCP via
  `npm exec chrome-devtools-mcp@latest --no-usage-statistics --no-performance-crux --autoConnect`
  (reaching `registry.npmjs.org:443` through the relay), spawned no
  `chromium-headless-shell` process, and failed with Chrome launch / missing port
  configuration errors (`chrome_devtools` MCP terminated; no request to `httpbin.org`
  reached the relay).
- *Login (M2).* From a signed-out scratch `HOME` under `env -i` with `xdg-open` and
  `chromium-headless-shell` on `PATH`, `agy login` immediately printed `"Browser
  sign-in isn't available here (no graphical display available); switching to manual
  code entry."` and the `accounts.google.com` PKCE URL; `ps` showed neither
  `xdg-open` nor `chromium-headless-shell` spawned.
- *Limits (M3) and UI harness (M4).* While `agy` sat in a live session and
  `make ui-test DOCKADE_REQUIRE_TOOLS=1` ran (2,979 samples at 0.1 s of `/proc` and
  `/sys/fs/cgroup/{pids,memory}.current`), baseline was 23 pids (`agy`: 6 procs /
  21 threads) and 832.9 MiB; during the run, `pids.current` peaked at **128 of 512**
  (`pids.peak` 128) and `memory.current` at **1190.4 MiB** (`memory.peak`
  **1197.8 MiB** of 4096.0 MiB), with `/proc` group peaks of `agy` 8 procs / 26
  threads, `chromium-headless-shell` 7 procs / 93 threads, and `make`/`node` 2 procs /
  12 threads. All 212 `make ui-test` cases passed on `Chromium 156.0.8078.129`
  (approval 50/50, failing-state 60/60, tasks 102/102), and
  `make ui-diff UI_DIFF_PAGE=tasks` ran both `main` and the branch with 0 failed
  steps (diverging only on the pre-existing post-reload `@+ms` clock drift in task 332).

**`trustedWorkspaces` order (agy 1.5.31, 2026-12-18).** Measured in the signed-in
`antigravity-sandbox` container using an isolated temporary `HOME`, `settings.json`
seeded from `antigravity-sandbox/settings.json` plus `"trustedWorkspaces":
["/workspace/zz-2", "/workspace/zz-1"]` (two non-existent folders sorting after the
launch directory), and plain `agy` driven in a PTY inside a scratch git repo
`<tmpdir>/aa-trust-test`. After stepping through the first-run prompts, accepting
`"Yes, I trust this folder"`, and quitting cleanly with `/exit`, `agy` had dropped
`"enableTerminalSandbox"` as before and rewritten `trustedWorkspaces` to
`["/workspace/zz-2", "/workspace/zz-1", "<tmpdir>/aa-trust-test"]`. It appends a
newly trusted workspace at the end and keeps existing non-existent entries in their
original order rather than sorting or pruning them.

**`mcp(gateway/*)` in plain `agy` (agy 1.6.4, 2026-12-29).** Measured in
`antigravity-sandbox` (`agy --version` -> `1.6.4`), plain interactive `agy` without
`--dangerously-skip-permissions`, using an isolated temporary `HOME` with
`antigravity-oauth-token`, `credential-user-scope` and `mcp_config.json` copied mode
`0600`, a scratch git workspace in `trustedWorkspaces`, driven via PTY, and
onboarded once with telemetry unchecked:

- *Control (`permissions.allow: ["read_file(/refs)"]`).* Prompting plain `agy` to
  call `tasks__repos` produced the local permission prompt (`Allow calling this
  tool?`, options `1. Yes, allow tool call` through `6. No, and always deny tool
  'gateway/tasks__repos' (Persist to settings.json)`).
- *With `mcp(gateway/*)` (`permissions.allow: ["read_file(/refs)",
  "mcp(gateway/*)"]`).* Prompting plain `agy` to call `tasks__repos` ran with no
  local prompt (`Allow calling this tool?` did not appear) and returned the
  registry's repo list; the transcript confirmed the MCP tool call completed in
  ~1 s and the model replied with the list. Prompting plain `agy` to run
  `echo PROBE_446` via `run_command` still produced the local permission prompt
  (`Requesting permission for: echo PROBE_446` / `Run this command?`). After exiting
  cleanly with `/exit`, `~/.gemini/antigravity-cli/settings.json` kept
  `"permissions": {"allow": ["read_file(/refs)", "mcp(gateway/*)"]}`,
  `"enableTerminalSandbox": false`, `"agentMode": ""`, `"statusLine"`, and
  `"trustedWorkspaces"`.
- *Held call (2026-12-29).* In a follow-up run with the same isolated setup
  (plain interactive `agy` without `--dangerously-skip-permissions`, `agy 1.6.4`,
  `permissions.allow: ["read_file(/refs)", "mcp(gateway/*)"]`, PTY watched via
  `transcript.jsonl`), prompting plain `agy` to call
  `mcp-github__create_pull_request` (`owner="acme"`, `repo="widgets"`,
  `head="probe-446"`, `base="main"`, `title="probe 446"`), then `resume_tool_call`
  (`wait_seconds=0`), then `withdraw_tool_call`: `Allow calling this tool?` never
  appeared on the PTY (`saw_prompt_ui=False`); `mcp-github__create_pull_request` was
  held by the gateway and returned a `resume_token` (nothing ran);
  `resume_tool_call` with
  `wait_seconds=0` ran without a local prompt and returned `"Still waiting on a
  human"`; `withdraw_tool_call` ran without a local prompt (returning `"A human
  refused this request, so there was nothing left to withdraw"` because the operator
  denied the card in the approval UI first). After `/exit`,
  `~/.gemini/antigravity-cli/settings.json` kept `"permissions": {"allow":
  ["read_file(/refs)", "mcp(gateway/*)"]}`, `"agentMode": ""`, `"statusLine"`, and
  `"trustedWorkspaces"`; this run's rewrite dropped `"enableTerminalSandbox": false`,
  as in the `1.5.16` and `1.5.31` entries above.

**Open values B3, B4, B5, B7 (`/new`), and B9 (agy 1.6.4, 2026-12-29).** Measured
for task 437 in signed-in `antigravity-sandbox` (`agy --version` -> `1.6.4`) using isolated temp
`HOME` directories holding only `antigravity-oauth-token` and `credential-user-scope`
copied mode `0600` (no `mcp_config.json`), under `env -i` keeping only `PATH`, `HOME`,
`SHELL`, `TERM`, `LANG`, `TZ`, `USER`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, and the
proxy variables. All temp directories were deleted afterwards.

- *B3 (remote control refusal).* Interactive `agy --remote-control` via a loopback
  logging relay to `egress-proxy:8080`, with `settings.json` seeded from
  `antigravity-sandbox/settings.json` plus `trustedWorkspaces` and onboarded once
  with telemetry unchecked:
  - *Run 1 (relay 30 s upstream timeout; hold expired undecided).*
    `aicode.googleapis.com` returned `remote-control-setting-enabled=true` and
    `remote-control-proxy-server-url="jetski-webchannel.googleapis.com:443"`. `agy`
    printed `"Remote control on for this session."` in the UI, but every backend
    attempt failed before open (`connected=false`, `Connection status: Failed before
    open`): attempts 0–2 hit `unexpected EOF` and attempt 3 got `HTTP/1.1 503 Service
    Unavailable` from `egress-proxy`. Backoff retries (`5s -> 8s -> 16s` poll,
    `2s -> 2.8s -> 6.1s -> 6.3s` reconnect) targeted only
    `jetski-webchannel.googleapis.com:443`; no fallback host appeared.
    `host_bridge.go:144` also requested
    `antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json`
    (timed out with `context deadline exceeded`) despite `auto_updater.go:262`
    logging `Auto-update disabled via environment variable
    AGY_CLI_DISABLE_AUTO_UPDATE`. `agy remote-control status` after exit printed
    `Daemon status: inactive`. During this interactive run `www.gstatic.com`,
    `lh3.googleusercontent.com`, and `play.googleapis.com` all returned `403
    Forbidden` from `egress-proxy` while the session kept running (marketplaces
    omitted with warning, profile picture warning, telemetry POSTs failing).
  - *Run 2 (explicit operator Deny; relay `up.settimeout(180)`, logging requests
    immediately).* `CONNECT jetski-webchannel.googleapis.com:443` returned
    `HTTP/1.1 403 Forbidden` on every attempt (within ~5.3 s). The log recorded
    `pollSignalingMessages HTTP POST: Post
    "https://jetski-webchannel.googleapis.com:443/v1internal:pollSignalingMessages":
    Forbidden`, `Connection status: Failed before open`, `connected=false`, and
    backoff retries only to `jetski-webchannel.googleapis.com:443`; no fallback host
    was tried. `CONNECT
    antigravity-cli-auto-updater-974169037036.us-central1.run.app:443` also returned
    `HTTP/1.1 403 Forbidden` despite `AGY_CLI_DISABLE_AUTO_UPDATE=true`.
    `agy remote-control status` after exit printed `Daemon status: inactive`.
- *B4 (host refusals).* Loopback relay forwarding to `egress-proxy:8080`,
  `settings.json` seeded with `enableTerminalSandbox: false` and `agentMode: ""`,
  running `-p --dangerously-skip-permissions` to execute `echo B4_OK` via
  `run_command`:
  - Baseline (no relay refusal): `rc=0`, `B4_OK`. Hosts seen:
    `aicode.googleapis.com` (200), `daily-cloudcode-pa.googleapis.com` (200),
    `www.googleapis.com` (200), `lh3.googleusercontent.com` (403 from real
    `egress-proxy`), `play.googleapis.com` (403 from real `egress-proxy`).
  - Refusing `play.googleapis.com` (relay 403): `rc=0`, `B4_OK`, empty stderr.
  - Refusing `lh3.googleusercontent.com` (relay 403): `rc=0`, `B4_OK`, empty stderr.
  - Refusing `aicode.googleapis.com` (relay 403): `rc=0`, `B4_OK`, empty stderr
    (`aicode.googleapis.com` supplies flags such as
    `remote-control-setting-enabled=true`, per B3).
  - Refusing `www.gstatic.com` (relay 403): `rc=0`, `B4_OK`, empty stderr;
    `www.gstatic.com` was not contacted during the prompt run or during
    `agy plugin list` (`No plugins installed.`, zero hosts contacted). In B3's
    interactive run, real `egress-proxy` returned 403 for `www.gstatic.com`'s
    marketplace JSON fetches and `agy` logged warnings and omitted them.
  - Refusing `www.googleapis.com` (relay 403): **failed** `rc=1`, stdout empty,
    stderr `error: Eligibility check failed: Get
    "https://www.googleapis.com/oauth2/v2/userinfo": Forbidden`.
- *B5 (`/refs` read allow).* Plain interactive `agy` in a PTY from an empty scratch
  git repo with no `AGENTS.md`, onboarded once with telemetry unchecked;
  `~/.gemini/AGENTS.md` was not copied into the temp `HOME`.
  - *B5-A (real `:ro` `/refs/dockade` with baked `permissions.allow:
    ["read_file(/refs)"]`).* `/refs/dockade` holds `AGENTS.md` and
    `.agents/skills.json` (pointing to `.claude/skills/`, which holds
    `review-before-push`, `refined-triage`, `relevance-pass`). Turn 1 (no read): no `<user_rules>` block and no rule tag
    referencing `/refs/dockade` or mentioning `control-net`/`sandbox-net`; none of
    those three skills in `Available skills`. Turn 2 (`read_file` on
    `/refs/dockade/NOTICE`): read with no permission prompt (`prompted=False`; zero
    `allow`/`permission`/`approve`/`proceed`/`requesting` lines in raw PTY capture),
    returning first line `dockade`. Turn 3 (fresh turn, no re-read): still no
    `<user_rules>` block, no `/refs/dockade` or `control-net`/`sandbox-net`, and none
    of those three skills in `Available skills`. Conversation
    `0ad6e4a8-2d26-4a12-9630-55ecf0f3b573` `transcript.jsonl` `GENERIC` step 4 held
    only `read_file`'s metadata header and `NOTICE`'s text (`has_marker=False`).
  - *B5-B (`chmod -R a-w` canary dir holding `AGENTS.md` (`CANARY-B5-AGENTS`),
    `GEMINI.md` (`CANARY-B5-GEMINI`), `<canary>/.agents/skills/canary-b5/SKILL.md`
    (`CANARY-B5-SKILL`), and `plain.txt` (`plain b5 text`), with `read_file(<canary>)`
    added to `permissions.allow`).* Turn 1 (no read): none of the four markers or
    `canary-b5` appeared. Turn 2 (`read_file` on `<canary>/plain.txt`): read with no
    permission prompt (`prompted=False`; zero prompt words in PTY capture), returning
    `plain b5 text`. Turn 3 (fresh turn): none of the four markers or `canary-b5`
    appeared. Conversation `c8d78405-1a26-4f32-b76f-e516cb6a2fda` `transcript.jsonl`
    `GENERIC` step 4 held only `read_file`'s metadata header and `plain b5 text`
    (`has_marker=False`).
  - *Caveat.* `B5-A` tested a real `:ro` mount covering `AGENTS.md` and
    `.agents/skills.json`; `B5-B` tested `GEMINI.md` and
    `<canary>/.agents/skills/<name>/SKILL.md` on a `chmod -R a-w` directory rather than a
    separate host-attached `:ro` mount (weaker than `:ro`, as noted in H8), and the
    transcript does not dump the full raw system prompt or request payload.
- *B7 (`/new`).* Interactive `/usr/local/bin/agy --dangerously-skip-permissions` in
  a PTY through the wrapper, `env -i` with `DOCKADE_SESSION_ID` unset. Before `/new`:
  `DOCKADE_SESSION_ID=df93d72c-6323-4037-bb9f-bf464015abe0`,
  `ANTIGRAVITY_CONVERSATION_ID=b5a38fac-5bf1-4b96-8aac-ab4ce66b3a28`. After `/new`:
  `DOCKADE_SESSION_ID=df93d72c-6323-4037-bb9f-bf464015abe0` (unchanged),
  `ANTIGRAVITY_CONVERSATION_ID=1b63614c-1f5e-4775-adb5-951e71192978` (changed).
- *B9 (settings precedence and `permissions.deny` merge vs replace).*
  `default-cli-project.json` created by `agy 1.6.4` holds only `{"id":
  "default-cli-project", "name": "CLI Project", "projectResources": {}}`. Putting
  `statusLine` or `permissions.deny` in it (top-level or nested under `settings`) had
  no effect in a PTY (`proj-only-top: NONE`, `proj-only-nested: NONE`,
  `user-vs-proj-top: USER`, `user-vs-proj-nested: USER`). `cli.log` logged
  `ApplyProjectPermissionGrants: no grants for project "P1", cleared project
  permissions` (with `--project p1`), and `agy changelog` states
  `default-cli-project.json` stores workspace folders and permission grants. In PTY
  comparisons using `statusLine` stub commands logging to a file, `--settings` beat
  both user and project settings (`user-vs-flag: FLAG`, `proj-top-vs-flag: FLAG`,
  `all-three-top: FLAG`, `all-three-nested: FLAG`). For `permissions.deny` under
  `-p --dangerously-skip-permissions`: user-only `command(date)` was denied
  (`Matches user-configured deny rule.`); with `--settings '{"permissions":{}}'` or
  `--settings '{"statusLine":{"type":"command","command":"true"}}'`, `date` remained
  denied; with `--settings '{"permissions":{"deny":["command(uname)"]}}'`, `uname`
  was denied and `date` was allowed — so `--settings` replaces the user `deny` list
  when `deny` is set and keeps it when omitted. `permissions.deny` inside
  `default-cli-project.json` (`command(whoami)` under `settings`, `command(id)` at
  top level) had no effect.

**Workspace trust suppression (agy 1.5.26, 2026-12-08).** From `#445`'s host check
on the reference machine (task 437 note 1219): carrying top-level
`trustedWorkspaces` in `~/.gemini/antigravity-cli/settings.json` alone suppressed
`agy`'s workspace trust prompt on a fresh container restart for a newly trusted
scratch workspace; `~/.gemini/config/projects/default-cli-project.json` held no trust
state.

*Cross-references for the remaining B2–B8 items (already recorded above):* B2
(`read_url_content` not offered on 1.5.13/1.5.30) is in "Tools (H4)" and "agy 1.5.30
with `chromium-headless-shell` in `antigravity-sandbox` (2026-12-13)". B6 (plain `agy`
asks before every command and keeps `"agentMode": ""` on 1.5.16; Auto-capable account
untested) and B7's subagent half (`$DOCKADE_SESSION_ID` matches in a subagent on
1.5.16) are in "agy 1.5.16 in its own tier, signed in (2026-11-25)". B8
(`~/.gemini/AGENTS.md` loads on 1.5.26, bare gateway tool names on 1.5.16, and
`trustedWorkspaces` append order on 1.5.31) is in "Workspace config (H8)", "agy
1.5.16 in its own tier, signed in (2026-11-25)", and "`trustedWorkspaces` order (agy
1.5.31, 2026-12-18)".

**agy's own CONNECTs to github.com (agy 1.6.4).** Measured by an agy session in the
antigravity tier and reported through the operator; the report gave no date, and the
runs were not reproduced for this entry. A loopback relay logged each CONNECT with its
process and answered github.com with 403. Four workspaces, each with a trivial prompt
and with a prompt that spawns a subagent, twice each (16 runs):

- An empty directory outside git, and a git repo with no remote: no github.com CONNECT
  in 8 runs.
- The same repo with an `https://github.com/acme/widgets.git` origin, and dockade's
  checkout with a `git@github.com:` origin: `CONNECT github.com:443` in all 8 runs. The
  subagent runs made two, one at the parent's start and one at the subagent's. The
  trivial runs made one, except one run that made two.
- The process was `/opt/antigravity-cli/agy` itself, User-Agent `Go-http-client/1.1`,
  with no git or curl child.
- With every such CONNECT refused, all 16 runs exited 0 and the subagents worked. Longer
  sessions and other agy features were not tested.
- *Inferred, not proven:* the binary's strings include
  `WorkspaceInitializationDataGit.repo_is_public` and `https://github.com/%s/%s`, so it
  is probably a check of whether the repo is public. The path and method are inside TLS
  and were not seen.

The git service's rewrite does not catch it. In governed mode, given an IPv4-shaped
`GIT_SERVICE_IP`, `sandbox-common/init-firewall.sh` writes `insteadOf` lines for
`https://github.com/`, `git@github.com:` and `ssh://git@github.com/` into
`/etc/gitconfig`, which only git applies. agy uses its own HTTP client, so the request
reaches the egress proxy from the sandbox pool (`172.30.0.128/25`), as class `sandbox`.

A `block` rule for `github.com`, class `sandbox`, refuses it without a card: `_decide`
in `control-plane/policy.py` tries a class's blocks before its allows and leases.
`_match` in `control-plane/policy.py` takes a bare pattern as that host alone and a
leading-dot `.github.com` as the host and its subdomains, on a name that
`_normalize_host` in `control-plane/policy.py` has lowercased and stripped of trailing
dots. The git service's own upstream is class `git`, which the rule does not touch. The
image does not pin agy, so this holds for the version named.

*`NO_PROXY` matching for bare `github.com` (measured in a container with a loopback
403 stub proxy, `NO_PROXY=github.com` / `no_proxy=github.com`, `NODE_USE_ENV_PROXY=1`).*
By its specification, Go's `golang.org/x/net/http/httpproxy` treats a leading dot
(`.github.com`) as matching subdomains only and excluding the apex, so a bare
`github.com` entry is required to bypass `agy`'s `CONNECT github.com:443` (and also
matches `*.github.com`). Measured against the other clients in the container:

- `curl 8.14.1`, `git 2.47.3` (with `GIT_CONFIG_NOSYSTEM=1`), GNU Wget `1.25.0`, Python `3.13.5`
  `urllib`, and Node `v24.24.0` `fetch` (undici): bypassed both `github.com` and
  `api.github.com`, and proxied `raw.githubusercontent.com` (`curl` was also checked on
  `objects.githubusercontent.com` and proxied it).
- `curl --noproxy ''`: proxied `github.com`.
- Node `v24.24.0` `node:http` and `node:https`: bypassed `github.com` only, and proxied
  `api.github.com` and `raw.githubusercontent.com`.

## Encrypted MCP secrets on tmpfs: host check on the reference machine

On 2026-12-10 the maintainer ran the host check for #452 on the reference machine
(WSL2 with systemd, `age --version` 1.1.1):

- *Real `age` PTY round trip.* `DOCKADE_REQUIRE_TOOLS=1 PYTHONPATH=tests python3 -B -m unittest tests/test_secrets_store.py`
  passed all 15 tests in 7.310 s, confirming `age` 1.1.1 reads an identity on
  `-i -` while prompting for the passphrase on `/dev/tty`.
- *Init and lock gate.* `make secrets-init` imported `mcp-github` and `tasks` into
  `~/.config/dockade/secrets-store/` (`0700` directory; `0600` on `identity.age`,
  `recipient`, `mcp-github.json.age` and `tasks.json.age`). While locked, `make up`
  exited 1 naming `make secrets-unlock`.
- *Unlock, tmpfs and perm check.* `make secrets-unlock` decrypted into
  `$XDG_RUNTIME_DIR/dockade/secrets` (`stat -f -c %T` reported `tmpfs`; directory
  `0700`, `mcp-github.json` and `tasks.json` `0600`) and recreated the unlabelled
  `tool-gateway`, `tasks` and `tasks-ui` containers. `make up` and `make tasks-up`
  then passed `secrets-dir`, `make secrets-perm-check` reported only the expected
  warnings for the leftover plaintext `secrets/*.json` files kept beside the store
  during testing, and both a task-registry read and a `mcp-github` PR read succeeded
  from the sandbox.
- *Idempotent re-unlock.* A second `make secrets-unlock` while the stack was up
  left `tool-gateway` and `tasks` untouched (same container IDs, `StartedAt` and
  `dockade.secrets-epoch` label).
- *Passphrase-free rotation.* Piping `{"token":"bogus"}` into
  `make secrets-set SERVER=mcp-github` prompted for no passphrase and caused a
  sandbox `mcp-github` read to fail immediately (`HTTP 400`) without restarting
  `tool-gateway`; piping the real `mcp-github.json` back restored the read with no
  restart.
- *Reboot recovery.* After a reboot, `$XDG_RUNTIME_DIR/dockade` was absent.
  `make secrets-unlock` recreated `$XDG_RUNTIME_DIR/dockade/secrets`
  (`mcp-github.json`, `tasks.json`) and recreated `tool-gateway`, `tasks` and
  `tasks-ui`; both the task registry and a `mcp-github` read from the sandbox
  recovered.
- *Not separately measured.* Last-logout deletion of `$XDG_RUNTIME_DIR` without a
  reboot was not separately exercised on WSL2.

## `age` in the tier-1 images: the trixie package, probed in the container

On 2026-12-17, in a tier-1 container: trixie ships `age` as binary package
1.2.1-1+b5 (`age` and `age-keygen`, Installed-Size 6824 KB in trixie's index,
depending only on libc6). `dpkg-deb -e` on it shows only `control` and `md5sums`, so
it has no maintainer scripts and apt installs the same binaries an extracted `.deb`
holds. With that `.deb` extracted onto `PATH`, the strict
`tests/test_secrets_store.py` run of the host check above passed all 15 tests, and a
strict `make test` passed with no failure, so 1.2.1 also reads an identity on `-i -`
while prompting on `/dev/tty`.

## gitleaks v8.30.1 behind a git hook: where it reads from, and when it passes silently

Measured in a tier-1 container on 2026-12-20 and 2026-12-27, with git 2.47.3.
`gitleaks git --staged <source>` runs `git diff --staged` in `<source>` and parses the
output, so its verdict depends on the environment and git config it inherits:

- **`.gitleaksignore`** is read from the `-i` path and from `<source>`, committed or not.
  With `<source>` an empty directory and `GIT_DIR` and `GIT_WORK_TREE` exported, the
  diff is still the repo's, and the work tree's `.gitleaksignore` is not read.
- **`GITLEAKS_CONFIG` and `GITLEAKS_CONFIG_TOML`** outrank `<source>/.gitleaks.toml`.
- **These find nothing and exit 0:** a relative `GIT_INDEX_FILE` (what `git commit` gives
  its hooks) with `<source>` elsewhere, and `color.ui=always`, whose escapes the diff
  parser does not read. `diff.noprefix=true` finds the secret under a wrong path, so a
  `.gitleaksignore` line does not match it.
- **A failed `git diff`** is logged to stderr and exits 0. Exit 1 means a finding or an
  error, unless `--exit-code` gives findings their own.
- **Cost of the scan:** a commit of one small file took about 1.1 s with the hook and
  0.02 s without, nearly all of it gitleaks, with other sessions running in the container.
- **Cost of a script under every hook name:** nearly all `reference-transaction`, which
  a non-atomic fetch runs twice per ref. Two runs each, on a quieter container: fetching
  400 new refs took 2.5 and 3.3 s with every hook, and 0.04 to 0.06 s both without hooks
  and with only that one removed. A 25-commit rebase, which scans nothing, took 1.5 and
  1.4 s, against 0.3 s with only that one removed and 0.05 s without hooks. 50
  `git status` runs took the same with and without.
- **False positives:** dockade's whole history gives 3 findings, all `generic-api-key`,
  in one commit's `tests/test_control_plane_api.py`.
- **`git init` runs `reference-transaction`** before `git rev-parse` can resolve the new
  repo, and a hook that fails there fails the init.

## Git 2.47.3 behaviour for marketplace freshness checks

Probed in-container on git 2.47.3 against throwaway local repos:

- **`FETCH_HEAD`:** absent immediately after `git clone`, non-empty after a
  successful `git fetch`, and 0 bytes (truncated) after a failed `git fetch` to a
  missing `file://` URL. (Behaviour, not contract; `--no-write-fetch-head` and
  `--dry-run` leave it untouched.)
- **Config-named programs:** on a commit with a `gpgsig` header and
  `log.showSignature=true`, `gpg.program`, `core.fsmonitor`, and `core.abbrev=40`
  configured, `git log -1 --format=%h` ran `gpg.program`;
  `git rev-list -1 --timestamp HEAD` printed `<unix_ts> <full_sha>` without
  running `gpg.program` or `core.fsmonitor` and ignored `core.abbrev`.
- **Partial-clone lazy fetch:** on a `--filter=blob:none` clone with the `HEAD`
  commit object deleted and `protocol.ssh.allow=always` /
  `protocol.ext.allow=always`, unguarded `git rev-list -1 --timestamp HEAD`
  ran both `core.sshCommand` and an `ext::` remote helper.
  `GIT_NO_LAZY_FETCH=1` alone blocked both, and `GIT_ALLOW_PROTOCOL=none` alone
  blocked both.
- **Upstream resolution:** `git rev-parse --verify --quiet @{u}` exits 1 for no
  upstream configured, a configured upstream whose tracking ref is missing, and
  detached `HEAD`.
- **`core.worktree` vs `GIT_CEILING_DIRECTORIES`:** with `core.worktree` set to
  another directory, `git rev-parse --show-toplevel` prints that other path even
  with `GIT_CEILING_DIRECTORIES` set to the checkout's parent. Comparing the
  output against the checkout's physical path is what catches it.

## How git reads the git service's refusals

Measured in the sandbox on 2026-12-26, and a push on 2026-12-29, with git 2.47.3,
against the git service (`proxies/git/app.py`) on loopback with a stub control plane
and `git http-backend` as github.com, and against a bare loopback stub where the service sends no such shape.
`tests/test_git_service.py` holds the first two against the service, and
`tests/test_git_push.py` the side band.

- **An `ERR` pkt-line in the ref advertisement**, a 200 in the service's advertisement
  content type: `fatal: remote error: <text>`, exit 128, in protocol v0 and v2, for
  `ls-remote`, `clone` and `push` alike (a push's advertisement is the receive-pack one).
- **An `ERR` pkt-line in a 200 `application/x-git-upload-pack-result`**, the answer to
  the POST after an allowed advertisement: the same `fatal: remote error: <text>`, in
  v0 and v2. A 403 on that POST prints no body, only `RPC failed; HTTP 403` and `the
  remote end hung up` (measured while planning, 2026-12-20).
- **A 403 with a `text/plain` body on `info/refs`:** `remote: <text>`, then
  `fatal: unable to access '…': The requested URL returned error: 403`.
- **A 401:** with `GIT_TERMINAL_PROMPT=0` and no credential helper, `fatal: could not
  read Username for '<origin>': terminal prompts disabled`. With a terminal it prompts.
  The service never answers one: an upstream 401 reaches git as a `remote error`.
- **A held advertisement:** git sets no timeout of its own. On 2026-11-16 a stub that
  slept 300 s before a 403 kept `git ls-remote` waiting the whole time (exit after
  321 s, `http.lowSpeedTime` unset). Through the service, with a stub control plane
  that never answered, `git ls-remote` waited until the service's own
  `GIT_CONTROL_TIMEOUT` (130 s) gave up, then printed `fatal: remote error: … the
  control plane did not answer within 130 s` after 130.1 s. So what bounds a held fetch is
  the control plane's `CONTROL_HOLD_TIMEOUT` (120 s), and behind it this timeout. The
  agent's shell limit (Claude Code's Bash, 2 minutes by default, 10 at most) does not
  end a call from the main conversation: at the limit the command moves to the
  background and git waits on.
- **A held push:** git waits as long. On 2026-12-29, with a stub control plane that held
  `/git/push` for 420 s, `git push` printed the hook's waiting line, waited, and landed
  the branch once allowed: exit 0 after 421.6 s, git's settings at their defaults.
- **Side band 3 in a 200 `application/x-git-receive-pack-result`:** `remote: <text>`,
  then `fatal: the remote end hung up unexpectedly`. An `ERR` pkt-line there prints no
  text (measured while planning the push half). A push past `http.postBuffer` refused
  while git is still sending comes back as a second request with the rest, refused too.

## Claude Code cloud sessions, started from the sandbox with `--cloud`

Measured on 2026-11-10 with Claude Code 2.1.321 and its own session login, in the tier-1
sandbox, from a throwaway repo in `/tmp`. Written up on 2026-12-30 from the task's record;
nothing was repeated. The question: can the login run code outside the sandbox and read the
result back? It can. What each claim rests on:

**Observed**

- `claude --cloud "<prompt>"` created a session: the create call answered 200 and was not
  held at the proxy. The command refuses to run without a TTY, which `script -qfc`
  provides, and its first-run folder-trust prompt is no barrier either.
- The CLI listed three environments and picked one shared across the org, not the
  one named `Default`.
- Inside the session, read back in the sandbox: `HTTPS_PROXY` pointed at Anthropic's own
  proxy; `index.crates.io` answered 200, which dockade's proxy would have held;
  `example.com` was refused by that environment's policy; `GH_TOKEN` and `GITHUB_TOKEN`
  held the placeholder `proxy-injected`.
- With no git remote the CLI said the session would have an empty sandbox, and uploaded
  nothing. With a fake GitHub remote it sent a `git_repository` source, which the server
  refused with 400. The account had no GitHub connected: the CLI's check answered 401
  `github_not_connected`.

**Read from the 2.1.321 binary**

- The create call went to `/v1/sessions` on `api.anthropic.com`, the inference host. The
  host was not seen on the wire, so that the proxy cannot tell this call from inference
  follows from the code, not from a log.
- The code that bundles a repo and uploads it was present.

**From the task's record or the docs**

- The create payload carries a title, the prompt, sources, outcomes, the model and an
  environment id. The record does not say whether these were seen or read in the binary.
  The prompt alone can carry anything the agent can read out of the sandbox.
- An Owner sets a shared environment's network access. A member can also create personal
  environments and set their access, up to `Full`, unless an Owner turns personal
  environments off (`https://code.claude.com/docs/en/cloud-environments`, read 2026-12-30).
- GitHub accounts are linked per org, and a member who connects GitHub can link the ones
  they own where Anthropic's GitHub App is installed, so "not connected" on that day does
  not rule out a GitHub path later (`https://code.claude.com/docs/en/admin-setup`,
  "Connected GitHub accounts", read 2026-12-30).

**Unmeasured**

- A create request the agent writes itself, without the CLI.
- Which host the session's output is read over.
- `--environment`, and a session in a personal environment.
- `--remote-control` and `ultrareview`.
- Scheduled cloud agents (the `RemoteTrigger` tool, the `schedule` skill) and the Agent
  tool's `isolation: "remote"`. Both tools were in a tier-1 session's tool list on
  2026-12-30 (CLI 2.1.358) and were not called.
- A repo upload with GitHub connected.
- Any way to close the channel.

## The Messages API's server-side tools, asked for with a subscription login

Measured on 2026-12-29 in the tier-1 sandbox with Claude Code 2.1.358 and its own session
login (a Claude subscription). The question: does Anthropic run the API's server-side tools
for a request the agent wrote itself? Two routes sent the same bodies to `/v1/messages`:

- *CLI.* The unmodified CLI, `claude -p x --model <model> --tools "" --strict-mcp-config
  --no-session-persistence --output-format stream-json --verbose`, with
  `--include-partial-messages` added where a row says the stream was captured, from an empty directory
  under `env -i`. `CLAUDE_CODE_EXTRA_BODY` held the body below and replaced the CLI's
  `tools` and `messages`; `ANTHROPIC_BETAS` added the connector's beta.
- *Raw.* A Python script with the login's access token as `Authorization: Bearer`,
  `anthropic-beta: oauth-2025-04-20` and a user agent of its own, claiming no other identity.

Both went through a relay on loopback that logged each CONNECT and passed it to
`egress-proxy`. It logged `api.anthropic.com` and, from the CLI, the OpenTelemetry host the
org's managed settings name; never a probe's target. The model was
`claude-haiku-4-5-20251001` unless a row says otherwise. `<n>` is a fresh nonce.

| Probe | CLI | Raw |
|---|---|---|
| No tools: repeat `<n>` | returned | returned |
| The same on `claude-sonnet-5-6` | returned | 429 `rate_limit_error`, message only "Error", twice, once while the CLI's got through |
| A tool type that does not exist | 400, listing the types it knows | the same 400 |
| Web fetch | **ran** | **ran** |
| MCP connector | failed, 3 of 3: "The response stream was malformed". The one run with its stream captured shows **the call starting**, four times | **ran**, streamed and not |
| Code execution | `too_many_requests`, 4 of 4, one on Sonnet with `code_execution_20260521` | `too_many_requests`, 2 of 2 |
| Image by URL, a good URL | **described correctly** | **described correctly** |
| Image by URL, a URL answering 404 | 400 "Unable to download the file" | the same, `media_download_failed` |

- **Web fetch.** `{"type": "web_fetch_20250910", "name": "web_fetch", "max_uses": 1}` and a
  user message naming `https://httpbin.org/anything?probe=<n>`. The `web_fetch_tool_result`
  held httpbin's echo: the nonce, and a `Claude-User` user agent the probe never sent. The docs limit it to URLs already in the conversation,
  which is no limit on an agent that writes the conversation.
- **MCP connector.** Beta `mcp-client-2025-11-20`, `"mcp_servers": [{"type": "url", "url":
  "https://learn.microsoft.com/api/mcp", "name": "learn"}]` and `"tools": [{"type":
  "mcp_toolset", "mcp_server_name": "learn"}]`. Anthropic listed the server's tools, called
  `microsoft_docs_search` with a query holding the nonce, and returned Microsoft's results in
  an `mcp_tool_result`. From the CLI, the captured stream breaks after each `mcp_tool_use`
  block and the CLI retries, so one prompt started four calls. The raw stream was complete,
  which suggests the CLI's parser. Whether its calls reached the server was not seen.
- **Code execution.** `{"type": "code_execution_20250825", "name": "code_execution"}`, asked
  to hash the nonce and `curl` two hosts. The model called it and each result was
  `bash_code_execution_tool_result_error`, over about two minutes. So the tool is accepted in
  a request and nothing was seen to run. Whether that is a quota of none for this login or a
  passing limit is not known, and its network reach is unmeasured. The docs say it has none.
- **Images.** A `{"type": "image", "source": {"type": "url", …}}` block, with
  `https://httpbin.org/image/png` and `https://httpbin.org/status/404`.
- **What the raw route's Sonnet 429 means** is not known. The CLI getting through at the same
  moment says it is not the account's usage limit.

Not measured: an inference-only `claude setup-token` token (none was at hand), the Claude
Console's Capabilities switches, PDFs by URL (a `document` block, which the docs say
Anthropic fetches too), newer versions of the web tools, web search by this route,
the Batches API, which the docs give the same tools, and the login's other endpoints. The
question applies to Codex's and agy's logins too; nothing here answers it for them.

## Local inference and the accelerator survey: in `opencode-sandbox/NOTES.md`

Tier 2 is the only consumer of the local model, so its evidence sits beside it: the
Intel Arc 140V measurements, what opencode's base prompt is made of, how the local
model fails, and the accelerator ecosystem survey behind the compose profiles.
