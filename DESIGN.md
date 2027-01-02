# Design

Architecture and rationale for dockade. See `AGENTS.md` for working
conventions and invariants.

## Mental model (read this first)

The whole system is one sentence: **an AI agent can reach nothing directly, so every
consequential action has to travel a governed path that can be policed, approved, and
audited.**

- An **agent** runs in a disposable **sandbox** on `sandbox-net`, an *internal* Docker
  network with no route off-box. It holds near-zero capability by construction (non-root,
  dropped caps, no docker socket), so "yolo mode" is safe not because the agent is trusted
  but because it can't reach anything.
- The one way off-box is the **egress proxy** — a CONNECT-level, default-deny, domain
  allowlist that audits every connection. It's the sole bridge between the sandbox and the
  outside.
- The proxy asks the **control plane** (policy + audit store — the "crown jewels") to
  authorize each connection. An unknown host is **held** for a human, who approves or
  rejects it in a small loopback **UI**; no decision → default-deny after a timeout.
- The agent **cannot reach the control plane**: it's on separate internal networks the
  sandbox isn't attached to. Three components touch both sides — the egress proxy, the
  MCP gateway and the git service — and none relays: the proxy hard-refuses a control
  subnet as a destination, the gateway serves the agent on one address and dials the
  control plane only to ask about a tool call, and the git service dials the control
  plane only to ask about a repo or a push and reaches one fixed origin through the proxy,
  so neither of those two has a relay in it to turn.

Two agent **tiers**: **tier 1** is a cloud agent with governed egress through the proxy,
one launcher per vendor's CLI (Claude's and Antigravity's are built); **tier 2** is a local-LLM agent
(opencode) with *no egress and no credentials at all*. Three egress **modes** in the
firewall: **governed** (via the proxy), **local** (tier 2, only the inference service),
**standalone** (Claude's proxy-less fallback with a direct allowlist).

The rest of this document is the *why* behind each of those pieces. Everything else in
the repo follows from "containment is by **capability**, not configuration."

## Contents

- [Purpose](#purpose) · [Core idea](#core-idea) · [Architecture](#architecture) ·
  [Networks](#networks)
- [The sandbox image](#the-sandbox-image-the-agents-paved-road) ·
  [Web access](#web-access-verified-empirically-in-sandbox) ·
  [Server-side execution blind spots](#server-side-execution-accepted-governance-blind-spots)
- [Capability inventory](#capability-inventory-v1) ·
  [Governance surfaces](#governance-surfaces)
  (egress proxy · control plane · [client class](#policy-is-scoped-to-a-client-class) ·
  approval UI · [MCP gateway](#mcp-gateway--governed-tool-capability) ·
  [git service](#git-service--the-governed-git-path) ·
  [task registry](#task-registry--an-mcp-server-with-an-operator-side))
- [Startup ordering](#startup-ordering--running-is-not-ready) ·
  [Resource limits](#resource-limits--blast-radius-not-boundary) ·
  [Local inference](#local-inference--an-ungoverned-llm-tool)
- [Testing and CI](#testing-and-ci) · [Status](#status) ·
  [Open decisions](#open-decisions) · [Future improvements](#future-improvements) ·
  [Layout](#layout)

## Purpose

Run an AI coding agent (Claude Code) in a **capability-limited sandbox** that
lets it do strong work in a **controlled, efficient, high-quality** way —
automatically. Two orthogonal goals:

- **Governance** — every consequential action goes through a choke point that
  can be policed, approved, and audited.
- **Enablement** — the agent image and skills encode a "paved road" so good
  work patterns (tests, linting, sensible workflows) happen by default.

## Core idea

The agent can run in **yolo mode** (`--dangerously-skip-permissions`, a conscious
opt-in via the `claude-yolo` alias — not forced) with no per-action prompting.
This is safe **not** because we trust the agent, but because the sandbox is
deliberately impoverished — and the safety holds regardless of mode:

- no direct network egress (governed mode — the default; the proxy-less
  standalone fallback keeps a narrow, allowlisted, unaudited direct path)
- restricted, minimal filesystem
- non-root user, dropped capabilities, no host Docker socket
- no route to the control plane (see Networks)

Containment is by **capability, not by permission**. Blast radius = exactly
what the sandbox can reach directly, which we keep near zero.

The agent reaches capabilities only by talking to **data-plane services** over
the internal sandbox network. Meaningful/risky capabilities are exposed as
**governed proxies/tools**; safe high-value capabilities are exposed as
**ungoverned tools**. Capabilities are surfaced to the agent as **skills**.

**MCP reaches the sandbox only through the governed MCP gateway** (see "MCP
gateway" under Governance surfaces), with one open exception: the Messages API's own MCP
connector, which Anthropic runs (see "Server-side execution: accepted governance blind
spots"). Skills stay the interface for capabilities we design; the gateway is for
third-party tool surfaces we did not. Nothing is lost by the agent adding an MCP server
of its own: one it spawns in its own container inherits the sandbox's capability, which
is no egress and no credentials. The gateway is therefore not merely the *sanctioned*
MCP path — of those that start in the container, it is the only one with anything behind
it.

## Architecture

```
 host browser ──loopback──► control-plane-ui ──► CONTROL PLANE ─┐
                            (stateless frontend)                │ control-net
                                            policy / approval   │ (internal)
                                            / audit / config    │
        ┌───────────────────────────────────────────────────────┘
        │
   GOVERNED proxies/tools   (multi-homed: sandbox-net + a control bridge of
        │   its own; egress ones also on egress-net) ────► internet
        │
════════╪═══ sandbox-net (internal) ═══════════════════════════════
        │
     SANDBOXES ─────► UNGOVERNED tools (sandbox-net only, NO egress;
                      e.g. the local-LLM inference service)

     tier 1: a cloud agent (Claude or agy, yolo) — governed egress through the proxy
     tier 2: opencode + local LLM — NO egress, NO credentials

     No sandbox tier has a route to control-net / the control plane.
```

### Control plane (control path only — agent cannot reach it)
The management app. Responsibilities:
- **Policy store** — allow/block rules per governed proxy/tool.
- **Approval queue + UI** — governed proxies escalate unknown requests here;
  human approves/rejects in real time. "Approve once" vs "approve + persist
  rule". Blocking caller waits with a timeout → default deny.
- **Audit aggregator** — every governed request logged centrally, browsable.
- **Config** — enable/disable/configure each governed proxy/tool.

Because the agent has no network route to the control plane, governance is
**control-path-only**: data flows agent → proxy; policy/approval/audit flow
proxy ↔ control plane.

**The policy + audit store is the crown-jewel state.** The accumulated
allow/block rules and audit history grow more valuable over time — they are the
institutional memory of "what's known-safe" that lets the system auto-approve
progressively more (less human-in-the-loop as trust accrues) and enables
analytics / anomaly detection. So it lives in a schema-versioned SQLite store,
backed up independently of any container: `make backup` writes a snapshot outside
this tree (why outside is beside `BACKUP_DIR` in the `Makefile`), and `make restore`
puts one back.

### Data plane — governed proxies/tools
Single-purpose services that **enforce** policy pulled from the control plane
and **escalate unknowns** to it. Each is on sandbox-net (serve agent) and on a
narrowed control bridge of its own (ask the control plane — `authorize-net` for the
egress proxy, `tool-authorize-net` for the MCP gateway, `git-authorize-net` for the
git service; see Governance surfaces). Only the egress proxy is on egress-net; a
service that needs the outside goes through the proxy, over an internal net of its
own (`git-egress-net` for the git service). Examples:
- HTTP egress proxy (domain/URL allow-block, hold-for-approval, logging)
- git / repo access
- secrets broker (scoped credentials never exposed to the sandbox)
- artifact / file exchange

### Data plane — ungoverned tools
Exposed fully to the agent, no policy, no approval. **Must have no independent
egress** — sandbox-net only. These make good practices cheap and fast. Examples:
- test runner / build service
- language servers, linters, formatters
- local scratch DB, cache, docs mirror
- headless browser **only if** its egress is forced through the governed proxy
  (otherwise it is an ungoverned egress hole — treat as governed). The one in
  either tier-1 image (`claude-sandbox` and `antigravity-sandbox`) qualifies without
  being a service: it runs inside the sandbox, so its egress is the sandbox's — the
  proxy in governed mode, and in Claude's standalone fallback the same direct
  allowlist as every other process there.

## Networks

- `sandbox-net` (`internal: true`) — sandbox ↔ all data-plane services (governed
  + ungoverned). The agent lives only here.
- `control-net` (`internal: true`) — the MANAGEMENT path: control plane ↔
  control-plane-ui. The management listener answers that peer and its own address
  alone, so a later tenant reaches it only once admitted (`CONTROL_MANAGE_FROM`).
  Sandbox not attached, and neither is the egress proxy.
- `authorize-net` (`internal: true`) — the AUTHORIZE path, one conversation only:
  egress proxy → the control plane's `/authorize` listener. Exists so the proxy
  can ask policy questions without gaining a route to the management API; see
  "why the control path is more than one net" under Governance surfaces. Sandbox
  not attached.
- `tool-authorize-net` (`internal: true`) — the MCP gateway's authorize path, one
  conversation only: gateway → the control plane's tool listener (decide a call,
  read the roster, push the inventory, claim an approved ask, withdraw one, report
  the held result of a call run first). A second bridge
  rather than a share of `authorize-net`, so a bypassed egress proxy gains no route
  to the gateway's claim endpoint — the one place an approved side effect is
  released. The listener answers the gateway's address alone. Sandbox not attached.
- `git-authorize-net` (`internal: true`) — the git service's authorize path, one
  conversation only: git service → the control plane's git listener (decide a fetch,
  hold a push).
  Its own bridge rather than sharing `authorize-net` or `tool-authorize-net`, so no
  two enforcers share a bridge. Two members: the control plane and the git service,
  whose address is the only one the listener answers. Sandbox not attached.
- `git-egress-net` (`internal: true`) — the git service's upstream path, one
  conversation only: git service → the egress proxy, to reach github.com. Its own
  network because the proxy's ingress network is what names a client: this subnet is
  client class `git` (see "Policy is scoped to a client class"), so github.com is
  allowed for the git service by a rule no other client shares. Inside the private
  range the relay guard refuses, so the proxy's leg here is only ever dialled.
  Sandbox not attached.
- `mcp-net` (`internal: true`) — the MCP data path, two conversations only: the MCP
  gateway dialing the server containers, in the catalogue or not (`make mcp-tools`
  probes a server from the gateway's side), and the task registry's agent listener
  while its profile runs; and the server containers reaching the egress proxy for
  their own upstream calls, which the registry never dials. One flat bridge, so any
  member can dial any other, and the registry's listener answers a call only with
  the gateway's secret (`task-registry/DESIGN.md`, "The agent listener"). The
  servers live here and never on `sandbox-net`, which is their whole boundary — each
  holds a credential the agent must not have. Sandbox not attached. Its tenants are
  in `mcp-servers.yml`, and a server outside that catalogue joins from a compose
  project of its own (see "A server outside the catalogue is a compose project of
  its own").
- `egress-net` — only outbound-capable governed proxies + internet.
- `control-ui-net` — non-internal bridge carrying ONLY the control-plane-ui
  frontend's host-loopback UI publish; masquerade disabled so it is
  host-reachable but not an egress path. Needed because Docker cannot publish a
  host port from a container that is on an internal network alone. The UI serves
  its address here alone (`check_bind` in `ui-common/guards.py`), and no
  neighbour can route a packet to it, since every service drops every capability
  (`EveryServiceDropsEveryCapabilityTests`): so no container on its other leg
  reaches the page or the relay. Sandbox not attached.
- `tasks-operator-net` (`internal: true`) — the task registry's OPERATOR path, one
  conversation only: the tasks UI → the registry's operator listener, which takes no
  token, so being on this network is the permission to write as the operator. Nothing
  else is served on it. Sandbox not attached. See "Task registry".
- `tasks-ui-net` — the tasks UI's host-loopback publish, as `control-ui-net` is the
  approval UI's: non-internal for the same reason, masquerade off, the tasks UI alone
  and serving its address here alone. Its own network rather than a second member of
  `control-ui-net`, so neither page's container can reach the other's. Exists when the
  `tasks` profile runs. Sandbox not attached.

**Status:** every network above is implemented. `sandbox-net` (internal) and
`egress-net` carry the agent and the sole egress; the internal control nets carry
the control path, split by surface — one shared management path and one
single-conversation bridge per enforcer. The egress proxy is **quintuple-homed**
(sandbox-net + egress-net + authorize-net + mcp-net + git-egress-net) — note
`authorize-net`, not `control-net`, and note that the `mcp-net` and `git-egress-net`
legs exist only to be DIALED. The git service is **triple-homed** (`sandbox-net` +
`git-authorize-net` + `git-egress-net`), served on the first alone. The
control-plane **backend** is **quadruple-homed**
(control-net + authorize-net + tool-authorize-net + git-authorize-net) and fully
internal (no `sandbox-net`, no `egress-net`, no published port), serving a
different surface on each; the **control-plane-ui** frontend is **dual-homed**
(`control-net` + `control-ui-net`): the backend and the host-loopback UI. The task
registry, when its profile runs, is dual-homed (`mcp-net` + `tasks-operator-net`), and
so is its page, the **tasks-ui** (`tasks-ui-net` + `tasks-operator-net`). The sandbox is on
`sandbox-net` only — never any control network (asserted by the launcher guard in
`make consistency` and by `boundary-check.sh`, which probes it from inside a running
sandbox; a sandbox is not a compose service, so `tests/test_topology.py` cannot see
this one).

**On any one network, pin every member's address or pin none.** A mixed network is a
start-order race for a single address rather than a style inconsistency, and it stays
invisible until a host reboot puts the members up in an order `depends_on` has no say
over (`NOTES.md` has the allocator behaviour and the misleading error). Asserted by
`AddressAllocationTests` in `tests/test_topology.py`, which is also why sandboxes
on `sandbox-net` and unpinned containers on `mcp-net` may stay dynamic: both networks
draw dynamic addresses from an `ip_range` pool clear of every pin (and sandboxes are
launched after the substrate already holds its pins).

**A service on more than one network forwards nothing between them.** A container's
kernel forwards by default, so a multi-homed service is a router for any neighbour that
can add a route through it: the proxy would carry a `sandbox-net` packet onto
`egress-net`, ungoverned. Dropped capabilities keep the compose services from adding
one, but not a sandbox that got root back, since its launchers keep `NET_ADMIN` for the
firewall; `net.ipv4.ip_forward: "0"` is a layer independent of capabilities. IPv4 only,
which holds while no network enables IPv6. Asserted, with that condition, by
`EveryMultiHomedServiceForwardsNothingTests` in `tests/test_topology.py`, over every
service compose attaches to a second network.

### DNS on `sandbox-net` (a non-obvious gotcha — read before touching DNS/firewall)

Putting the sandbox on a *user-defined* network (which we do, and must — it's how
data-plane services get name resolution) changes DNS in two ways that together
broke the agent, and the fix spans both the launcher plumbing (`sandbox-lib.sh`)
and `init-firewall.sh`. The chain, so nobody has to rediscover it:

1. **Embedded resolver.** On a user-defined network the container's `resolv.conf`
   is always `127.0.0.11` — Docker's embedded DNS. It answers sibling-container
   names itself and **forwards** everything else to an upstream. (On the *default*
   bridge there is no embedded resolver; `resolv.conf` holds real IPs directly.
   That's why "drop `--network` and it works" appears to fix things — it sidesteps
   all of this, at the cost of the isolation `sandbox-net` exists to provide. Not
   an acceptable fix.)

2. **The upstream it auto-selects is often unreachable from the container.** The
   embedded resolver derives its upstream (`ExtServers`) from the *host's*
   `/etc/resolv.conf`. On any systemd-resolved host — most WSL2/Docker Desktop
   setups, much stock Linux, anything on a split-DNS VPN — that file is just the
   stub `127.0.0.53`, which is meaningless inside the container. Result: **every
   external lookup `SERVFAIL`s, with or without the firewall.** This is generic
   Docker behavior, not a broken host (host DNS and the default bridge both work).
   Fix: the launcher (`sandbox-lib.sh`) pins the upstream explicitly with `--dns`, sourced
   from the host's real non-loopback IPv4 uplink resolvers (`/run/systemd/resolve/resolv.conf`),
   falling back to public `8.8.8.8/8.8.4.4`, overridable via `SANDBOX_DNS` for
   locked-down networks. `resolv.conf` stays `127.0.0.11`, so service discovery is
   preserved.

3. **The firewall must not break the resolver, and must permit its forward.** Two
   traps in `init-firewall.sh`:
   - It must **not flush the `nat` table** — Docker's embedded-DNS `DNAT` lives
     there, and flushing it kills all resolution *before* default-deny even arms.
     (An earlier save/restore dance tried to undo this; it's unreliable under the
     nf_tables iptables backend. Simpler and correct: leave `nat` alone. `nat` is
     not a containment boundary — egress is governed entirely in the `filter`
     table.)
   - The embedded resolver's upstream forward **egresses the `filter` OUTPUT
     chain**, so in STANDALONE mode those same upstream IPs must be whitelisted on
     port 53 (passed in as `UPSTREAM_DNS`) or runtime DNS dies the instant
     default-deny arms. (Governed mode blocks that forward on purpose — proxied
     tools hand the hostname to the proxy — and allows only the embedded resolver
     itself, which still answers sibling names.)

`sandbox-lib.sh` computes the resolver list **once**, keeping non-loopback IPv4
addresses from the host (and keeping the entries of `SANDBOX_DNS`, with a warning for
non-IPv4 and loopback ones). `run-claude-sandbox.sh` passes `UPSTREAM_DNS` only in
standalone mode, where the firewall allows those IPv4 addresses on port 53; governed
mode keeps `--dns`, because on a host with a loopback stub resolver it keeps Docker's
embedded resolver forwarding from the container's namespace (where the firewall drops it)
rather than the host's (CVE-2024-29018, and a proxy on a non-internal network where
current engines refuse nothing). Containment remains filter-table default-deny plus
the mode's allowlist (ipset in standalone; proxy-only in governed).

## The sandbox image (the agent's "paved road")

Claude Code, with yolo available as a conscious opt-in (`claude-yolo`). This
image is where **enablement** lives:
- curated toolchain + pre-wired linters / formatters / test runners
- a git hook that scans each commit for secrets (see "Secret scan on commit")
- baseline Claude Code settings and **hooks as quality gates**
  (e.g. format/test on write) — *hooks: planned, not yet in the image (see Status)*
- a default **status line** (`sandbox-common/statusline.sh`, seeded into user
  settings by Claude's setup hook the entrypoint runs — see below)
- the **skills** that are the sanctioned interface to every capability, doing
  double duty: the capability interface **and** the right *way* to do a task,
  steering the agent onto the paved road — *planned, not yet in the image*
- non-root `sandbox` user, resource limits

A toolchain only some workspaces need is an opt-in build arg on the one Dockerfile,
under its own image tag, rather than a second Dockerfile that drifts or a default
every session pays for. One without a build tool resolves nothing at run time, so it
adds no egress: the JDK variant is the first (README.md, "Java in the sandbox").

**The checkout mounts at `/workspace/<folder-name>`, and the session starts there.**
Claude Code keys a project's memory, transcripts and trust by the working directory's
path, and every sandbox of a tier shares one config volume, so at one fixed path every
project would share them. The folder's name is predictable and shows nothing else of
the host's layout, which the host's own path would; two checkouts in folders of one
name share a path and so that state, which for two clones of one repo is wanted. A
name that cannot be a path segment is refused, not rewritten (`sc_workspace_mount`,
`sandbox-lib.sh`). `/workspace` itself is the image's, so anything written beside the
checkout is lost at exit.

### User settings — baked by the image, merged with the operator's, materialized each boot

`/config/settings.json` is **declarative configuration derived from the image**,
not mutable state in the volume. The entrypoint **overwrites it authoritatively on
every boot** from a baked template (`/etc/claude-code/user-settings.json`, via
`install`), then merges the operator's own settings for this machine over it, when
there are any (see "Operator customization"). Consequences: the effective config
always matches the repo and the host's config home, and is reviewable; wiping the
config volume for a clean slate never loses it (only credentials and runtime
state — `.credentials.json`, `.claude.json` — live in the volume); and any
in-session edits the yolo agent makes are transient by design. This is **not** an
enforcement layer — no client settings file is one here (see "Managed settings are
NOT an enforcement lever here"); the template holds only enablement defaults and
mistake-prevention steering, and what the operator merges over it, their own `env`
values included, is their preference, steering again and never containment.
**File permissions are a
non-goal here:** the file is owned by `sandbox` and `/config` is agent-writable, so
a read-only `chmod` is theater — the owner can re-`chmod` it, or replace it via the
writable directory. There is no client-side immutability against the agent;
containment is capability + egress, not file bits or any settings scope.

The default **status line** ships this way. It shows a sandbox indicator,
directory, git branch, the session id's first eight characters with the last
octet of the sandbox's `sandbox-net` address (why, in
`sandbox-common/statusline.sh`), **used context window** (tokens + %), and
subscription rate-limit usage with reset countdowns: Claude's 5h/7d windows, or agy's
quota buckets. The **script
itself stays root-owned and baked** at `/etc/claude-code/statusline.sh`, so the
non-root agent can toggle the pointer but not tamper with the code it runs — an
acceptable trade-off for a cosmetic feature. User-scope delivery (not managed
settings) is *required*, not just pragmatic: a managed-scope command status line
is gated behind an interactive approval dialog the yolo launch flow suppresses,
so it would never apply. User scope needs only workspace trust, which Claude Code
records per path, so each `/workspace/<folder-name>` is trusted on its own.
agy's tier bakes the same script at `/etc/antigravity/statusline.sh`, root-owned
for the same reason, with the pointer in its `settings.json`. For agy the id shown
is the launch's `$DOCKADE_SESSION_ID`, which wins over any id in the payload because
it is the one agy's claims are made under. agy sends no rate limits; from shortly
after it starts it sends a quota (NOTES.md), whose measured buckets show in their
place.

The **yolo disclaimer acceptance ships this way too** —
`skipDangerousModePermissionPrompt: true` in the template. This is a consequence of
the materialize-each-boot mechanism, not an exception to it: Claude Code records an
accepted `--dangerously-skip-permissions` disclaimer in **user settings**
(`/config/settings.json`; where it moved from is in `NOTES.md` → "Claude Code records
the yolo disclaimer in user settings"), and the entrypoint overwrites `settings.json`
from the template every boot, so an interactively accepted disclaimer would be wiped
on the next start and the agent re-prompted every launch. Baking the flag into the
template is what makes the acceptance survive restarts and volume wipes. This does
**not** force yolo — starting in bypass mode is still a conscious opt-in via the
`claude-yolo` alias; the flag only pre-accepts the disclaimer for a sandbox built
precisely for that mode.

Context usage and the window's size are read from the **JSON Claude Code hands
the script on stdin** (`.context_window`, filled from its own inference
responses), **not** from any API call. This is a deliberate consequence of the
no-egress invariant: a status line renders constantly and has no governed path
to `api.anthropic.com`, so a network call there would be blocked and would need
embedded credentials — while the exact figure is already local and free.

### Durable host config lives outside the repo (`~/.config/dockade`)

Per-machine settings that outlive a launch — MCP client credentials
(`MCP_SECRETS`, or `~/.config/dockade/secrets-store` when encrypted at rest), the
git service's per-owner tokens (`git-secrets/`, `GIT_SECRETS`, or
`secrets-store/git/` when encrypted at rest), the
compose files of MCP servers outside the catalogue (`mcp-local/`), and a
folder per tier (`claude/`, `opencode/`, `agy/`) for the operator's own additions
to it (see "Operator customization"; `claude/` also holds Claude's plugin
marketplace checkouts and enabled-plugin allowlist) — live under `$XDG_CONFIG_HOME/dockade` (default `~/.config/dockade`), **never in this
tree**. The reason is specific to this repo rather than convention: a sandbox
launched with dockade as its workspace bind-mounts the tree **read-write**, so
anything configured from inside it is agent-writable. For a credential that is
obvious; it applies just as much to a knob that decides *which code loads into the
agent*, which is why the marketplace configuration sits here and not in a repo
file or a committed `.env`.
A moved host-config path is refused with its fix, never ignored or read from
both (`sc_refuse_old_claude_plugin_paths` in `sandbox-lib.sh`, while
`_sc_config_home_reason` keeps walking the legacy entries so a workspace cannot
stage content into them).

The rule, in precedence order: **env var > host config file > baked default.**
Per-launch knobs (`SANDBOX_MEMORY`, `SANDBOX_NAME`, …) stay env vars, because they
are per-invocation by nature. `~/.config/dockade` holds what should persist
without being retyped. Compose service tuning keeps using `.env` (compose reads it
natively, and those knobs configure services, not the agent's capability). A
fourth channel — a config file *inside* the repo — is the one shape to refuse, for
the paragraph above.

The path is necessarily spelled twice, in `sc_config_home` (`sandbox-lib.sh`) and
`DOCKADE_CONFIG_HOME` (`Makefile`), because make cannot source bash and a launcher
cannot read a Makefile. `make consistency` invokes both and compares, including
under a set `XDG_CONFIG_HOME` — the same two-spellings-plus-a-drift-guard shape as
the firewall/policy allowlist check.

**Claude Code's own project files are a different case.** Refusing a config file inside
the repo is about config the *launcher* reads — what the host mounts, enables or hands
over — where an edit made inside the sandbox would steer the next launch from outside
it. `.claude/` is read by the agents instead, never the launcher, and they load whatever
is there whether git tracks it or not; ignoring it never kept the agent from writing it,
only kept what it wrote out of `git status` and review. So skills and agents are
committed and reviewed like `AGENTS.md`, which already reaches every session the same
way, and nothing else under `.claude/` is: what may be committed there is an allowed
list, with its reasons, in `tests/test_claude_config.py`. Only per-checkout state stays
ignored: agent worktrees and `settings.local.json`. A skill that serves every project
rather than this repo still belongs in the image.

**Shared skills across agent CLIs.** Repo skills live solely under `.claude/skills/`
and are exposed to `agy` via `.agents/skills.json` (`"entries": [{"path":
".claude/skills"}]`), rather than moving or duplicating files into
`<workspace>/.agents/skills/`: Claude Code does not read `<workspace>/.agents/skills/`
(`NOTES.md`), and committed symlinks are forbidden (`tests/test_claude_config.py`).
Because `agy` scans `.agents/skills.json` entries one directory level deep, every repo
skill sits at `.claude/skills/<name>/SKILL.md`, and `tests/test_shared_skills.py` holds
`.agents/skills.json` to that single entry and forbids tracked copies under
`<workspace>/.agents/skills/`. That manifest is the only file that may be committed in
agy's workspace folders, which `tests/test_claude_config.py` lists. Likewise
`opencode-sandbox/opencode.json` is the only opencode project config that may be
committed; that test and, for `permission`, `tests/test_refs_note.py` hold what in it
could act.

**That covers commits, not the live checkout.** The host's own checkout *is* the
sandbox's `/workspace/<folder-name>`, and a host session reads its working tree —
reloading settings mid-session — before any commit or test sees a change. There an
agent-written skill, agent or settings file is SECURITY.md's accepted delayed path to
host execution, and two things stay out of `git status` altogether:
`settings.local.json`, whose allow rules skip workspace trust precisely because it is
untracked, and the agent worktrees, each a full agent-written checkout the host cannot
run git in. Closing that channel would take capability, not review.

### Plugin marketplaces — host-curated, read-only, re-derived each boot

`~/.config/dockade/claude/marketplaces` is auto-mounted at `/marketplaces` **read-only**
when it exists, and its valid marketplaces are registered at boot in the
container's own `/etc/claude-code/launch-settings.json`, which the wrapper hands to
every `claude` call as `--settings` (`sc_marketplaces` in `sandbox-lib.sh`;
`claude-sandbox/tier-setup.sh`; `claude-sandbox/claude-wrapper.sh`).

This works at all because a Claude Code marketplace can be a local **directory**,
and a directory source is used in place — no clone, no copy, no egress, no
credential (measured; `NOTES.md`). That makes it the right shape for a container
whose git fetches, where governed, each wait on a repo's approval: the human clones
on the host, the sandbox reads. It needs no new capability, so it is enablement, not
a widening of the boundary.

Six decisions worth keeping:

- **Read-only, and outside `/workspace`.** A writable plugin tree is a
  cross-session channel rather than a convenience: the agent edits a skill or a
  hook now, and it lands in its own context — or executes — on the next boot,
  outside the diff review that `/workspace` commits get. `:ro` costs nothing (a
  directory marketplace is never written to in normal use) and `make consistency`
  asserts it, because the mitigation is one character wide. *Outside* is enforced
  too: `sc_marketplaces` refuses a directory that is, lies inside, or holds the
  launch's workspace, or is reached through a link or directory the workspace
  holds, since the read-write `/workspace` would reach the same files or swap
  what is on the way.
  One launch cannot see another's workspace, so the sibling's side is closed by
  every launch's workspace guard instead: it refuses a workspace that is, holds or
  lies inside the config home, or holds a link, directory or missing name on the
  way to it, its entries, each tier's folder or what is in one, or `mcp-local`'s
  server folders and the files in them (`_sc_config_home_reason`). The
  marketplaces check is shared with the operator's
  files (`_sc_ro_workspace_reason`). A sibling can still write
  this launch's marketplaces when they are an explicit `SANDBOX_MARKETPLACES_DIR`
  outside the config home; when its guard is not this one (launched with
  `ALLOW_UNSAFE_WORKSPACE`, from an older checkout, or with another
  `DOCKADE_CONFIG_HOME` or `XDG_CONFIG_HOME`); when the host's layout changed
  after it launched; past a directory the guard could not enter, or a name that
  did not exist yet; or through a hard link or bind mount, since the guard
  compares paths, not files or mounts.
- **Per container, so outside the config volume.** Marketplaces and plugins are
  per launch, and the volume is every concurrent sibling's, so in its
  `settings.json` they would be whichever sibling booted last. The file lives in
  `/etc`, beside the gateway pointer, and `--settings` is the only channel that
  works under org auth (a local managed settings file is ignored). It is
  command-line scope, which outranks project, local and user settings and is never
  written back (measured; `NOTES.md`). So a host-enabled plugin cannot be turned off
  from inside: an in-session `/plugin disable`, or `enabledPlugins: false` in a
  `/workspace/<folder-name>/.claude/settings.json` or `settings.local.json`, has no
  effect, and the managed note says so. A repo is not meant to override the operator's
  allowlist. A caller's own `--settings` replaces the file outright, since Claude
  Code keeps only the last one given; the wrapper says so in one stderr line
  instead of merging the two. The marketplace note moves with the file into the one
  managed `CLAUDE.md`, derived from the file's own keys, each marketplace's
  `source.path`, and the validated `SANDBOX_MARKETPLACE_STATUS`, so each entry
  carries its mounted path and freshness summary and the note cannot describe
  plugins the file does not enable.
- **Rendered by the user, installed by root.** Root opens no marketplace file:
  `:ro` here does not stop a sibling in one of the open cases above from writing
  the checkout. The sandbox user renders the JSON (skipping a checkout whose
  manifest or directory name falls outside `[A-Za-z0-9._-]`); root checks its
  shape (two keys, marketplace names in `[A-Za-z0-9._-]`, and each `source.path`
  equal to `/marketplaces` or one `[A-Za-z0-9._-]+` segment under it other than
  `.` or `..`, since both become managed-note text) and installs it root-owned.
  Root likewise validates each entry of `SANDBOX_MARKETPLACE_STATUS` (dropping any
  malformed entry) before handing the rest to `launch_note`.
  A render that fails costs the launch its plugins, never its boot.
- **Generated, not `claude plugin marketplace add`.** The CLI's only effect is
  writing the same two settings keys, and none of the scopes it writes is
  per-container: user scope is the shared volume, project scope the workspace.
  Deriving the whole set from what is mounted, every boot, also means removing a
  checkout on the host removes it here, with no stale state to clean up.
- **Not the host's general settings channel.** That is the operator's own settings
  file (see "Operator customization"), merged into the shared user settings, and
  the merge drops these two keys with a warning: they are per launch, and the
  allowlist and the mounted checkouts are their one source. The second file stays
  root-installed and holds two narrow keys, `extraKnownMarketplaces` and
  `enabledPlugins`, derived only from what is mounted and allowlisted.
- **Freshness read host-side as hostile input.** A checkout can be writable by a
  sibling in the open cases above, so `_sc_marketplace_freshness` in
  `sandbox-lib.sh` runs only `rev-parse` and `rev-list` (never `log`/`show` or an
  index read), clears every variable from `git rev-parse --local-env-vars`, sets
  `GIT_CEILING_DIRECTORIES` to the checkout's parent, `GIT_ALLOW_PROTOCOL=none`
  (overriding repo `protocol.*.allow` against partial-clone lazy fetch),
  `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, `--no-optional-locks`, and stdin
  `/dev/null`, and checks `rev-parse --show-toplevel` equals the checkout's
  physical path (catching `core.worktree` pointing elsewhere even under the
  ceiling). A `.git` gitfile pointing outside the marketplace checkout still
  passes `--show-toplevel` (and a child symlink pointing outside resolves via
  `cd -P`), accepted so linked worktrees keep working; only commit hash, date,
  fetch date, and behind count are read. Reads of `FETCH_HEAD` and `logs/HEAD` accept regular, non-symlink
  files only, and every number read or configured must match
  `0|[1-9][0-9]{0,11}` before arithmetic or `date`. Git's own reads under `.git`
  remain unbounded (a FIFO there hangs visibly without running code). Empty
  `FETCH_HEAD` is a heuristic for a failed fetch (`NOTES.md`), and stale checks
  advise a host `git pull` rather than pulling automatically.
  `SANDBOX_MARKETPLACE_STALE_DAYS` defaults to 14 (`0` disables only the age
  NOTE; a malformed value refuses the launch), and `SANDBOX_MARKETPLACE_STATUS`
  carries into the container only what the managed note displays.

Enabling is a **separate** decision from availability: a registered marketplace
only makes plugins installable, and a plugin loads only if it is in
`enabledPlugins`. It has to be declared host-side (`~/.config/dockade/claude/plugins`),
because an in-session `/plugin install` writes the shared `settings.json`, which is
re-materialized every boot, so it does not survive a restart. The list travels as
an env var rather than a second mount, keeping the sandbox free of host paths it
does not need. With the image's opt-out (`claude-sandbox/Dockerfile`), Claude Code's
official marketplace is not registered unprompted (measured; `NOTES.md`). An enabled
`…@claude-plugins-official` id still has sessions clone it, wherever
`enabledPlugins` applies: the allowlist, a project's settings or the shared user
settings. Only the allowlisted one is the operator's choice, and boot's NOTE sees
only that one.

**What stays shared.** Claude Code's own cache in the volume
(`plugins/known_marketplaces.json`, `installed_plugins.json`) records every
marketplace a sibling's session registered, so `/plugin` and `plugin marketplace
list` can show a sibling's, its plugins disabled, and whether an id naming an
unmounted marketplace resolves depends on which siblings ran first; an official
marketplace id has a session try to clone that marketplace if none did (measured;
`NOTES.md`). And `enabledPlugins` merges per plugin across scopes (measured;
`NOTES.md`), so a sibling's in-session `/plugin install`, written to the shared user
`settings.json`, loads in this sandbox's new sessions too until a boot rewrites that
file. Making the cache and user scope per-container would mean a per-container
config dir, and the volume holds the credentials and history every sibling needs.

**The trust framing:** a mounted marketplace is code the agent runs — skills,
agents, hooks, MCP declarations. Mounting one is a trust decision on par with what
is in `/workspace`: inside the boundary, not a new hole in it. It does not widen
egress (the firewall is untouched, and a plugin-declared stdio MCP server still
has no route but the proxy), but it does sidestep the curated catalogue in
`mcp-servers.yml`, and plugin hooks execute commands. Host-curated, read-only and
boot-derived is the whole mitigation; the trust decision itself stays the human's.

### Reference mounts — `SANDBOX_REFS`, read-only at `/refs/<name>`, every tier

Host directories the operator lists in `SANDBOX_REFS` are mounted read-only at
`/refs/<name>` (`sc_refs` in `sandbox-lib.sh`). Reading a file needs no
capability, so every tier gets them, and it is enablement rather than a widening
of the boundary — provided what is mounted is only files.

- **One guard for every read-only mount.** `/refs`, `/marketplaces` and the
  operator's files under `/operator` refuse the same paths through one function
  (`_sc_ro_mount_reason`), because what a read-only mount exposes does not depend
  on why the path was mounted.
- **`:ro` is not "only readable".** A unix socket under a read-only bind can still
  be connected to and a FIFO written (measured; `NOTES.md`), and the sandbox user
  has the host's uid, so a mounted tmux or ssh-agent socket is host command
  execution from a tier with no egress. The guard therefore refuses the runtime
  directories and any directory with a socket or FIFO in its top three levels.
  A scan that fails refuses, and only directories neither the user nor the agent
  can enter are skipped.
  Deeper ones are not looked for, which is the same exposure the read-write
  workspace already carries: `sc_guard_workspace` refuses the runtime directories
  too, but only warns of a socket or FIFO in those three levels, since a project can
  hold a socket of its own (a project-local database's) and the workspace is the one
  mount that has to be the project.
- **Submounts:** `-v …:ro` makes mounts nested inside a ref read-only only on
  Docker 25+ with kernel 5.12+, and falls back silently to the top level
  otherwise. `boundary-check.sh` probes each ref's top level, not its submounts.
- **Read-only is asserted twice, as for `/marketplaces`:** `make consistency` checks
  the `:ro` in the source, and `boundary-check.sh` probes every `/refs/*` in the
  running container. A writable ref would let the agent edit a host checkout
  outside `/workspace`, so outside the review its commits get.
- **Reading one asks nothing.** `/refs` is outside the working directory, so each
  tier's agent would ask before every read outside bypass mode. Each tier's image-owned
  config takes the asking away. Claude's `permissions.additionalDirectories` in
  `claude-sandbox/user-settings.json` makes `/refs` a working directory, with the
  permissions the workspace has, edits included, so `:ro` is what keeps it read-only.
  opencode's `permission.external_directory` in `opencode-sandbox/opencode.json`
  allows that one permission under `/refs/**`, and agy's `read_file(/refs)` in
  `antigravity-sandbox/settings.json` allows reads under `/refs`. Each covers the
  whole of `/refs`, statically, so it is the same for every sibling and needs no
  launch file. The operator's settings, merged over each tier's at boot, cannot
  drop Claude's or agy's grant, since those lists only grow; opencode's is one key
  of a map, which the operator's file can set like any other.
  Claude's allow is at user scope rather than on the command line, because the flag form
  loads skills, agents and commands from the named directory's `.claude/`, and the
  settings form loads nothing from a ref — measured, with each run's hooks, in
  `NOTES.md` → "An allowed read directory loads nothing from it".
- **The trust framing differs from marketplaces:** a ref is data the agent reads,
  not code it loads, so no hook or skill runs from it. In Claude's tier that rests on the
  measurement above and on there being no `/refs/.claude` to load from: a ref's name
  may not start with a dot (`sc_refs`). `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD`
  is what would turn the refs' `CLAUDE.md` files into instructions, and
  `tests/test_refs_note.py` keeps it, the flag and any second allow out of the
  tree. The operator's own settings can still add the variable as an `env` entry,
  or a second allow: their choice, on their machine, outside the tree. In agy's
  tier (measured on `agy 1.6.4`, `NOTES.md` → "agy behind dockade's proxy, measured
  before its tier"), reading `/refs/dockade/NOTICE` under `read_file(/refs)` prompted
  nothing and loaded neither `/refs/dockade/AGENTS.md` nor `.agents/skills.json`'s
  skills; a `chmod -R a-w` canary directory holding `AGENTS.md`, `GEMINI.md`, and
  `<canary>/.agents/skills/canary-b5/SKILL.md` under `read_file(<canary>)` likewise prompted
  nothing and loaded none of them (weaker than a separate `:ro` mount; absence rests
  on the model's report and tool transcript, not the raw prompt). So agy's
  allow stays. Its content is still untrusted input — a ref can steer the agent
  the way any file it reads can — and is bounded by the same egress and tool
  governance as everything else.

### Operator customization — `~/.config/dockade/<tier>/`, extending a tier per machine

The operator extends a tier on their own machine from one folder per tier in the
config home (`claude/`, `opencode/`, `agy/`), holding the tier's instructions,
settings, and optional overlay `Dockerfile` (plus `plugins` and `marketplaces/`
under `claude/`)
(`sc_tier_config_dir` in `sandbox-lib.sh`; `_SC_TIERS` lists the tiers). It is host
config like the rest of the config home, so it follows "Durable host config lives
outside the repo": never a file in this tree, which a sandbox can write. The
alternative it replaces is editing the repo, which ships the change to everyone.

- **Extendable, each by its own route** (the Status table tracks which are built):
  - **instructions**: `CLAUDE.md`, or `AGENTS.md` for opencode and agy, appended at
    each boot after the tier's baked user-scope instructions, under a heading naming
    the text below it as the operator's and everything above as dockade's
    (`sandbox-common/operator-instructions.sh`). **Append only**: the baked text is
    the container's capability facts, and overriding them can only make the agent
    wrong about the container.
  - **image tooling**: `~/.config/dockade/<tier>/Dockerfile`, starting
    `FROM ${BASE_IMAGE}`, built by the launcher as `<base_tag>-operator`
    (`sc_operator_image_prepare` and `sc_operator_image` in `sandbox-lib.sh`) with
    that tier folder as the build context (leaving out the tier's instructions,
    settings, and Claude's `plugins` and `marketplaces`, which keep their own boot-time routes). Works with `SANDBOX_JDK`
    and `SANDBOX_IMAGE` (one overlay tag per base tag). The build runs as root on
    the host's network while runtime egress stays unchanged through the governed
    proxy. After building untagged, `sc_overlay_guard` (`sandbox-lib.sh`) catches
    operator mistakes — not an adversary — by comparing `RootFS.Layers`,
    `Config.Entrypoint`, `Config.User`, `Config.Healthcheck`, `/usr/local/bin` and
    its four boundary scripts, and `Config.Env` entries read by those scripts or
    bash at startup against the base image, refusing any difference and leaving the
    image untagged. Because a sibling sandbox in the open cases below can write a
    tier file linked into its workspace and a Dockerfile runs as root on the host's
    network rather than inside a governed sandbox, `sc_overlay_gate` manifests and
    hashes the build context (excluding the Dockerfile's name and the tier's
    instructions, settings, and Claude's `plugins` and `marketplaces`). When the hash differs from the tagged
    overlay's `dockade.overlay.context` label (or none is tagged), it copies a
    host temp snapshot, prints the snapshot hash, the escaped Dockerfile text, and
    only the names of other changed paths (not their contents — the operator reads
    those paths on the host before answering), and asks `[y/N]` on a terminal, or
    refuses off one unless `SANDBOX_OVERLAY_ALLOW` equals that hash. An unchanged
    context rebuilds unasked when the base image, guard version, `--rebuild`, or
    `--no-cache` requires it (`sc_overlay_snapshot`), refusing if the snapshot hash
    changed (including on a lossy `drvfs` `TMPDIR` where copied modes or links
    differ from the source). `--build-only` ignores the overlay so `make
    verify-build` and `make rebuild` build only the default images.
  - **user settings**: `settings.json`, or `opencode.json` for opencode, merged at
    each boot over the tier's baked settings (`sandbox-common/operator-settings.sh`,
    with each tier's rules in its `tier-setup.sh`). Objects merge key by key and
    the operator's value wins, but the lists a tier names (Claude's permission
    lists, `additionalDirectories` and each hook event's list; agy's permission
    lists and `trustedWorkspaces`) grow instead of being replaced, so the file
    cannot silently drop a baked deny or the `/refs` grant. Claude's plugin keys
    are dropped with a warning, since the allowlist and the marketplaces are their
    route. Plain JSON on every tier, opencode's included though its CLI reads
    comments: one merge, and no parser per image. A file it cannot use, or one
    that would replace a list with something else, is refused with a warning, and
    the baked settings stay. An operator value can undo a paved-road default, except
    an entry in a baked list, which the merge keeps; that is the operator's to
    choose, and none of it is containment.
- **Fixed, whatever the operator's config says**: the firewall, the entrypoint, the
  non-root user, the mounts, and egress policy, which has its own surface in the
  control plane. The operator is trusted; the point is that a *mistake* in local
  config cannot switch containment off, because the boundary is capability, not
  configuration. For an operator image layer, `sc_overlay_guard` enforces this on
  the built image (`RootFS.Layers`, `Config.Entrypoint`, `Config.User`,
  `Config.Healthcheck`, `/usr/local/bin` and its four boundary scripts, and
  boundary/startup `ENV`s); `PATH`, `LD_*`, the CLI wrapper, `/usr/local/lib/dockade`,
  baked settings and instructions, `CMD`, and setuid bits are outside its check.
- **Not duplicated**: skills and agents already reach a session from the host
  through plugin marketplaces, and a user's own MCP servers run as compose projects
  of their own (see "A server outside the catalogue is a compose project of its
  own"). This layer adds no second route for either. Two keys are the exceptions,
  carried because a settings file is where they live: hooks, which a plugin can
  also bring, and opencode's `mcp`, kept because no gateway reaches that tier, so
  it duplicates no route there.
- **Each file mounted alone, read-only, at `/operator/<name>`** (`sc_operator_config`),
  never the folder, so the sandbox gets no host path it does not need. It is refused
  as every read-only mount refuses, and when the workspace could write it or a link
  on the way to it, whatever `ALLOW_UNSAFE_WORKSPACE` says, since a later launch
  would append or merge what the agent wrote. The workspace guard walks every
  tier's folder and what is in it, a sibling tier's included
  (`_sc_config_home_reason`). The
  sibling cases "Plugin marketplaces" leaves open stay open here: a sibling launched
  with the override, from an older checkout or under another config home can write
  a tier file linked into its workspace. Read-only is asserted twice, as for
  `/refs`. The sandbox user reads the file at boot, never root, and `/operator` is
  nowhere any tier's CLI looks on its own, so each file takes effect once, from the
  appended or merged copy. For the image layer, the tier folder itself is the
  build context (`sc_operator_image_prepare`, excluding the tier's instructions,
  settings, and Claude's `plugins` and `marketplaces`), so `COPY` bakes any other files there into the image rather than
  bind-mounting them; both the folder and `Dockerfile` get the same read-only,
  workspace, and credential-path refusals regardless of `ALLOW_UNSAFE_WORKSPACE`,
  and credential material anywhere in the folder is refused before any `docker`
  call or gate. The same sibling cases apply to the folder, which is why
  `sc_overlay_gate` gates a changed build context before the build runs.
- **Shown at launch**: the banner's `Custom:` line names each active customization
  (including `<dir>/Dockerfile -> <tag> (built)` or `(reused)` when an overlay
  image is active, while `Image:` on Claude and agy names `<base_tag>-operator`),
  and a launch with none prints what it did before, so a session that behaves
  differently from stock is explainable from its launch output. It says what was
  mounted, not what took effect: an image older than the append (built only when
  missing, until `--rebuild`) mounts the file and appends nothing, as does a file of
  only whitespace. The settings merge says what took effect itself, in the same
  launch output: its boot line, `Operator settings -> merged:`, names the top-level
  keys it kept, and an older image or a refused file prints none.
- **Materialized where the tier's baked file is.** For every tier's settings, and
  Claude's and opencode's instructions, that is the shared config volume, which is
  consistent because these files are per machine rather than per launch, so every
  sibling of a tier writes the same result, unlike a launch's refs or plugins, which
  stay in its own `/etc`. agy installs its instructions per container, in
  `~/.gemini`, so its append is per container too. Two exceptions: launches under
  different `DOCKADE_CONFIG_HOME` or `XDG_CONFIG_HOME` read different folders, and a
  sibling booting from an older image rewrites the file without the operator's
  part; either way the volume holds the last boot's. Two siblings booting at the
  same moment can interleave one's install with the other's append, leaving the
  operator's text in the file twice until the next boot: a repeat, harmless, and
  not worth a lock. The merge needs none either: it renames its result into place,
  merging over a merged file changes nothing, and one that reads a sibling's
  install half done refuses and leaves the merge to that sibling.
- **Credential-shaped values warn, never refuse.** Where the operator's config
  carries a value into the sandbox (an `ENV` or `ARG` in the image layer, an `env`
  or `environment` object in the settings), a name that looks like a credential
  draws a warning naming it, from one shared name list
  (`sandbox-common/credential-names.sh`). A warning, because a name heuristic
  cannot be trusted to block a launch. A settings key whose value is a command that
  supplies a credential, listed per tier in its spec (Claude's `apiKeyHelper`),
  warns and is kept too. It is not dropped as the plugin keys are: a dropped key's
  warning names the route to use instead, and these have none. The invariant both
  point at stands: write-capable credentials never live in the sandbox (`AGENTS.md`).
- **Readable by the agent, and paid for in context.** Instructions exist to be read,
  and the settings are a file in the sandbox too, so nothing secret belongs in
  either (nor in the overlay build context, `ENV`, or `ARG`, which are readable in
  the built image and visible in `docker history`); and on opencode's 24k window
  every line of an `AGENTS.md` comes out of what the session has left.

### Secret scan on commit

A session can commit a token it read from a tool result, a log or a `.env`. In the
tier-1 images the system git config points `core.hooksPath` at one script
(`sandbox-common/git-hook.sh`), which as pre-commit runs gitleaks over what is staged
and refuses the commit on a finding. It is mistake-prevention, not a boundary: the
agent owns its own git config and the workspace's `.git`.

- **The system config, not the workspace's `.git/hooks`.** It covers every repo in the
  sandbox and nothing of it reaches the host, where a planted hook would be the delayed
  execution path `SECURITY.md` names. `core.hooksPath` replaces a repo's own hooks, so
  the script is installed under every hook name and runs the repo's hook of that name.
  That costs a shell per hook event, so a first fetch of many refs is slower: git runs
  `reference-transaction` for each ref (NOTES.md).
- **What allows a finding comes from HEAD.** A `.gitleaksignore` or `.gitleaks.toml`
  only staged or untracked is not read, nor is an inline `gitleaks:allow`, so allowing
  a finding takes a commit of its own, which a reviewer sees. The exception is a file
  HEAD's `.gitleaks.toml` names in `[extend] path`, which gitleaks reads from the work
  tree.
- **It fails open.** A missing or failing scanner must not stop work: the commit goes
  through, and a line says it was not scanned.
- **No matched text is printed**, only file, rule and line: a session's output goes to
  its model's provider, and would carry the secret there.
- **What passes it is accepted, not engineered against:** `--no-verify`, a
  `core.hooksPath` set by the repo or the user (that repo's hooks run, the scan does
  not), `GIT_CONFIG_NOSYSTEM`, `-c`, the commits git makes without pre-commit (merge,
  rebase, cherry-pick, revert, `am`), what git diffs as binary (a `-diff` attribute
  included), and commit messages. Finishing a conflicted merge with `git commit` does
  scan what the other side brought.

Tier 2 has neither the hook nor gitleaks: with no egress and no credentials it lacks the
main sources of a token.

### Git identity — from the host at launch, not the tree

Git **conventions** are shared and safe to ship, so the baked `~/.gitconfig`
carries only non-personal defaults (`init.defaultBranch = main`, `pull.rebase =
true`). Git **identity** is per-person and would make the image host-specific, so
it is *not* committed. The launcher (`sandbox-lib.sh`, shared by every tier) reads
`user.name`/`user.email` from the **host's** git config at launch and forwards
them as `GIT_USER_NAME` /
`GIT_USER_EMAIL`; the entrypoint materializes them into the sandbox user's global
config each boot (same materialize-each-boot pattern as `settings.json`). Keeping
this at **runtime** rather than build time sidesteps the build-context limit
(`~/.gitconfig` lives outside the `claude-sandbox/` context a `COPY` can reach) and
means the image is a generic artifact — the same build works for anyone, and
changing identity needs no rebuild. If the host has no identity, the launcher
**warns but does not fail**: the container still starts and git errors only at
commit time (`Author identity unknown`), which is legible and recoverable.

### Managed settings are NOT an enforcement lever here

Claude Code's managed-settings tier is **single-source**: when more than one
managed source exists, one wins and the others are ignored — they do **not**
merge. Under **organization authentication** (an org-governed Claude account), the
winning source is Anthropic's **remote** server-managed settings, so a local
`/etc/claude-code/managed-settings.json` is **not loaded at all** — measured, with a
deny that never applied, in `NOTES.md` → "Claude Code reads a managed `CLAUDE.md`
even where it ignores managed settings". What follows:

- **The image ships no `managed-settings.json`.** A file that claims enforcement it
  does not provide is worse than none, and it would only take effect on a
  *personal*, non-org login — out of scope for this org-governed sandbox.
- **The real enforcement levers are capability containment and egress control** —
  the firewall, the non-root user, dropped caps, and no route to the control plane
  — plus, for policy that must not be bypassable, the **org admin console**, which
  is the only managed source Claude Code honors here. This is the position the
  AGENTS.md invariants also state: containment is by capability, not by any client
  settings scope.
- **`settings.json` (user scope) is retained for mistake-prevention only.** A
  `permissions.deny` there stops *accidents* and steers the agent onto the paved
  road, but the yolo agent can edit it or relaunch around it, so it never counts
  against *malicious* intent. Use it freely for ergonomics; never for containment.
  The baked template denies the tools that say they run work in the vendor's cloud:
  `RemoteTrigger`, the Agent tool's `isolation: "remote"` and the `schedule` skill. That
  steers an agent away from picking one by accident and closes no row under "Server-side
  execution: accepted governance blind spots". The rules match those tool calls only, not
  a remote run started another way, such as `claude --cloud` from Bash or a raw request
  with the login.
- **A settings opt-out is not a containment control.** Hardening env flags
  (`DISABLE_TELEMETRY`, `DO_NOT_TRACK`,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`,
  `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL`) are set as real process
  `ENV` — the robust, unshadowable place for them — but they are defense-in-depth,
  not the boundary. Whatever the sandbox didn't configure and can't see coming (a
  telemetry exporter enabled upstream, any other unexpected egress) is stopped by
  the default-deny firewall, like everything else. Trust the firewall for
  containment, not the env flag; don't claim telemetry is off until export behavior
  is actually checked.
- **Every tier's CLI is in the same position.** Whatever settings files another
  vendor's agent CLI reads, they are mistake-prevention, for the same reason a
  `settings.json` is: the agent can edit them or relaunch around them. The boundary
  rests on no vendor's console, Anthropic's included. A console does one thing the
  container cannot: it is the only hard off-switch for a server-side tool whose
  transport the proxy cannot close. So each tier's registry under "Server-side
  execution: accepted governance blind spots" says whether its vendor has one.

### What the image ships today

**v1 sandbox scaffolded** (`claude-sandbox/` + `run-claude-sandbox.sh`) — a
single-container image and launcher centered on this design. Notable properties:
- **Isolated persistent config** via `CLAUDE_CONFIG_DIR=/config` backed by its
  own named volume — no host `~/.claude` sharing.
- **No local `managed-settings.json`** — not loaded under org auth (see "Managed
  settings are NOT an enforcement lever here"); hardening opt-outs are real
  Dockerfile `ENV`. Does **not** force yolo — starting in yolo is a conscious
  opt-in via the `claude-yolo` alias.
- **Baseline user settings** (`claude-sandbox/user-settings.json`) baked in and
  materialized to `/config/settings.json` authoritatively on each boot, with the
  operator's own merged over them — the default status line ships this way;
  config is derived from the image and the host, the volume holds only
  credentials/runtime state.
- **Base image `debian:13-slim`** (Debian 13 "trixie") — chosen over `ubuntu:24.04`
  for a leaner base with no default uid-1000 user to evict (dropping a `userdel`
  step) and archive utilities as fresh or fresher; the firewall (iptables-nft on
  both) and host-uid matching behave identically, verified by a build +
  `boundary-check.sh` pass on the Debian base. The Ubuntu LTS+ESM support window is
  the one trade-off, minor under rebuild-to-update.
- Baseline stack: **Node, current LTS** + pipx, plus baked linters
  (shellcheck / hadolint / ruff / yamllint, all self-contained so they run under
  default-deny egress), gitleaks for the commit hook, and Chromium's headless shell, so a test can drive a web
  frontend in a real browser engine (why the shell, and when to switch to the full
  browser: `claude-sandbox/Dockerfile`), and an opt-in JDK with the JUnit 5
  console launcher (`SANDBOX_JDK`). Node tracks the latest LTS line (even
  majors); bump the NodeSource `setup_NN.x` major to move it. Firewall allowlist
  trimmed to this design (Anthropic + npm + PyPI).
- **Own user-defined bridge `sandbox-net`** (owned by `docker-compose.yml`,
  created idempotently by the launcher when the compose infra is absent), not
  Docker's default bridge — gets embedded DNS (`127.0.0.11`, which the firewall
  already expects), name resolution for the data-plane services, and isolation from
  other default-bridge containers. Under the compose infra it is now `internal:
  true` (the proxy landed — see "Governance surfaces"), so the sandbox has no
  direct route off-box; the launcher's plain-bridge fallback (proxy-less standalone
  use) is non-internal and keeps direct egress via `init-firewall.sh`.

## Web access (verified empirically in-sandbox)

Tested in the pre-proxy **standalone** posture (default-deny iptables + ipset
allowlist), and re-confirmed under governed mode — that probe is in `NOTES.md` →
"Claude Code honours `HTTPS_PROXY`, and WebFetch inherits it":

| Tool | Executes | Governed by network layer? | Evidence |
|------|----------|----------------------------|----------|
| `curl` / bash | client-side | **yes** | reddit → conn refused |
| `WebFetch` | **client-side** | **yes** | example.com → `ECONNREFUSED` |
| `WebSearch` | **server-side** (Anthropic infra) | **no** | returned blocked-domain content |

Key correction: it is **not** true that both built-in web tools are server-side.
**WebFetch is client-side** and already contained by the firewall/proxy.
**WebSearch is server-side** — it runs on Anthropic infra and returns results
over the allowed `api.anthropic.com` connection, so no local firewall or proxy
can see or block it. Of the CLI's own tools it is the one ungoverned web channel, apart
from a cloud session the CLI starts, which reaches what its environment's network policy
allows. The API under it offers more to a request the agent writes itself: web fetch, URL
images and an MCP connector (see "Server-side execution: accepted governance blind spots").

This was verified thoroughly: every search provider (Google, Bing, DuckDuckGo,
Brave, SerpAPI) is unreachable from the container (`000`), yet WebSearch still
returned live blocked-domain content — so there is no alternate egress rule; the
search runs server-side over api.anthropic.com. It is an instance of the general
**server-side tool-execution pattern** (the API runs the tool within the turn,
no client round-trip) — a latency/capability win, and a pattern worth reusing in
our own control/data plane for governed remote execution.

Consequences:

- **WebSearch cannot be blocked at the network layer** — that would mean blocking
  api.anthropic.com, which the agent needs. Nor is there any *client-side* lever: a
  yolo agent edits or relaunches around a user-scope `permissions.deny`, and the one
  mechanism that could have outranked it — a root-owned local managed file — is **not
  loaded** under org auth (see "Managed settings are NOT an enforcement lever
  here"). So the only real controls are the **org admin console** (server-managed) or
  **removing the capability**, replacing WebSearch with a governed `websearch` skill
  (below). Either may stop only the CLI's tool: web search is also a tool of the
  Messages API, which a request the agent writes can name, and whether managed settings
  or anything but the Claude Console's own switch reaches that is unmeasured. A
  user-scope deny stays available as *accident* prevention — the baked template ships
  none for WebSearch — never as containment.
- **Disabling it is a threat-model choice, not automatic.** WebSearch is
  read-only: the agent cannot POST/upload through it. Realistic risks are narrow
  — low-bandwidth exfil via crafted query strings (to Anthropic's search, not an
  attacker endpoint) and unaudited information *intake*. If neither is in scope,
  leaving WebSearch on keeps its perf/capability benefit. Disable only if
  unaudited intake or query-string leakage matters for your threat model.
- **WebFetch** is already network-governed; keep it. It also honors `HTTPS_PROXY`
  (inherits the CLI's proxy env), so it is audited through the egress proxy — the
  allow/deny CONNECT rows a fetch leaves are in `NOTES.md` → "Claude Code honours
  `HTTPS_PROXY`, and WebFetch inherits it".
- **Optional `websearch` skill** — *only* if a future threat model decides to turn
  WebSearch off (see decision below). Web search would then become a governed call
  to a third-party search API (Brave / SerpAPI / Google CSE) with its own read-only
  key, routed through the egress proxy. Not planned while WebSearch stays enabled.

## Server-side execution: accepted governance blind spots

Some tools execute **server-side** (on the tier's provider's infra, within the API
turn) rather than from the container. Their effects never traverse the container's
network boundary, so **the firewall/proxy cannot see, audit, or block them —
governance of those actions is lost.** We accept some of this, but enumerate it
explicitly so each is a conscious tradeoff, revisited as the setup matures.

The registry is **per tier-1 CLI**, since each vendor offers its own hosted tools, and
each tier's table is complete against its own CLI's tools, and Claude's also against what
its login can ask `/v1/messages` for. A tier is not built without
its table: the change that adds a launcher to the tier table under "Tier 2, and what it
shares with tier 1" adds its rows here, each tested client- vs server-side.

**Why each list is complete, not a sample:** a tool can only escape governance if
it causes effects *outside* the container. File/process tools (Bash, Read, Edit,
Write, Glob, Grep, Task, NotebookEdit) are inherently local — the firewall
already governs anything they spawn — except Task with `isolation: "remote"`, which
belongs to the cloud-session row. For Claude, the tools that reach external
networks are the two web tools, both tested in this sandbox — plus **hosted MCP
connectors**, whose calls originate on Anthropic infra rather than here, which is why
the transport carrying them is blocked rather than accepted — and Claude Code's
**cloud and remote sessions**. Of those, `--cloud` was measured to run on Anthropic's
side; the others in that row were not measured.

The tools are not the whole list, because the agent also holds the login: it can write a
`/v1/messages` request of its own, with `curl` or through the CLI's own
`CLAUDE_CODE_EXTRA_BODY`, and name any tool Anthropic's servers run. It rides the inference
host, so the proxy sees only inference. Web fetch, the MCP connector and images by URL
were measured and are accepted; each has a row. Three things have none of their own. Code
execution was accepted as a tool, but every call came back `too_many_requests` and nothing
was seen to run, so its reach is unmeasured (the docs give its container no internet
access). Web search by this route was not measured, and would have WebSearch's reach. The
login's other endpoints on that host, such as Managed Agents and Files, are not covered,
except the one the CLI creates cloud sessions on, which has the cloud-session row; a
request to it that the agent writes itself is unmeasured.
The Messages API measurement is in `NOTES.md` → "The Messages API's server-side tools,
asked for with a subscription login".

**The kinds a tier's rows fall into**, and the decision each kind takes:

- **Hosted search with WebSearch's property** — the provider runs queries the agent
  writes, and fetches no URL the agent chose. Accepted as WebSearch is, by the
  standing decision below.
- **Server-side fetch of agent-chosen URLs** — its own kind, not accepted on
  WebSearch's terms: the agent picks the destination, so it is an ungoverned egress
  path rather than an unaudited intake. The tier that finds one writes its row and its
  decision.
- **Provider-run connectors, remote MCP, agents or cloud tasks** — closed at the
  transport where they ride a host of their own, as claude.ai's connectors are.
  Otherwise the tier writes a row with their reach and its decision.

Scope: this concerns governing *actions on external systems*. The conversation itself
always goes to the tier's provider — that is the model, not a tool action — and is out
of scope for network governance. Everything the agent reads goes with it: the
workspace, `/refs`, and every gateway result, under the terms of the account the
operator logged the tier in with. Choosing an account or plan whose terms suit the
work is the operator's job, as it is for Anthropic's today; dockade adds no banner,
acknowledgement or launcher check, and records no vendor's terms. One consequence is
dockade's own: an allow rule, a lease, a tool rule or a pin for good is shared by every
cloud tier (see "Policy is scoped to a client class"), so one made while working with
one tier answers another tier's call, and its result goes to that tier's provider. A
single approval stays with the sandbox whose request it answered, and a timed pin with
the sandbox whose card it was made from.

**Maintenance rule:** for any new tool, ask "can it cause effects that don't
originate from the container?" If yes, test client vs server-side and add a row to its
tier's table. If no, it is local by construction.

### Claude (`run-claude-sandbox.sh`)

Re-test when Claude Code adds/changes tools, when the Messages API adds or changes a
server-side tool, and when what a subscription login is accepted for may have changed,
which needs no CLI release. Vendor console: Anthropic's org admin console, through the
org's remote managed settings (see "Managed settings are NOT an enforcement lever here");
and, for what the API runs, the Claude Console's Capabilities page, whose documented
switches cover web search, web fetch, the MCP connector and media by URL. Whether those
govern a subscription login's requests is unmeasured.

| Tool | Executes | Governed? | If allowed, governance lost over… |
|------|----------|-----------|-----------------------------------|
| WebSearch | server-side | **No** | what the agent searches for; unaudited web *intake*; low-bandwidth exfil via query strings (read-only — no upload/POST) |
| WebFetch | client-side | Yes | — (network-governed) |
| Bash / file / Task / Notebook tools | client-side | Yes | — (local, firewall-governed), except Task with `isolation: "remote"`: see the cloud-session row |
| MCP tools via the gateway | client-side | Yes | — (the gateway is the choke point; see "MCP gateway") |
| claude.ai MCP connectors (hosted) | server-side | **No** | everything a connector does — which is why this one is **closed at the transport** rather than accepted as WebSearch is |
| Claude Code cloud and remote sessions (`--cloud`, `--environment`, `--remote-control`, `ultrareview`, scheduled cloud agents by the `RemoteTrigger` tool or the `schedule` skill, the Agent (Task) tool's `isolation: "remote"`) | server-side for `--cloud`, measured; the others unmeasured | **Open** | **not accepted**: code the agent chose runs on an Anthropic-hosted VM under a network policy dockade does not set. The prompt can carry anything the agent can read out of the sandbox, and the output comes back. By the CLI's code the create call goes to the inference host, so the proxy cannot tell that call from inference. See `NOTES.md` → "Claude Code cloud sessions, started from the sandbox with `--cloud`" |
| Messages API web fetch, in a request the agent writes | server-side | **Open** | **not accepted**: a GET to a URL the agent wrote (250 characters at most, per the docs), and the page read back. The proxy sees only inference |
| Messages API MCP connector, in a request the agent writes | server-side | **Open** | **not accepted**: tool calls to an MCP server at a URL the agent chose, with arguments it wrote, and the results read back: a two-way path past the MCP gateway's policy, holds and audit |
| Messages API images by URL (measured) and PDFs by URL (documented, not measured), in a request the agent writes | server-side | **Open** | **not accepted**: a GET to a URL the agent chose; the image, or the document's text, reaches the model |

**The three Messages API rows stay open** until the cloud-session row's options are
compared, since they bear on that choice: these requests ride on inference itself, so
neither an inference-only token nor a path allowlist that admits `/v1/messages` would
obviously stop them. Measured in `NOTES.md` → "The Messages API's server-side tools,
asked for with a subscription login".

**Decision (standing):** WebSearch runs server-side and is left enabled. It is
read-only (no upload/POST), its risk is narrow (see Web access section), and its
capability/latency benefit is real — there is no requirement to disable it. This
blind spot is consciously accepted, not a deferred TODO. "Standing" rather than
"permanent" because it is contingent on the threat model: the reversal path below
and the `websearch`-skill open decision keep it revisitable, not open by default.

**If that ever changes** (a threat model where unaudited intake or query-string
leakage matters): there is no client-side hard-block here, so the move would be to
block it via the org admin console and *replace* it with a client-side `websearch`
skill (third-party search API through the egress proxy) so the CLI's search becomes
governed and audited. A raw request may still reach the API's own web search (see "Web
access (verified empirically in-sandbox)"). The same pattern applies to any *future*
server-side tool whose blind spot is less acceptable than WebSearch's.

### Antigravity (`run-antigravity-sandbox.sh`)

Measured in a tier-1 sandbox on agy 1.5.13, 1.5.16, 1.5.30 and 1.6.4 (`NOTES.md` → "agy behind
dockade's proxy, measured before its tier"); re-test when agy adds or changes tools.
Vendor console: Gemini Enterprise, for business accounts only, so a personal account
has no switch for any row below.

| Tool | Executes | Governed? | If allowed, governance lost over… |
|------|----------|-----------|-----------------------------------|
| `search_web` | server-side (Google's search grounding) | **No** | what WebSearch's row says. Accepted as WebSearch is: given a URL with a fresh marker, it returned no live field of the page; a second probe was inconclusive |
| `read_url_content` | unmeasured: the model was never offered it | **No**, if server-side | if it fetches on Google's side, a GET to a URL the agent chooses: an ungoverned egress path, not only intake. **Accepted** by the operator's decision, not on WebSearch's terms |
| Remote agents (`--remote-agent`) | server-side (Google-hosted agents) | **No** | whatever the account has connected at Google, such as GitHub repos and Drive files. **Accepted**; connect nothing there. The measured Starter account did not offer them |
| Remote control (`--remote-control`, `agy remote-control`) | client-side, over a host of its own, `jetski-webchannel.googleapis.com` | at the transport (on agy 1.6.4, denying its host keeps `--remote-control` disconnected) | a remote UI that prompts and approves in the sandbox. **Accepted**; the host stays unapproved. On agy 1.6.4, denying `jetski-webchannel.googleapis.com` keeps `--remote-control` (session mode) disconnected (`Failed before open`), with backoff retries and no fallback host; the UI still prints `"Remote control on for this session."` (`agy remote-control start` daemon mode was not tested) |
| Browser tools (`open_browser_url`, `read_browser_page`, `browser_*`) | not offered to the model (in 1.5.13 or in 1.5.30 with `chromium-headless-shell` installed); `/browser` runs `npm exec chrome-devtools-mcp --autoConnect` through the governed proxy and fails with no running Chrome | — | none while built-in browser tools are not offered and `/browser` cannot attach |
| `run_command` / file / subagent tools | client-side | Yes | — (local, firewall-governed) |
| MCP tools via the gateway | client-side | Yes | — (the gateway is the choke point; see "MCP gateway") |

**Decision (the operator, 2026-11-24):** the tier ships with the accepted rows as they
stand. No settings deny and no wrapper refusal stands in for one, and `SECURITY.md`
lists them out of scope rather than as open findings.

## Capability inventory (v1)

Workload: greenfield coding. Work I/O: git remotes (clone/pull/push) + a
host-bind-mounted workspace. Dependencies: pull-through cache.

**Governed (through control plane):**
- **Egress HTTP(S) proxy** — the central choke point. Domain allow/block/hold +
  audit. Always-allow api.anthropic.com (see "Anthropic traffic goes through the
  proxy too"). Upstream for the package cache, git host, general web, and
  third-party APIs all flow here.
- **Web search backend** *(deferred — not in v1)* — only needed if WebSearch is
  ever disabled and replaced by the `websearch` skill. While built-in WebSearch
  stays enabled, no backend is required. Would be a third-party search API via the
  egress proxy with a read-only key.
- **Git path** — owned by the governed git service: clone/fetch *(built; a governed
  sandbox's github.com remotes are rewritten to it at boot)* and push *(built; each
  held for one answer, but a new task branch a push rule covers)*, so commits land with
  their own SHAs, messages and history (see "Git service — the governed git path"). The
  MCP gateway owns PR objects (create and update), and the GitHub API file-writing tools
  stay the operator's per-tool policy, default-deny. The rewrite is mistake-prevention, not a boundary:
  a fetch that steps around it, and every fetch from a governed sandbox launched with
  no git service, meets the egress proxy, where no GitHub host is allowed for the
  agent's class: each is held like any unknown host, and so is a WebFetch of a GitHub
  page, a raw file, a release download or a `github:` npm dependency (except in
  `antigravity-sandbox`, where `--no-proxy github.com` causes direct `github.com` — and,
  in suffix-matching clients, `*.github.com` — requests to fail locally at DNS/iptables
  unless overridden, still failing closed). GitHub's hosts
  serve any repo's contents without naming the repo to a rule, so allowing one would be
  a way past the per-repo card. A standalone sandbox reaches no GitHub at all: it has no
  service, no hold and no audit, so its human fetches on the host. A push token is a
  write-capable credential and never enters the sandbox; it and a read token for a
  private repo live in the git service alone.
- **MCP gateway** *(see "MCP gateway")* — the sole MCP surface dockade offers
  the sandbox, exposing a curated tool set from configured MCP servers under
  per-tool allow/deny/ask policy. It holds those servers' credentials so the
  sandbox never does, which makes it the first concrete instance of the
  write-capable-credentials invariant rather than a second exception to it.

**Ungoverned (sandbox-net only, no independent egress):**
- **Pull-through package cache** (npm/PyPI/apt) *(not built yet — see
  "Status")*. Ungoverned to the agent (fast, free installs); its upstream fetch is
  governed via the egress proxy. The one tool with upstream reach, and that
  reach is itself governed.
- **Toolchain in the sandbox image** — test runner, build, linters, formatters,
  language servers. In-image for v1 (part of the paved road), not separate
  containers yet.
- **Local scratch DB** (optional v1, not built) — for apps the agent builds
  during dev.
- **Local LLM inference** (`llm-intel` / `llm-nvidia` / `llm-vulkan` compose
  profiles) — an
  OpenAI-compatible `llama-server` on sandbox-net. Ungoverned because it has **no
  egress at all**, not merely a governed one: weights are pre-fetched on the host
  into a read-only mount, so the service never makes an outbound request. Built
  and verified; **deliberately not reachable by tier 1** — it is tier 2's one
  permitted destination. See "Local inference".

**Credentials:**
- In the sandbox: the tier's vendor session credential (must, self-use) —
  established by that CLI's interactive **session login** on first run, never an
  injected API key, and persisted in a config volume of the tier's own that no other
  tier mounts. The agent must authenticate to its model, so this is the credential the
  invariant's "must" names. There is no scope test on top: whatever the token can
  reach over the network goes through the egress proxy like any other request, and
  whatever it can run on the vendor's side is a row in that tier's registry under
  "Server-side execution: accepted governance blind spots". For Claude that is
  **Claude subscription login** (any subscription works, personal or org), persisted
  as `.credentials.json` in `claude-sandbox-config`, *not* an injected
  `ANTHROPIC_API_KEY`. When the account is **org-governed**, that login is also what
  places the sandbox under the org's remote server-managed settings — a
  personal-subscription login would not carry those (see "Managed settings are NOT an
  enforcement lever here"). For agy it is the Google login of `agy`'s own headless
  URL-and-code flow, whose token is a file in `antigravity-sandbox-config`, never
  `GEMINI_API_KEY` or application-default credentials. Low-risk read-only tokens
  (e.g. a search API key) are also acceptable here.
- Governed / not in sandbox: git read and write tokens (held by the git service, under
  `GIT_SECRETS`), MCP
  server credentials (held by the gateway), any write-capable / high-impact key.

**No secret belongs in the repo's `.env`.** It is the natural place to reach for —
gitignored, read automatically, already holding host-specific overrides — and the
reason to refuse is not that it is plaintext. The workspace bind-mount is whatever
directory a sandbox was launched from, so this repo's root is inside it exactly when
an agent is working **on dockade** — which is how dockade gets developed. A secret
there is therefore readable by the agent some of the time, decided by a launch
directory nobody is thinking about at the time. Contingent exposure is worse than
constant exposure, because it tests clean. Gitignoring keeps a value out of the
history, not out of a sandbox.

So anything that grants lives **outside the tree**, under `MCP_SECRETS`
(`~/.config/dockade/secrets/`, 0700 with files at 0600) — one file per server, read by
the gateway rather than handed to compose, so no version-dependent `env_file`
behaviour decides whether a missing file is fatal. See "Where the material lives"
under the MCP gateway for the file's shape and why a directory bind beats a compose
`secrets:` entry. `.env` keeps the non-secret overrides it was meant for: DNS, model
selection, the render gid, a port, a memory cap.

**Workspace bind-mount:** the one deliberate writable host coupling (the
read-only ones are `/marketplaces`, `/refs` and the operator's files under
`/operator`). Scope it to a
single project directory, read-write. Because work lands on the host FS directly,
no separate artifact-export path is needed in v1.

## Governance surfaces

The services that actually implement governance, and the reasoning each one
rests on, each of them built. This is the "why it is this way" that a change has to keep true — it was
previously filed under a heading called *Build status*, which is why it kept
growing without anyone noticing.

### Egress proxy — the sole path off-box

**The proxy and the compose split** (`docker-compose.yml` + `proxies/egress/`). A
deliberate split the topology relies on: `docker-compose.yml` owns the **shared,
long-lived infrastructure** — the egress proxy, the control plane and its UI
frontend, the MCP gateway, the git service, the profile-gated inference service and
task registry (`tasks`, `tasks-ui`), with the MCP servers
beside it in `mcp-servers.yml` and any outside that catalogue in projects of their own
— and the `run-*-sandbox.sh` launchers launch the **ephemeral sandbox(es)** that attach to it (`docker run -it --rm`, one or many,
each per-workspace with its own firewall/DNS/git wiring). Sandboxes are
intentionally *not* compose services: they are interactive, disposable, and plural,
which `compose run` models poorly.

The proxy itself is `mitmproxy` in regular (forward) mode with a policy/audit
addon (`proxies/egress/addon.py`): **CONNECT-level, default-deny domain
allowlist, per-connection JSON audit, no TLS interception** (HTTPS is tunnelled
via `ignore_connection`, so no CA in the sandbox). The launcher discovers the
proxy on `sandbox-net`, points the agent's `HTTPS_PROXY` at it, and allowlists it
in the firewall (`EGRESS_PROXY_IP`). Two properties are chosen rather than
incidental. It does **not** weaken the boundary: the allowlist is default-deny, so
arbitrary egress via the proxy is refused rather than allowed, and
`boundary-check.sh` stays meaningful. And it bakes no allowlist of its own: the
proxy is a control-plane client that asks on every connection, so an operator's
edit applies to the next one (see "A control-plane client" in
`proxies/egress/DESIGN.md`). Governs by **name**, so it closes the
shared-CDN/fronting gap the IP firewall can't (for proxied traffic, and for the names
the proxy can read).

**Inspection stops at the host name.** CONNECT and SNI give domain-level policy with no
CA in the sandbox; URL- or body-level policy would need full interception and a
generated CA the sandbox trusts. The CLI supports both (`NOTES.md` → "Claude Code
honours `HTTPS_PROXY`, and WebFetch inherits it"), so the depth is this repo's choice
and not a tooling limit. What a tunnel may carry does not rest on the sandbox having no
CA, since a client can skip verification: `next_layer` in `proxies/egress/addon.py`
lets only a TLS handshake start one, `tls_clienthello` checks the name its first
ClientHello gives in the clear, and whatever a client sends after a refused handshake is
closed unread. `_CheckedRelay` holds every later ClientHello to the same rule until the
server has answered one, since a server can ask for a second (HelloRetryRequest) and may
route by the name in that. What follows the server's answer is not seen: a ClientHello
sent after it, or a later name inside the accepted tunnel, such as an encrypted Host
header. Nor is a name encrypted in the hello itself, which the next paragraph accepts.

**An encrypted name in the hello is not seen either.** With Encrypted Client Hello (ECH)
the name checked is the outer one, and a far end that holds the key may route by an inner
one the proxy cannot read, so a client can reach another tenant behind an allowed front
with only the allowed name in the audit. That is accepted, because agy and Chromium send
a dummy of the extension that cannot be told from a real one (`NOTES.md` → "Encrypted
Client Hello: who sends it, and a mismatched outer name completes"). Refusing it stops
Chromium loading external HTTPS pages and is expected to stop agy working. Refusing it
except to listed hosts was not taken either: Chromium would load external HTTPS pages only
from listed hosts, and each new agy host would fail until it was added.

Interception stays available per domain — stop tunnelling that one host, and let its
decrypted bytes past `next_layer` — and is filed under "Future improvements" as selective
MITM on credentialed hosts, where it would buy true brokering.

**Anthropic traffic goes through the proxy too.** The sandbox has no direct route
off-box, so reaching the API is a deliberate path, and it is this one: the CLI honours
`HTTPS_PROXY` for its own API calls, and the proxy always-allows `api.anthropic.com`
by a local check before the control plane is asked — the permanent lifeline, "A
control-plane client" in `proxies/egress/DESIGN.md`. That keeps traffic on Anthropic's
lifeline in the same audit as everything else, and it is why there is no transparent
redirect of port 443 and no per-domain hole in the firewall for the API: a
network-layer allowlist survives only as the standalone fallback below. What the CLI
reads, what else it reaches, and the probe that confirmed both in this sandbox are in
`NOTES.md` → "Claude Code honours `HTTPS_PROXY`, and WebFetch inherits it". Three
consequences are this repo's:

- **Both cases of every proxy variable**, because the agent is not the only client in
  the image: `curl` reads `http_proxy` in lower case only, and deliberately
  (`NOTES.md` → "`curl` reads `http_proxy` in lower case only"), so uppercase alone
  sends plaintext HTTP around the proxy — unheld and unaudited — while every
  `https://` probe passes. Two guards, because neither covers the other: `make
  consistency` asserts the pairing in the launcher *source*, and `boundary-check.sh`
  probes `http://` from *inside a running container*, the only place an environment
  that drifted, or a sandbox started before the pairing, shows.
- **claude.ai MCP connectors are left to fail closed.** They are on by default and
  ride `mcp-proxy.anthropic.com`, which no rule allows — and not merely because they
  are unused here. A connector's tool call executes **server-side**, so it never
  crosses this container's network boundary and the MCP gateway can neither see,
  audit nor hold it; refusing the transport closes that path. It does not close the
  Messages API's own MCP connector, which rides the inference host and is open (see
  "Server-side execution: accepted governance blind spots").
  `ENABLE_CLAUDEAI_MCP_SERVERS=false` is the switch if the connectors' deny-log noise
  ever becomes a nuisance. The CLI's other hosts stay out of that log by the
  image's `DISABLE_AUTOUPDATER=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` and
  `CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1` (`claude-sandbox/Dockerfile`),
  except the official marketplace's on a config volume without it, when one of its
  plugins is enabled in the allowlist (the operator's choice), a project's settings or
  the shared user settings (neither of them the operator's, and boot's NOTE sees neither):
  an interactive session then tries to clone it from github.com, and the next one again
  after a refusal (measured; `NOTES.md`). Where boot's github.com rewrite applies, that
  is a repo card at the git service; otherwise it is a github.com card at the proxy. In
  standalone the firewall refuses it, since `init-firewall.sh`'s allowlist has no GitHub
  host (read from the code, not run).
- **Proxy variables are real process environment** — `docker run -e` from the
  launcher, as the Dockerfile's `ENV` is for the hardening opt-outs — never a shell
  export, because a background or supervisor process does not reliably inherit one.

**Governed vs standalone egress (the firewall is mode-aware).** When the launcher
finds the proxy it sets `EGRESS_PROXY_IP`, and `init-firewall.sh` switches to a
minimal **governed** posture — the sandbox's only `OUTPUT` ACCEPTs become:
loopback (incl. embedded DNS `127.0.0.11`), DNS **to `127.0.0.11` only**, the
proxy `/32:8080`, the tool gateway's `/32:8100` when the launcher found one (see
"MCP gateway"), the git service's `/32:8120` when it found that (see "Git service —
the governed git path"), and `ESTABLISHED,RELATED`;
everything else is REJECTed. Dropped
in governed mode vs the old posture: the direct per-domain IP allowlist (so **no
ipset**), the **upstream DNS forward** (closing the residual DNS-exfil channel —
a crafted name can no longer reach a recursive resolver; sibling names like
`egress-proxy` still resolve locally). Note what closes that channel: the firewall
drops the upstream forward, but the resolver the firewall still permits declines to
recurse on its own — the **engine's** behaviour for a container whose only network
is `internal`, not this repo's. `boundary-check.sh` therefore asserts it rather than
inheriting it, in every tier that sits on such a network. Also dropped: Docker's
host **gateway `/32`** (host-local surface). Without a proxy the firewall keeps the fuller **standalone** allowlist
(ipset + upstreams + host gateway). Net effect: with the proxy up, the sandbox's only
paths off-box are the proxy (HTTP/S, domain-governed + audited), the git service
(github.com fetches and pushes, governed per repo and per push, whose own upstream is
the proxy) and — narrowly —
the embedded resolver for sibling names. This is effectively step 1's egress
posture, reached early. Consequence to remember: a tool that does its own
external DNS or connects direct *without* honoring `HTTPS_PROXY` now fails closed
(by design — proxied tools hand the hostname to the proxy, which resolves it).

**Standalone mode fails closed on a kernel without `xt_set`.** Stock WSL2 kernels
carry enough of `ip_set` for `ipset create` to succeed while the iptables match fails
(`NOTES.md` → "Stock WSL2 kernels ship `ip_set` without the `xt_set` match"). Governed
mode has no ipset path and sidesteps it; standalone mode aborts with a pointer to use
the proxy. Do not "fix" an ipset error by adding capabilities: `ipset`/xtables need
`NET_ADMIN`, never `NET_RAW`, so re-adding `NET_RAW` does not help and re-opens a hole.

**The proxy is the sole egress at the network layer.**
`sandbox-net` is now `internal: true` (no route off-box for anything on it) and a
separate `egress-net` carries the only internet path, with the egress proxy
attached to both, among its five legs (default route via egress-net; a stable
sandbox-net IP the firewall allowlists; the other three are in "Networks").
The in-container firewall is now **defense-in-depth**
rather than the sole boundary: even if it failed, the sandbox has no route out.
The launcher refuses to start a sandbox on an internal `sandbox-net` when no
proxy is running. **Standalone** mode (no compose infra → non-internal net +
direct ipset allowlist) remains for proxy-less use. DNS needs nothing extra: the
sandbox resolves only sibling names via the embedded resolver (local, works on
internal nets); external resolution happens at the proxy on egress-net.

What the proxy refuses whatever policy says — the control-plane relay guard, the
private and special-use ranges, the spelling normalization both rest on, the honest
limit of the resolve branch, and the infra clients that get no egress — is the proxy's
own code, and is designed in `proxies/egress/DESIGN.md` → "The relay guard — refused
whatever policy says" and "Clients refused whatever policy says".

*One destination, one spelling — the IDNA fold.* The same problem as "A destination,
not a string" in `proxies/egress/DESIGN.md` recurs one layer up, where the consumers
are not CIDR sets but people and stored rules. mitmproxy IDNA-**decodes** the
authority it parses off the wire while leaving the Host header and the TLS SNI in
ASCII (measured in `NOTES.md`), so the raw properties hand three consumers three
spellings of one host — and each fails differently. The approval card and any rule
persisted from it render what they are given, so a homoglyph reaches the operator
wearing the imitated host's face and the rule keeps the disguise; `tls_clienthello`
compares the remembered CONNECT authority against an SNI that is ASCII by RFC 6066, so
a *legitimate* IDN is approved by a human and then refused as domain-fronting, with an
audit line accusing it. No single file owns that reasoning, which is why it is here:
the fix is one fold to the A-label at the point each name enters `addon.py`
(`_a_label`), chosen over normalizing at display time because only the entry point is
upstream of all three consumers. Folding spelling must not fold destinations — a Host
header naming a genuinely different site still gates separately — and the fold falls
back to the input rather than raising: a name the `idna` codec cannot encode does not
resolve either, and refusing it is the relay guard's call.

### Control plane — policy, audit, hold-for-approval

**The backend and its isolation** (`control-plane/` + `control-net`). The
governance authority is a service the **agent cannot reach**: it is not on
`sandbox-net`, so the sandbox has no route to it (`boundary-check.sh` probes the
control plane's fixed control-net address and asserts it is unreachable from the
sandbox; `make check` asserts the launcher never attaches the sandbox to any
control network). The backend is **quadruple-homed** (`control-net` + `authorize-net` +
`tool-authorize-net` + `git-authorize-net`), every leg `internal`, and serves a
different surface on each: the management API on `control-net`, the egress proxy's
`/authorize` alone on `authorize-net`, the MCP gateway's bridge alone on
`tool-authorize-net`, and the git service's `/git/authorize` and `/git/push` alone on
`git-authorize-net` (see below).
The human UI is not the backend's to publish: `control-ui-net` belongs to the UI
frontend. That bridge is non-internal **by necessity** — Docker cannot publish a
host port from a container that is on an internal network alone — but has
masquerade disabled, so it carries the loopback UI publish without being an egress
path. The control plane is a small FastAPI app over a SQLite policy+audit store (its
own named volume — the crown-jewel state — seeded from
`policies/egress-allowlist.txt` on first boot); the management surface reaches the
host as **loopback only** (`127.0.0.1`, on the port `docker-compose.yml` publishes),
through the frontend and never the backend. That is the one port `make up` publishes;
the tasks UI's, behind the `tasks` profile, is the only other.

*Design note — why the control path is more than one net, and the frontend split.*
There are two kinds of net here and the distinction is what keeps the count from
being arbitrary: **one shared management path**, plus **one single-conversation
bridge per enforcer** (`authorize-net` for the egress proxy, `tool-authorize-net`
for the MCP gateway, `git-authorize-net` for the git service). An enforcer never joins the shared path, and no two enforcers
share a bridge — that second rule is the one that costs a net each time, and it buys
the property that a bypass of one enforcer reaches a policy query and not another
enforcer's surface.

`control-net` stays hard-`internal` because it is the **shared** control path for
the whole governed data plane (the UI today; a later tenant once admitted), and egress
is granted **only** by `egress-net` membership — a non-internal `control-net` would
silently hand ungoverned egress to every service on it (see "Networks"). Publishing
a host port, though, forces *some* non-internal surface, so `control-ui-net`
quarantines it to a single-member bridge, and the member is a **distinct
`control-plane-ui` frontend container** (its own lifecycle) that depends on the
`control-plane` backend and talks to it over `control-net`. The frontend owns the
non-internal surface; every leg of the backend is `internal`, so the crown-jewel
container has **zero non-internal exposure**. Had the backend carried the published
port itself, the split would have bought nothing observable — and it would have
baked in a non-internal shared control path, which becomes a real hole the moment a
must-stay-egress-free tenant (secrets broker) joins. The frontend is deliberately a
**separate service**, not a co-located sidecar: a stateless reverse proxy + static
server (FastAPI + httpx), holding no state, with no governance decision depending
on it (the egress proxy calls the backend directly).

**The third net, `authorize-net`, and why the API surface is split.** The egress
proxy is not on `control-net` at all. It sits on a single-conversation bridge to
the control plane, and the control plane answers a *different surface* on each of
its networks: the management API (approvals, `resolve`, the read-only views) on
`control-net`, `POST /authorize` alone on `authorize-net`, the gateway's bridge
alone on `tool-authorize-net`, and `POST /git/authorize` and `POST /git/push` alone on
`git-authorize-net`.

The reasoning is about which failure is worth designing around. The dangerous
endpoint is `resolve`, because it is what grants egress — a caller that reaches it
approves the agent's own held requests, and the governance plane becomes a
formality. Three layers keep the agent off it: no control-net route from the
sandbox, the proxy's relay guard, and the proxy's port gate. But the relay guard's
resolve branch is *best-effort by construction* — it re-resolves, so a name can
change answers between the check and the dial — and hardening it further is racing
DNS rather than addressing the consequence. So the consequence is addressed
instead: after the split, a total relay-guard bypass reaches a listener that can
answer a policy question and nothing else.

**Both halves are load-bearing, and neither is sufficient.** The network split
alone would still put one all-routes listener on the network the proxy can reach.
The port split alone would sit on a network the proxy is already attached to. What
makes them compose is the *bind address*: the management listener binds the
control-net address only, so it is absent from `authorize-net` even on its own
port. A wildcard bind would quietly undo the whole thing while every health check
stayed green and every page in the UI kept working — which is why `app.py` refuses
to start on one rather than trusting compose to be right.

**One process, several sockets**, and that is forced rather than chosen: a held
`/authorize` blocks on a `threading.Event` that `resolve` sets, so those two surfaces
must share memory precisely because they must not share a socket. Splitting them
into two containers would mean externalising the hold registry, which trades a
narrow, checkable property for a distributed-state problem.

**The MCP gateway's bridge, `tool-authorize-net`, repeats the shape and does not
share the net.** It is a third listener in the same process, serving six calls —
decide a tool call, read the roster, push the inventory, claim an approved ask,
withdraw one, report the held result of a call run first — and nothing that grants. `authorize-net` would have done the job for one line of YAML,
and the reason it is not reused is the design assumption above: the relay guard is
best-effort, so a bypassed proxy is planned for, and it must not land on the
gateway's claim endpoint, which is where an approved side effect is released. Two
enforcers sharing a bridge is the lateral edge the original split bought its way out
of.

The bind asymmetry between the authorize bridge and the single-address bridges is
deliberate and worth reading once. The
authorize listener keeps its **wildcard** bind so the container's healthcheck reaches
it over loopback, and sits behind an `OnlyFrom` ASGI wrapper (`control-plane/app.py`)
that admits only `authorize-net` (`CONTROL_AUTHORIZE_FROM`, held to compose by
`tests/test_topology.py`) and loopback, with `proxy_headers=False`. On every other
leg — `tool-authorize-net`, `git-authorize-net`, `control-net`, or a bridge added
later — the wildcard
completes the TCP handshake and answers a static 403 before FastAPI runs, raising no
hold, card or audit row, so neither the gateway nor the git service can ask
`/authorize` (or raise egress cards naming another `client`). The tool and git
listeners bind **one address**, like
the management one, because the tool listener's claim endpoint has a side effect to
release and the git listener raises repo and push holds under the shared caps; `app.py`
refuses to start on a wildcard there for the same reason it does for management.
All three have both guards: the one address keeps a listener off the other bridges, and
`OnlyFrom` admits only the peer its network exists for, by the address compose pins
(`tests/test_topology.py` holds each default to its pin): `control-plane-ui`
(`CONTROL_MANAGE_FROM`), the MCP gateway (`CONTROL_TOOL_FROM`) and the git service
(`CONTROL_GIT_FROM`). So the host's address on any of the three is refused. The
management listener alone also admits its own address, for a `docker exec control-plane`
call to a route the UI relay does not forward; nothing calls the other two from inside
that container.

Three guards stand where no compiler can: `tests/test_topology.py` reads
`docker-compose.yml` and asserts who is attached to what (the app cannot see its
own topology, and compose cannot see which routes an app serves);
`tests/test_control_plane_api.py` asserts the route partition itself; and
`make split-check` probes *from inside the running proxy*, which is the only place
the claim actually applies — `boundary-check.sh` runs in the sandbox and gets a
relay-guard 403 long before reachability is in question.

That probe covers **both halves separately**, because they fail independently and
only one of them is ours. By NAME (which resolves to the authorize-net address) it
asserts the management API is not served there — that is the bind address doing its
job. By LITERAL `172.31.0.2` it asserts the control-net subnet is unroutable from
the proxy at all — and that is Docker's inter-bridge isolation plus `internal:
true`, not code in this repo, which is exactly why it is measured rather than
assumed. The literal probe hits port **8091 as a positive control**: the authorize
listener binds the wildcard, so it genuinely is listening on `172.31.0.2:8091`, and
only if *that* is unreachable does the `:8090` result mean the subnet is closed
rather than one port being shut.

The same pair now runs against the gateway's and git service's bridges, and the
wildcard that supplies the positive control there is the same one: `172.27.0.2:8091`
and `172.23.0.2:8091` are genuinely listening, so a drop on each is what makes the
drop on `:8092` or `:8093` mean an unroutable subnet. For the gateway's bridge what
is measured is sharper than for the management API — not "no self-approval path" but
"the proxy cannot spend an approved tool ask". For the git bridge it proves the proxy
cannot reach `/git/authorize` or `/git/push` (and `control-plane:8093` refused proves
the bind split on the live stack).

The probe classifies four outcomes rather than two, because "did not connect" hides
three different meanings. A **dropped** packet is the one that proves a boundary. A
**refused** proves the opposite — the packet arrived and something answered with an
RST, so the subnet is routable and the port is shut by luck — and is reported as a
failure even though the connection did not succeed. **Unresolved** proves nothing at
all, and is never a pass in either direction: Docker's embedded DNS answers only for
running containers, so with the control plane stopped every by-name negative probe
becomes trivially true. That last case was found by reading real output rather than
by design — the check reported `PASS management API is not served on the
authorize-net address` about a name that had not resolved.

**An enforcer is trusted for its own surface and nothing past it.** The bridge per
enforcer (the design note above), the split listeners, the constant `kind` on the
gateway's and the git service's outcome rows, and the tokens the control plane mints
bound what one compromised enforcer reaches. They do not make its reports true. It
carries the governed action, so it can act without asking and write nothing; and it is
dockade's only witness to how a call or a push ended (see "Only the gateway can say how
a call ended") or to what the proxy decided on its own. So ingest takes its word, the
proxy's own decision word included. Checking reports against the store would catch bugs
and careless forgeries, not a careful liar: a gateway that claims an approved ask, never
makes the call and reports `ok` contradicts nothing there. What is accepted for that
reason, and what stays in scope, is in `SECURITY.md`, "A compromised enforcer lying
about, or not reporting, its own surface".

How the proxy uses its bridge — `POST /authorize` on every connection, with no cache;
the permanent lifeline it allows without asking, and scopes by client; failing closed
on its own errors as well as the control plane's — is the proxy's own code, in
`proxies/egress/DESIGN.md` → "A control-plane client".

A consequence worth stating because the topology invites the mistake: adding a
network to the egress proxy adds a **client population**, not just a route. That is what
per-client-class policy below answers.

### Policy is scoped to a client class

**A rule decides for one client population and no other.** `_decide` takes the host
*and* the class of client asking, and a rule carries the class it was written for, so
a host the operator approved for the agent is still unknown to an MCP server and is
held the first time one asks. Without this a single allowlist becomes the union of
every client's needs — least privilege eroding by construction the moment there is a
second consumer, and the second consumer here is the one process holding a
write-capable credential.

**The identity primitive is the ingress network**, not the source address. Topology
is provable; addresses are not, since sandboxes are ephemeral and Docker hands the
lowest free address to whichever container starts first — a rule keyed to an address
would silently transfer to the next tenant of it. Named ranges live in
`policy.CLIENT_CLASSES`, and `tests/test_topology.py` holds them equal to the ranges
compose declares, non-overlapping, and equal to the lifeline's range for the agent's
class.

On sandbox-net the agent's class is the network's dynamic pool (`ip_range`), not its
subnet, because infra shares that network: the tool gateway, the git service and the
llm are pinned below the pool, so they are in no class and never take the lifeline, and
the proxy refuses them outright (`proxies/egress/DESIGN.md` → "Clients refused whatever
policy says"). The pool is still a topology fact compose declares, and it also keeps
Docker from handing a sandbox an infra address while that service is down. The git
service fetches through the proxy over a network of its own instead, `git-egress-net`,
which is class `git`: its upstream is a third population, so github.com allowed for it
is allowed for nothing else.

**Every cloud agent tier shares the agent class.** A Codex or Antigravity sandbox on
sandbox-net lands in the same pool as Claude's, and that is the decision, not an
accident of addressing. The tiers are one population: one operator, one workspace,
one gateway answering for all of them. A pool per tier would guard little, since a
model API approved for any tier accepts an attacker's key from any tier, so the
approval is the exposure and not which tier holds it. What sharing means, stated so
nobody has to derive it:

- A standing grant made for one tier is made for every tier: an allow rule, a lease,
  a push rule, a tool rule or a pin for good. A single approval stays with the sandbox
  whose request it answered, since holds group by client address (`_group_key` in
  `control-plane/holds.py`), and a timed pin with the sandbox whose card it was made
  from. A held host does not say which tier asked.
- Every tier reaches Anthropic's lifeline unheld, since the lifeline is scoped to the
  class (`proxies/egress/DESIGN.md` → "The lifeline is scoped by client"). It stays
  Anthropic's alone: another vendor's model and auth hosts are held on first use and
  allow-persisted as the exact hosts, not as wildcards, which means such a tier has no
  model access through a control-plane outage, and on a fresh store waits on its first
  hold.

A pool per tier becomes necessary once a tier differs in trust from the others, needs
a host or an audit of its own, or the proxy starts brokering a vendor's credential.
Undoing the shared class then means re-scoping every rule written under it, which is
why these triggers are written here.

**The classification is the control plane's, not the proxy's**, which is the one
placement decision here worth arguing. The proxy observes the peer address and
already CIDR-matches one — but only for the two decisions it makes *without* asking: the
lifeline's allow, and the refusal of infra that gets no egress, which is a list of
compose pins a test holds to compose and not a class, so it cannot drift. Every
other decision belongs to the policy authority, so the class is derived where the
decision is taken. One mapping then serves however many governed proxies call
`/authorize`, rather than each carrying a copy to drift. The second client population is
not the MCP gateway, which never calls `/authorize` and has no egress, but the server
containers on `mcp-net` — class `mcp`.

How the control plane applies the class, what it refuses for a client it cannot place
and how the rules already written were scoped, is in `control-plane/DESIGN.md` →
"Client classes, where the control plane applies them".

**Ingesting the decisions the proxy makes alone.** The lifeline and the fail-closed
deny, plus the refused clients, the relay guard, the port gate and the tunnel's TLS and SNI
checks, mean a real share of egress decisions are made *in the proxy* and never travel
the authorize path. They were always audited — the invariant held — but only to the
proxy's own stream, so the UI's "Recent decisions" was a record of round-trips, and a
**domain-fronting refusal**, the most alarming line the proxy can emit, appeared nowhere
a human was looking. The control plane now mounts the proxy's audit volume **read-only**
and tails it, ingesting the lines the proxy marks `central: false`.

The reasoning is why this is a *pull* and not a push, which is not obvious and
spans all three components:

- **The file already was the durable queue.** `audit.jsonl` sits on a named volume,
  append-only and ordered, and survives a control-plane outage — it is the record of
  record while governance is down. Any broker or POST would have been a *second*
  durable store of the same events. It is size-rotated so a long-lived volume cannot
  fill (the proxy's `RotatingFileHandler`); the ingest follows a file across the
  rename by inode and drains rotated siblings oldest-first, so rotation does not
  strand the un-ingested tail, short of a rotation in each of two consecutive scans —
  and warns loudly in the one other case it could, a backup deleted before it was read
  (`_drain`).
- **Pulling makes the ingest exactly-once for free.** The cursor lives in the same
  SQLite as the audit table, so rows and cursor advance in one transaction. Every
  push design delivers at-least-once, which imports an idempotency key, a unique
  index and a dedup pass — the entire complexity budget, spent on a problem the pull
  simply does not have. The git service's push results do drop a repeat, but a writer's,
  a line it wrote twice, not the pull's.
- **It leaves the security-critical image alone.** The egress proxy is `mitmproxy` +
  one stdlib-only file with a pinned base; a push would have put the first pip
  dependency, and a fire-and-forget task, in the component whose compromise is total.
- **The `central` flag is load-bearing, and fails safe.** Every governed request
  writes a proxy line *too*, so without a marker the ingest would duplicate the whole
  log. It is tested for the literal `false`, so a line that predates the field, or
  carries a garbled one, under-reports rather than double-counts.

What this deliberately does **not** buy: decisions made while the control plane is
down still arrive late (on the next drain), and one made while it is down *and* the
volume is lost is gone. That was judged acceptable — the alternative is durability
machinery for rows that are almost all `deny — control-plane unreachable`, recorded
during a window in which nobody could load the UI either.

**A file that stops growing** is a full or read-only volume under a proxy that keeps
deciding and enforcing; to the drain it looks like a quiet proxy. Each side warns about
what it can see. The proxy names every failed write on its own stdout
(`_LoudFileHandler` in `proxies/egress/addon.py`). The control plane knows each
`/authorize` answer is followed by at least one line, so ingest reports a file that
stays still after answers (`_check_growth` in `control-plane/ingest.py`). Decisions
the proxy makes alone, while nothing asks `/authorize`, are seen only by the first.
The MCP gateway's outcome stream is watched the same way: every allowed
`/tool/authorize` and every granted claim is a call whose end it records. Each stream
has its own grace, because a tool line follows the call rather than the answer, and
the gateway's call timeout bounds the whole call, so the grace covers it.

Each transition into or out of a failure (a stream that will not drain, a stalled
file, the watch itself raising, the drain loop dying) writes one `ingest` row, so the
gap is marked in the trail it is a gap in. A dead drain loop is restarted rather than
exiting the process (`_DrainSupervisor` in `control-plane/ingest.py`).

**Telling an outage denial from a policy denial.** Those `control-plane unreachable`
rows carry the same red `deny` tag as a rule refusing a host, against the same host
column, and they mean the opposite thing: not "your policy refused this" but "no
policy was consulted, because governance was unreachable". `/api/audit` therefore
classifies them (`_audit_view` → `fail_closed`), the row is marked, and a line above
the table states the count in words — colour alone must not be the only cue, and the
words are what the row edge can only imply.

**Which failure each mechanism actually covers** is worth stating, because they look
like one feature and are two. When the control-plane *container* is down the UI
cannot reach its backend either, so both polled views report their own staleness and
the operator is told directly — that is what the stale/cold wording exists for, and
no audit row is even ingested until the service returns. The `fail_closed` marker
covers the *other* shape: the control plane is up, the UI is healthy, the rules look
right, and the **proxy** cannot reach `/authorize` — a partition, a wedged listener,
DNS. Nothing else on the page changes in that state. Classification lives in the
backend rather than the browser so the marker string sits beside the test that pins
it against `addon.py`, which produces it in a different image with no shared module;
if they ever drift the row simply reverts to looking like a policy denial, which is
the safe direction.

**Hold-for-approval.** An unmatched host is no longer denied
outright: `_decide` returns **`hold`**, and `/authorize` records a pending
approval and **blocks** the request until a human resolves it or
`CONTROL_HOLD_TIMEOUT` elapses (its default is beside it in `control-plane/holds.py`)
→ default-deny. The proxy gains only a longer authorize timeout to cover the
wait: it sees allow or deny (the hold is internal to the control plane), and with
a deny whether anyone decided it. **A refusal reaches the client as an answer or
as a wait**, the tool gateway's refused and held in HTTP: a policy refusal is a
403, a request nobody decided (an expired hold, one a full cap refused, an unreachable
control plane) a 503 that says to retry later. How the proxy shapes them is "Two
refusal shapes" in `proxies/egress/DESIGN.md`. A human
resolves holds in a **live SSE UI** served at `/`, and the vocabulary is a ladder
of how far the click reaches: **allow-once / deny-once** (this request only),
**allow-lease** (that host, that client class, until `CONTROL_LEASE_SECONDS`
elapses — see "A lease is the third grant duration" in `control-plane/DESIGN.md`) or **allow-persist /
deny-persist** (also writes a rule so future connections skip the hold — the
progressive-trust path). Concurrency:
one uvicorn worker; a held request blocks its threadpool worker on a
`threading.Event` the resolve endpoint sets; SQLite (`approvals` table) is the
UI's source of truth; stale `pending` rows are expired on startup. **Holds are
bounded**: since each hold pins a threadpool worker and this control plane is
**shared across all sandboxes**, an unbounded queue would let one agent exhaust the
pool and stall every sandbox's governed egress. Over any cap, `/authorize` fails
**closed** immediately instead of registering another blocking hold: a full cap's
refusal is a deny nobody decided (the proxy's 503), and that of a global cap at 0 or
below, which never clears, a policy one (its 403) — the
worker caps stay comfortably under the pool so fast allow/deny decisions always have
free workers, and the permanent lifeline is unaffected (it never reaches the control
plane). There are **four** caps, because there are two things to protect and two
scopes to protect them at; see "Four hold caps: two nouns, two scopes" in
`control-plane/DESIGN.md`.

### Approval UI — the one surface that can grant egress

The control plane's half of the approval flow is designed in `control-plane/DESIGN.md`,
beside the code that decides it: how a card grants (persist and lease), how holds behave
under load, the audit views, and the three verbs over standing policy. The page presents
those decisions and the backend enforces them. The frontend's own design, its browser
boundary and the page's mechanics and tests, is in `control-plane-ui/DESIGN.md`. What
stays here is why the frontend is a container of its own, when a lease stops counting,
what no guard in a browser can do, and what the audit proves.

**Why the frontend is a separate container.** The approval UI and the API/SSE relay
live in a distinct **`control-plane-ui`** container (FastAPI + httpx: serves the
static UI at `/`, reverse-proxies the backend's paths — including the SSE stream —
over `control-net`). The **backend is `internal` on every leg**: no
published port, no non-internal surface, nothing to exfiltrate even if reached. The
frontend carries the sole host-facing surface (`control-ui-net`), holds no state,
and is not on `sandbox-net`. Browsers hit the published loopback port → frontend →
backend; the egress proxy calls the backend's `/authorize` directly. The rationale
is under "Design note — why the control path is more than one net, and the frontend
split".

**A lease bounds authorization, not connection lifetime.** The egress proxy authorizes
**once per CONNECT tunnel** (`http_connect` in `proxies/egress/addon.py`), and the SNI
stage afterwards only *compares* against the authority it already recorded — no second
call to the control plane. So a tunnel opened while a lease is live keeps carrying
requests after the lease ends, for as long as the client holds it open, and revoking
early stops the *next* connection rather than this one.

This is not new — revoking a standing rule has always had the same property — but it is
worth stating for a feature whose entire value is the time bound, and it is reasoning
that lives in no single file: the deadline is in `policy.py`, the once-per-tunnel
decision is in the proxy, and neither one can see the other. Closing it would mean
re-authorizing mid-tunnel, which the proxy deliberately does not do (the SNI stage's
whole design is a local comparison, so a fronted request cannot buy a second decision).

*What these cannot do.* The frontend's guards (see "Browser-facing guards on the
frontend" in `control-plane-ui/DESIGN.md`) are **browser-enforced**. A process running
on the host sets any header it likes and can still reach the API — and that is not
hypothetical here, because the agent's RW workspace bind mount is an acknowledged
(delayed) path to host execution (see the workspace guard in `sandbox-lib.sh`).
**Authentication would not close it either**, which is the non-obvious part: any
credential at rest on the host — token file, env var, browser cookie — is readable by
that same process, so it adds friction and a secret to manage without changing the
outcome.

**The ceiling on host-local forgery.** A human-presence gesture (WebAuthn user-presence,
or an out-of-band confirm) would close forgery of a grant by a process that does not run
as the operator, reaching the approval UI's relay, the host's one route to the
management listener — and only if the control plane itself checks it, in the backend,
on every write that can grant or widen standing policy: `resolve`, and the rule and
server writes that do so (writing an egress, git or MCP tool rule, revoking a block,
enabling an MCP server that already has `allow` rules). A host process reaches the
management listener only through the UI relay, since the listener refuses the host's own
address, and the check still belongs in the backend: the relay holds no state and no
governance decision depends on it, and a tenant admitted to the listener later would
skip a check made there. On `resolve` alone it closes only a forged resolve. Even then,
a WebAuthn gesture holds only while the operator touches the authenticator when they
asked to, since a host process can raise the browser's or the platform's prompt itself.
It does not close the threat named above.
Anyone who can get code run as the operator's user counts as the operator here: for
example root, a user the Docker daemon answers, or one who can write the operator's
checkout or home. Code reaching host execution through the workspace bind mount runs as
the operator, which gives it two ways around a presence check. First, dockade's make
targets drive `docker` as that user (the docker group, Docker Desktop or rootless
Docker), so that code can `docker exec` into the control plane or the task registry and
write `control.db` or `tasks.db` directly, approval and audit rows included, read
anything in either container, or rebuild an image from changed source — none of it
through an API a presence check could guard. Second, needing no Docker access of its own,
it can edit the checkout — the Makefile, compose files, control-plane source — that the
operator's next `make` target (such as `make up`) runs with the operator's Docker access.
So presence moves forgery off the loopback API onto the operator's own user, and no
further: while the bind mount exists and the approval surface must be reachable by a
human who is on the host, no purely host-side control survives host code execution.

**Approval provenance — detection where prevention is not available.** Given that
ceiling, the frontend and backend at least make a forged approval through the API
likely to read differently from a click: a non-browser caller usually betrays itself in
`origin=` or `ua=`, though one copying a browser's comes from the same host address a
browser does. A write to the store directly leaves no row provenance can be trusted
on. The relay strips client-supplied provenance headers (`X-Dockade-Actor`,
`X-Forwarded-*`, `Forwarded`, `X-Real-IP`) and re-adds `X-Dockade-Actor` with the
peer address it actually observed; the backend's `_actor` records that on the
approvals row (`resolved_by`) and on the audit row (`actor`), in labelled fields
(`control-plane/provenance.py`). The labels keep trust levels apart: `peer=` is
observed by the backend, so it tells a request from the relay's container from one made
inside the backend's own, the only other caller the listener answers; `via-ui=` is
asserted by the relay, and for a browser on the host it is Docker's bridge gateway, so it
names no host user. Neither tells a human's click from a host process using the relay
(`SECURITY.md`, "Out of scope"). `origin=` and `ua=` are self-reported and forgeable —
recorded anyway because they are usually what betrays a non-browser caller. None of this
was recorded before: an operator's click and a scripted POST were indistinguishable after
the fact. The tasks UI's relay asserts the
same header to the task registry, which records it, in the same fields, on every
operator write's history row (`tasks-ui/DESIGN.md`, "Where an operator write came
from").

**What the audit proves, and against whom.** The audit is trustworthy in this sense: it
is meant to be complete and accurate as the services write it, short of gaps such as a
stream's lines rotated out before ingest read them, and the agent cannot reach it. It is
not proof once something else has written the store, and that is accepted. Only the
`control-plane` service mounts the store's volume, which leaves two writers short of the
host:

- **A compromised control plane.** It writes every row, so a hash chain or a signing key
  kept beside the store proves nothing, and it can drop the triggers of an append-only
  table. An anchor out of its reach, such as a digest recorded on the host by
  `make backup`, would show a later change to rows older than the anchor. It would say
  nothing about rows written after the break-in, which the intruder words as it likes.
- **An edited snapshot, put back by `make restore`**, which checks a file's shape and not
  its origin. A signature or a digest kept apart from the backups would show the edit.
  The backups directory is the operator's, and a process running as the operator is past
  the ceiling above, so this gains something only for a copy kept elsewhere.

Any chain would also need checkpoints for `make audit-prune` and `make restore`, which
drop rows honestly. On a developer's machine that buys little over what already
corroborates the audit, each part of it partial:

- Older backups.
- The streams the control plane mounts read-only, which rotate by size: the egress
  proxy's decisions, how the gateway's calls ended, and how allowed git pushes ended.
  None holds an approval, an operator write or the git service's per-repo decisions. The
  proxy's line for a held host that was answered says that a human approved or rejected
  it, but not who, nor on which card.
- The control plane's container log, which mirrors the rows `store._audit` and ingest
  write, approvals and operator writes included, though not every field, nor the rows a
  migration inserts. A compromised process can add lines but not take back earlier ones,
  unless the host's Docker rotates its logs. The log is in no backup and goes when the
  container is recreated.

On an enforcer's own work, each of these repeats what that enforcer reported, so none
corroborates it once the enforcer is compromised: see "An enforcer is trusted for its
own surface and nothing past it" above.

It follows that a separate audit database, a retention rule or an export has no chain to
preserve.

### MCP gateway — governed tool capability

A data-plane service that speaks MCP to the sandbox on one side and to configured
MCP servers on the other, exposing a **curated** tool set under per-tool
**allow / deny / ask** policy held in the control plane. It is to tool capability
what the egress proxy is to network capability, and it is deliberately built on the
same parts: policy in the crown-jewel store, unknown held for a human, every
decision audited.

**Why it is governed rather than ungoverned, and the reason is not policy.** An
ungoverned tool must have *no independent egress*; an MCP gateway has egress and
credentials by definition, so the classification is forced. The prize is custody:
a GitHub PAT, a Slack token, a Jira key lives in the gateway and never in the
sandbox. Per-tool policy is the visible feature, but credential brokering is what
makes this the first concrete instance of "write-capable credentials stay governed"
rather than a second exception to it.

**What makes the boundary hold, given that no settings file is a boundary here.**
The yolo agent can add an MCP server of its own and it does not matter: a server it
spawns in its own container inherits the sandbox's capability, which is no egress
and no credentials, so it can do nothing `Bash` could not already do. The invariant
therefore needs no client-side enforcement — it rests on the same impoverishment
everything else here rests on. This is why the Core-idea line says the gateway is
the only MCP path from the container *with anything behind it*, rather than the only one
permitted. A server Anthropic dials for the agent is outside that argument, and open (see
"Server-side execution: accepted governance blind spots").

**One server, one container, and `mcp-net` is the boundary.** Each MCP server runs
as its own container on `mcp-net` (internal), never inside the gateway and never on
`sandbox-net`. That placement *is* the security property, because nothing inside
those containers keeps the agent out: each holds a credential the sandbox must not
have, so a server the agent could dial directly would make per-tool policy
decorative. Running them inside the gateway would be worse still — a third-party
image would inherit the gateway's route to the control plane, a better position
than the agent has. `mcp-servers.yml` is the built catalogue; `docker-compose.yml`
keeps the networks.

Four constraints follow, each closing a different hole:

- **The servers' egress goes through the egress proxy** — set by env, *enforced* by
  placement: `mcp-net` is internal, so the proxy is the only way off the machine (the
  gateway serves nothing there, as the third constraint says, and the task registry's
  agent port takes only the gateway's secret: `task-registry/DESIGN.md`, "The agent
  listener"), and a server that ignores `HTTPS_PROXY` gets an error instead of going
  direct (NOTES.md, "An MCP server container really does honour `HTTPS_PROXY`"). This is
  the point the containers-per-server model does not remove but relocates: the
  gateway itself needs no egress, since it only ever dials siblings, while the
  servers need real internet — from a container holding a write-capable credential,
  which is exactly what must not have an unaudited path out.
- **The proxy's leg on `mcp-net` is inbound-only in effect.** It is attached to be
  *dialed*, and the subnet sits inside the private range the relay guard already
  hard-blocks, so the proxy refuses `mcp-net` as a CONNECT target and cannot be
  turned into the agent's way in.
- **The gateway keeps its own single-conversation bridge to the control plane** —
  `tool-authorize-net`, built: on the `authorize-net` pattern but *not*
  `authorize-net` itself, since sharing that bridge
  would create a lateral edge between two enforcers, which is what the original
  split bought its way out of (see "why the control path is more than one net", which
  also has the bind asymmetry between the authorize bridge and the single-address
  bridges). Its agent-facing
  listener binds the `sandbox-net` address only, so it is absent from `mcp-net`:
  otherwise a compromised server container could call the gateway's own tool
  endpoint and drive approved tools laterally.
- **Tier 2 stays out by the mechanism that already keeps tier 1 off the inference
  service** — firewall grants are mode-gated, so the gateway's /32 is issued in
  governed mode only.

None of this is self-enforcing, so it is asserted rather than described:
`tests/test_topology.py` reads both compose files and holds the placement rules
(no `sandbox-net` leg, no egress leg, proxy env present, the probed address pinned),
and `boundary-check.sh` proves from *inside the sandbox* that `mcp-net` is
unreachable — probing the proxy's address there rather than a server's, because no
server runs unless its profile is enabled and "nothing listening" would pass for the
wrong reason.

Those tests read only the two compose files, so **an MCP server outside the curated
baseline (`mcp-servers.yml`) needs a runtime gate**: one from another compose project,
or a hand-run `docker run`, is asserted about by nothing else. The launchers' gate is
`sc_refuse_dual_homed` in `sandbox-lib.sh`: at each launch it asks Docker for every
container on `mcp-net`, stopped ones included, and refuses while any but the egress
proxy and the tool gateway also has a `sandbox-net` leg: such a container sits beside
the credential holders yet is reachable from anything on the agent's network, a sibling
sandbox or any other container there, so it is a route onto `mcp-net`. The sandbox's
firewall, which grants only per-service /32s, is the first layer against that; the
gate is a second behind it. It does not cover a server's address on `mcp-net`, its
name, anything placed after the launch, or a container on `sandbox-net` alone: with no
`mcp-net` leg it is no route onto the credential holders, and the gateway will not dial
it (`tool-gateway/discovery.py` dials only addresses on `mcp-net`).

**A server outside the catalogue is a compose project of its own.** A custom,
employer-internal or one-off server runs as a separate compose project that joins
`mcp-net` as an external network (`mcp-local.example.yml`), and is registered by name in
the Tools tab. Not as an overlay merged with a third `-f`: compose merges `-f` files, so an
overlay could redefine a catalogue server or give one a `sandbox-net` leg while the repo
files still read correctly, where a separate project cannot touch dockade's services.
The line is reviewability, not capability: `mcp-servers.yml` is the curated baseline
anyone auditing reads, and a standard server worth having arrives there as a PR. Such a
server pins an address in the block `mcp-servers.yml`'s allocation header reserves for
it, because the egress proxy identifies callers by peer address, and no compose file here
pins inside that block (`OutOfCatalogueServerTests`). It has no `depends_on` on the
proxy, another project's service. `restart: unless-stopped` acts only on an exit, so a
server that exits when it cannot reach its upstream is restarted until the proxy is up,
and any other's calls fail until then; either way a call made before the proxy is up
fails on the internal network rather than going direct.

Running one is trusting it as a neighbour. `mcp-net` is one flat bridge, so it can dial
every catalogue server, and one holding its own credential answers it with no gateway in
the path: no per-tool policy and no gateway audit row. Only a server that checks auth
refuses it, as `mcp-github` in http mode and the task registry's agent listener do. It
gets no egress class of its own and shares `mcp` with the catalogue (the bound under
"Egress classes stay per-network until the catalogue has a second server"). The topology tests
cannot see it, so the launch gate above is what checks it, at each launch and for a
`sandbox-net` leg only. Nothing checks its address. A copy that forgets its pin lands in
`mcp-net`'s dynamic pool, not on a stopped server's address, and still shares the
`mcp` class. Its name is checked only where it
makes a registered server's name answer from two `mcp-net` addresses, which the gateway
refuses (below, "Per-server identity has two different answers"); while the other container is
stopped the name answers from this one alone, and the example's comments are the only
guard.

**The gateway is `tool-gateway`, and it is placed before it speaks.** The service
is **triple-homed** — `sandbox-net`, `mcp-net`, `tool-authorize-net` — and the
asymmetry between the three legs is the design rather than an implementation
detail: one is *served on* and two are only ever *dialled out of*. The rule that
generates it is the same one that decided the control plane's binds, applied from
the other side: a surface lives on the network of whoever is meant to call it, and
nowhere else. `tool-gateway/app.py` carries the refusals and the reasoning beside
the code they constrain.

Stated here because it is the part no single file can check. The gateway's bind
guard can see the address it was given but not the networks it was attached to;
compose declares the legs but cannot see which of them a listener opened. Neither
end can catch a disagreement, so `tests/test_topology.py` holds the two equal —
the bind against the pinned `sandbox-net` leg, the forbidden-CIDR default against
the real subnets — and `boundary-check.sh` probes all three legs from inside a
running sandbox, the agent-facing one as a **positive control** so that a silent
`mcp-net` is a statement about binding rather than about nothing listening.

What the gateway shows the agent and what it runs — the two axes and the order they
landed in, why nothing runs before the control plane has answered, and why every
decision reaches the agent as a result — is the gateway's own code, and is designed in
`tool-gateway/DESIGN.md` → "What is shown, and what runs". How several servers share
the agent's one namespace, and which of a server's fields cross into it, is beside it
in "What the tool list carries".

**The control plane configures servers; it never starts them.** Adding a server
means starting a container, and that would mean a docker socket on the
crown-jewel container — the one component whose compromise is total. So the split
is: **compose declares, the UI configures.** A human edits `mcp-servers.yml`, or a
project of their own for a server outside the catalogue, and brings the container up;
the control plane owns which of the running servers are enabled and what each of their
tools may do. The policy store holds nothing that
grants — it never sees a credential.

**Per-server identity has two different answers, because it is asked on two paths
that do not meet.** Conflating them is the easy mistake here.

- **Tool calls** run sandbox → gateway → server. The gateway *dialled* the server,
  by name, so the identity is the name it used. It needs no address, no resolution
  and no registry lookup to say which server a call is for. This is the identity
  per-tool policy is keyed on. Where that name may *lead* is a separate question,
  answered by placement: Docker DNS answers from every network the gateway shares,
  sandbox-net included, so a server's credential is sent only to an address on
  `mcp-net` (`_placed` in `tool-gateway/discovery.py`, held to compose's subnet by
  `tests/test_topology.py`). A name that answers from more than one `mcp-net` address,
  as a same-named service in another compose project makes it ("A same-named service
  on mcp-net answers to the server's name" in NOTES.md), is refused before its
  credential is read. A single wrong answer, such as that service's while the catalogue
  server is stopped, is not caught, since the gateway knows no pins; `make mcp-ps` is
  the operator's check. The server cannot move it either: a redirect is refused
  rather than followed (`_NoRedirect`), since a followed one is dialled on a host
  `_placed` never checked.
- **A server's own egress** runs server → egress proxy → internet, and the gateway
  is not in it: `HTTPS_PROXY` on each server container points at the egress proxy
  directly. The proxy has a TCP connection and nothing else, so the peer **address**
  is the only handle that exists. This is the identity `rules.client_class` is keyed
  on (see "Policy is scoped to a client class"). The servers' proxy variables and
  the proxy's control-plane URL name their targets rather than pin them, so a
  same-named service in another project on `mcp-net` answers to `egress-proxy`
  beside the real one and to `control-plane` while dockade's is stopped (and sees
  what it is sent); accepted because only the operator can start one and the usual
  result is broken egress or a fail-closed denial (`_authorize` in
  `proxies/egress/addon.py` allows only on a JSON `"decision": "allow"`).

The consequence is that the gateway cannot supply the client class. It is absent
from the conversation that needs it, and a server makes egress calls with no tool
call in flight at all — at startup, on a token refresh, on a background poll.

**So the addresses are pinned, in `mcp-servers.yml` beside the server they belong
to.** A dynamic address is not an identity: Docker allocates in start order, so a
restarted server can inherit the address a different server just vacated and have
its egress decided under that server's rules — an ordinary operational race needing
no attacker. Pinning removes it rather than narrowing it, because `mcp-net`'s dynamic
pool (`ip_range` in `docker-compose.yml`) keeps every unpinned container off the pins,
and it costs one line in
the file that is being edited anyway. `tests/test_topology.py` holds every server to
it, since an unpinned server does not fail loudly — it quietly stops being separable.
A server outside the catalogue pins too, in the block the allocation header reserves
for it, so its address never collides with a catalogue server's.

**Egress classes stay per-network until the catalogue has a second server.**
`mcp-servers.yml` holds one server, the task registry gets no egress at all, and
servers outside the catalogue get no class of their own by the operator's decision
(below). Splitting `mcp` into one class per server is not a one-line change: it needs
an entry per server listed before `mcp`'s in `policy.CLIENT_CLASSES_DEFAULT`, the
rules re-scoped to the new class (the column is free-form text, so no schema change
and no migration), and changes to the two checks in `tests/test_topology.py` that hold
the classes to whole, disjoint compose ranges
(`test_every_client_class_range_is_a_real_compose_range` and
`test_the_class_ranges_do_not_overlap`). What a second catalogue server's host needs
look like is not yet known, which is the reason for waiting. What is *not* deferrable
is the pin, because it has to be true before any of it is sound.

The bound while it waits, stated so it is known rather than rediscovered: the MCP
servers on `mcp-net` share one egress class, so a second one inherits the first's
approved hosts. (The tool gateway and the task registry are pinned there too and get no
egress at all: `proxies/egress/DESIGN.md` → "Clients refused whatever policy says".) It
reaches nothing approved only for the agent. The bound covers servers outside the
catalogue too: by the operator's decision they get no class of their own, so an
unreviewed server inherits every host approved for a catalogue server, and the reverse.

**The alternative that would remove the pins is worth naming, and rejecting.** Point
each server's `HTTPS_PROXY` at the *gateway*, have it forward upstream, and it can
annotate every request with the server it came from — per-server identity, no
addresses. It also makes the gateway a forward proxy as well as an MCP gateway, puts
it in the path of every server's TLS, and turns a gateway outage into an egress
outage. Against one line of YAML per server, the trade is not close.

**A credential should live as far from the agent as its server allows — which is
usually the server container, not the gateway.** The rule follows from what each
component is: MCP server containers sit on `mcp-net` with **no route from the
sandbox**, while the gateway is agent-facing *by definition*. Making the gateway hold
every server's token would put the whole credential set on the one surface the agent
can talk to, and concentrate it: one compromise yields every token instead of one.
Per-container credentials keep them off the reachable surface and spread the blast
radius.

*The tempting counter-argument does not survive contact.* "A third-party image with
no standing credential has nothing to steal" is only true while the server is idle —
an injected bearer arrives on **every call**, so a compromised image gets the token
the moment it is used. What per-request injection actually removes is the idle window,
which is worth little against the threat it appears to address.

**GitHub's server leaves no choice, and that is a per-server fact rather than the
rule.** In `http` mode its token middleware requires an `Authorization` header per
request and 401s without one; the env credential is stdio-only, and when a header is
present it wins outright (both measured — see NOTES.md, which also records that the
upstream fallback documentation no longer matches the code). So the gateway must hold
and inject *this* token. The precedence at least runs the safe way round: a stale
environment token cannot shadow what the gateway supplies.

**The injected bearer is a scoped PAT, not an OAuth token.** GitHub's server in
`http` mode is an OAuth *resource* server — it advertises protected-resource metadata
and verifies a bearer, but never acquires one (its interactive OAuth *login* is
stdio-only, by its own documentation). Acquisition is therefore the gateway's job, and
OAuth's advantages here are the enterprise ones: per-user identity, short-lived
tokens, incremental scope. With one operator they pay nothing, while the costs are an
app registration, a browser-reachable redirect bolted onto the control-plane UI, and
storage of a refresh token — a *longer*-lived secret than the PAT it replaced. A
fine-grained PAT scoped to one repo is also tighter than an OAuth token carrying an
account's scopes. Revisit only if dockade ever serves more than one human.

*The option that would beat it, and why it is unavailable.* The server's stdio OAuth
login keeps its token **in memory only** — no env var, nothing in `docker inspect`,
nothing in the gateway — which is better custody than any PAT arrangement, and its
documentation covers running that way in Docker (a published callback port so a host
browser can reach the redirect). Two structural facts rule it out here, neither of
them about security: a client in one container **cannot speak stdio to a server in
another** without the docker socket, which nothing in this design may hold; and a
memory-only token acquired interactively means a human at a browser after every
restart, which an unattended gateway cannot rely on. So the PAT wins on availability
rather than on custody — worth stating in that order, because the reverse claim is
tempting and wrong.

The consequence for the catalogue: the gateway needs the injection capability
regardless, but "the gateway is the vault" is **not** an architectural rule. Prefer an
env credential in the container wherever a server accepts one. If concentration ever
starts to matter with several forced-injection servers, the shape that resolves it is
a per-server header-injecting sidecar on `mcp-net` — more moving parts than one server
justifies, recorded so it does not have to be re-derived.

**How a credential is configured: the control plane stores the descriptor, the
gateway resolves the secret.** These are separable and must stay separate. The store
gets an **auth descriptor** per server — enough to build a request, useless to steal:

```json
{ "auth": { "type": "header", "header": "Authorization",
            "template": "Bearer {secret}" } }
```

`type: none` is the default and covers the preferred case where the server holds its
own credential and the gateway injects nothing. One `{secret}` placeholder covers the
variations that actually occur (`Bearer …`, `token …`, `Basic …`, `X-Api-Key: …`)
without a per-server special case anywhere in the code — there is no GitHub-specific
branch. The gateway substitutes the secret verbatim and never encodes it, so a scheme
that wants an encoding, as Basic wants base64, is stored already encoded.

**Where a server listens is stored per server, and its shape is what keeps the
credential on `mcp-net`.** Each registration carries a port and a path, editable like
the descriptor; there is no gateway-wide default, because MCP servers agree on
neither. The path is the one stored string that reaches the URL a credential is sent
on, after the address `_placed` checked, so it is held to segments of unreserved
characters: a path such as `@evil.example` would otherwise make that the host. The
control plane refuses it at registration (`policy._endpoint_error`) and the gateway
again at the dial (`discovery.check_endpoint`), for the reason `check_name` repeats the
name check.

**The secret's path is derived from the server name, never stored as a reference.**
The gateway reads exactly `/run/dockade/secrets/<server>.json` and nothing else. No
prefix is added, because the name already carries one — the server IS `mcp-github`,
so the file is `mcp-github.json`; one string is the container dialled, the policy key
and the filename, and that is what leaves nothing for a reference to disagree with. A
free-text `secret_ref` in the store would let a forged config write point one server
at another's credential; deriving the path makes that cross-wiring **impossible**
rather than validated-against. Same move `_persist_candidates` already makes for
egress rules: the backend derives a bounded set instead of trusting a string the
requester supplied. The cost is that two servers cannot share one token, which is
closer to a feature.

**The file is JSON, holding secret material and nothing else:**

```json
{ "token": "github_pat_...",
  "note": "read-only on dockade, expires 2026-08-26" }
```

Structured rather than a bare token for two reasons beyond the extension being honest
about its contents. It removes a whole class of fragility — a bare-token file is
sensitive to trailing newlines and CRLF, which cost a `tr -d` in the manual probe
before this was settled — and multi-field secrets are coming: a self-hosted GitLab or
Jira needs a token *plus* an instance URL, and a bare string would force a second
mechanism the first time that happens. A token's expiry lives in `<server>.expiry`
beside `<server>.json` (`{"expires_at": "<RFC 3339, UTC>"}`), written on the host by
`make credential-expiry` or `make secrets-set` and read by the gateway on every call
and roster poll; `note` stays free-form operator prose and is never read.

The boundary that keeps this from drifting: **secret fields only.** Another secret
(`client_id`, `client_secret`) belongs here; a non-secret like an endpoint or a header
name does not — that is the descriptor's job, and config split across two stores means
neither is the source of truth.

**Where the material lives:** one file per server on the host, outside this repo,
at 0700 with files at 0600 — not in a Docker volume, not
in the policy store, not in the image, not in git. Plaintext lives under
`~/.config/dockade/secrets/` by default, or opt-in encrypted at rest under
`~/.config/dockade/secrets-store/` (`secrets-store.sh`): a public `recipient`, a
passphrase-encrypted `identity.age`, one `<server>.json.age` per secret, and
optional plaintext non-secret `<server>.expiry` files beside them. When
the encrypted store exists, `make secrets-unlock` decrypts the identity once in memory
into a tmpfs (`$XDG_RUNTIME_DIR/dockade/secrets` at 0700, files 0600, refusing a
missing or non-tmpfs `XDG_RUNTIME_DIR`) and `MCP_SECRETS` defaults there, failing
closed in `secrets-dir` until unlocked. The git service's tokens share the store, its
identity and its unlock, but not a directory: they rest in `secrets-store/git/`
(`<owner>.read.age`, `<owner>.write.age`; plaintext in `~/.config/dockade/git-secrets/`
without a store) and unlock to a tmpfs of their own, `$XDG_RUNTIME_DIR/dockade/git-secrets`,
where `GIT_SECRETS` defaults and `git-secrets-dir` gates. One directory per consumer,
since each is mounted whole: the gateway never sees a git token, nor the git service an
MCP credential. Encrypting one file per secret rather than
one tar keeps rotation passphrase-free (`make secrets-set`) and avoids a lock step
that could overwrite the store with a stale tmpfs copy; `make tasks-up` writes
`tasks.json.age` too when a store exists. What encrypted-at-rest buys is protection
for home-directory backups, dotfile syncs, and offline disk copies while locked; it
does not protect against a compromise of the operator's account. While unlocked, the
files are 0600 under the same uid, and the `docker` group can exec into `tool-gateway`,
`tasks` (for `tasks.json`) and `git-service` (for `GIT_SECRETS`). A locked store only
delays such a compromise: a process under that uid can wait for, or alter, the next
`make secrets-unlock`, which runs `./secrets-store.sh` from the checkout (see "The
ceiling on host-local forgery"). On WSL2, Windows processes under the user can also read
the distro and its swap. A random
epoch written into both tmpfs directories and carried on `tool-gateway`, `tasks` and
`git-service` (`dockade.secrets-epoch`) lets a re-unlock leave running containers with
the current epoch untouched while recreating stopped or stale-bound ones after a reboot
or logout.
Hence a property worth having explicitly: **a crown-jewel backup never contains a
credential.** That does not rest
on the operator never pasting a token into the descriptor: the store refuses a header
name or template holding a run shaped like one (`policy._token_run`), and none of the
control plane's refusals or audit rows quotes either field. A token short of the run
length is still stored, but no refusal or audit row of the control plane repeats it.

**Delivered as a read-only bind mount of the directory, deliberately not compose
`secrets:`.** A `secrets:` entry whose `file:` source is absent fails at `up` time for
the whole project — the same eager-validation trap as `${VAR:?}`, and this repo has
paid for that lesson twice. A directory bind degrades instead: a missing file means
*that* server fails closed while every other service is unaffected. A missing
*directory* fails the gateway's start, on purpose (`create_host_path: false`): dockerd
would make it as root, and `make` always makes it first (or refuses when a store is
locked). `make up`, `make mcp-up` and
`make tasks-up` warn on the mode of anything under `MCP_SECRETS` and the store (`secrets-perm-check`
in the `Makefile`), each gating on `secrets-dir` first (`secrets/` at 0700 as the
user, or an unlocked tmpfs when a store is present). Compose never does. The only
host targets that write files in it are `make secrets-unlock` (the store's MCP secrets
decrypted, their `<server>.expiry` files and the epoch), `make tasks-up` (the task
registry's secret, which no one issues, made once and never overwritten),
`make secrets-set`, and `make credential-expiry` (which writes or clears the non-secret
`<server>.expiry` record).

**What the UI can say without ever seeing a value:** whether the secret *resolves*,
per server, and its recorded expiry (valid, expired, unusable record, none recorded,
or unknown). That is what makes a forced-injection server fail legibly — "configured,
secret missing" — instead of surfacing an upstream 401 that reads like a policy
problem, and warns before an approval whose credential has already lapsed. Rotation
is replacing the file (or running `make secrets-set`, optionally with `EXPIRES=` or
`IN=` to update `<server>.expiry` in the same step); the gateway reads both on every
call, so there is nothing to restart (save `tasks`, whose single-file bind pins the
inode until `make tasks-down tasks-up`) and nothing to edit in the UI. For a server
with no secret file (`type: none`), `make credential-expiry` records or clears the
expiry alone.

**The gateway pulls, and what it may cache is not uniform.** Same shape as the
proxy's `/authorize`, for the same reason: no client-side cache means an operator
edit applies to the very next call. But two questions travel this path, and only one
is per-call. **Execution policy must never be cached** — a `deny` set in the UI that
waits for a TTL is not a deny. The **roster and tool list** are needed at session
start and on change, so they may be polled — and polled is all they are: the gateway
re-reconciles on an interval and a client re-lists, because the gateway serves no
server-to-client stream in any revision and `notifications/tools/list_changed` is
deliberately not advertised (`tool-gateway/protocol.py`). The gateway's bridge
therefore answers six endpoints where the proxy's answers one — decide, roster,
inventory, claim, withdraw, and the report of a held result — and the criterion that
keeps that width honest is that none of them *grants*: the inventory push records a
claim `_decide_tool` never reads (its `readOnlyHint` is read at a call only to take run
first away), no rule is written there and no approval is decided there, which is why
`resolve` stays off it, why the claim can only release what a human already approved,
why a withdrawal can only retire an ask, and why the report only puts a card in front of
a human. Nor does any of them carry the policy export, whole or cut, toward the agent:
the roster is the gateway's own configuration and never reaches it, and the agent gets
no read on the export, for the reason given after "One id at a time" below. A claim
refused by policy may retire a pending ask too, because its agent is told the ask is
final; that only closes a question, as a withdrawal does.

How the control plane keeps what the gateway brings it — tool policy in a table of its
own rather than a scope on `rules`, tool asks in their own approvals table, and one
pending queue every surface feeds — is the control plane's own code, and is designed in
`control-plane/DESIGN.md` → "The tool surface: its own tables, the one queue".

**The control plane learns a server's tools from the gateway, never by
scanning `mcp-net`.** Before it did, a `tool_rules` row was a name an operator typed
and nothing checked it against anything. That was safe — a missing rule denies, so a
misspelled rule and an unwritten one fail the same closed way — but blind in both
directions: no list to pick a name from, and a typo indistinguishable from a
deliberate deny. The gateway is the only component that can
close this, because it is the only one that ever talks to a server; it already
dials each enabled server by name on its roster poll, and `tools/list` is the same
trip. What comes back is operator-facing metadata and **never an input to
`policy._decide_tool`** — the names and descriptions are server-authored, they would
render in the control plane's own UI, and a discovered tool that could write its own
rule is a server granting itself capability.
Discovery runs only on *enabled* servers, since disabling means the gateway
stops dialling (after one DELETE that ends a discovery session it kept, if any)
— so an operator enables before seeing the tool list, which is safe only because
the deny default makes an enabled server with no rules able to do nothing. The
rejected alternative is a subnet sweep. Its fatal form is taking the name from
the server's own answer, which under name-keyed policy lets a server
choose its rules; Docker's reverse DNS may well supply an honest name instead, and
it is still the wrong shape, because no MCP port convention exists (8082 is GitHub's
image default) so a sweep means probing guessed ports across containers holding
write-capable credentials, and registering by existence would put anything that
reaches `mcp-net` in front of an operator as a candidate. **The mismatch audit is a
separate report:** the gateway reports a rule naming a tool the server does not
expose, and a tool no rule decides — which needs no store, no new endpoint, and no
server-authored text in the crown jewel, and which runs beside the inventory rather
than having been replaced by it.

**The tool inventory lives in memory, arrives by push, and is audited
only when it changes.** The gateway is the only component that can see what a server
exposes, so it reports; the control plane holds the result for an operator choosing
rules, and reads one claim from it at a call: a tool's `readOnlyHint`, which can only
take run first away (see "Run then ask"). **In memory, never stored** — it is derived data,
rebuildable by asking the servers again, and a stored copy would both outlive a
server that has been gone for a week while reading as current and put server-authored
text into the control plane's backup, which is the operator's own decisions and nothing
else.
**Pushed, because a pull is impossible**: this process has no leg on the gateway's
networks and must not be given one, since dialling the agent-facing service from the
crown jewel is the lateral edge the gateway's bind guard exists to prevent. That
makes `/tool/inventory` one of the bridge's two reports (the other is a held result's,
for its card), and the criterion keeping the bridge's width honest survives intact —
it records a claim that `_decide_tool` never reads, so a tool arriving on it is denied
exactly as it was before. **Audited on
CHANGE**, not per push: a push lands whenever the roster moves, and a row each time
would bury the one worth keeping — a server's surface growing without a human in the
loop is a supply-chain event. Rows carry tool NAMES, which `policy._TOOL_RE` bounds,
and never descriptions, which nothing bounds. Two distinctions are load-bearing
enough to name: a server that could not be enumerated keeps its last known surface
rather than reading as one that exposes nothing, and a tool whose name falls outside
`_TOOL_RE` is dropped but counted, because no rule could ever be written for it.
Because every server travels in one push body, the gateway bounds each server's share
before sending (`_pushable_tools`: names checked against `surface.TOOL_RE` before the
`MAX_TOOLS_PER_SERVER` cut, with duplicates skipped uncounted and the rest reported as
`omitted`), and `/tool/inventory` takes a body cap sized from `MAX_SERVERS` and
`MAX_TOOLS_PER_SERVER` (`inventory.MAX_BODY_BYTES`) rather than `TOOL_BODY_MAX`; the
control plane still enforces both bounds itself.
**A tool's arguments cross as a digest, and only as one.** `schema_digest` in
`tool-gateway/discovery.py` hashes the `inputSchema` without its prose, and the claim
carries the hash and none of the schema, so it adds no server-authored text to the
crown jewel. It covers the schema as served, not anything a `$ref` in it points to
elsewhere. A moved digest is audited as the tool's arguments changing, because a
dispatcher's operations are an enum behind one tool name and a plain `allow` on it
widens when the enum grows. The rule is not bound to the schema, so that row and a flag
on the rules table and the picker are the whole response. Both rest on the in-memory
inventory and share its gaps. The flag, and the digest the next push is compared
with, clear when the control plane restarts, when the server leaves the roster, and
when the tool misses an enumeration. A schema that moves across one of those (while
the control plane is down, in the upgrade that restarts it, or while the server is
disabled) arrives as a first sighting or a new tool, which reports nothing about a
plain `allow`.

**A server enters the store because an operator registered it, not
because a file declared it.** Seeding from a file was considered and set
aside rather than rejected. Reading `mcp-servers.yml` directly means a YAML parser
in the component whose compromise is total, parsing a document almost none of which
concerns it, and coupling the control plane to a compose file's format; a small
purpose-built seed file avoids all three and is this repo's existing idiom, but
costs two files per server plus a drift guard to remove one typing step. What
decides it for now is that seeding removes only the *register* call: `enabled`
stays an operator decision under every option, so the UI surface is the same either
way, and building the registration path answers the question while leaving it open.
The accepted cost is that the name is typed against nothing — this container cannot
enumerate what is running — so a typo registers a server the gateway finds nothing
behind. That is tolerable **because** the gateway's discovery report names it as
`NOT ENUMERATED` within one interval; without that report this decision would be
the wrong one.

**An unconfigured tool is denied and reported, not held — a deliberate divergence
from the egress proxy.** There, an unmatched host is held because the set of hosts
is unbounded and discovered at runtime; default-deny without a human would make the
proxy useless. A server's tool set is **finite and enumerable at connect time**, so
it can be configured in advance and refusing the unknown costs nothing. The gain is
that the exposed tool list becomes a *configuration artifact* rather than a mirror
of upstream: a server upgrade that adds tools raises a notice in the control plane
instead of silently widening what the agent can reach.

**`ask` does not decay on its own, and a pinned allow is what makes it.** Egress
holds collapse duplicates onto one card and persist into rules, so the human's
decision count trends toward zero as trust accrues — the progressive-trust path this
system is built around. Tool payloads are per-call and never repeat exactly, so a
bare `ask` is a permanent tax. The ladder that answers it has three rungs and only
the middle one is new: *this call* (a card's Allow, bound to the payload), *these
fields pinned* (a pin), *this tool always* (promoting the rule to `allow`, which
stays off the card). *These exact arguments* is not a rung: payloads do not repeat,
so it would decay nothing.

**A pinned allow is an ask answered in advance.** A pin names some of a tool's
fields and a value for each, and allows every call carrying exactly those values;
every other field is free. It is read only while the tool's rule is `ask`, and that
is the whole safety argument: everything a pin can release, a human could already
have released by clicking Allow on a card. It cannot reach a denied or unruled tool
or a disabled server, and a payload too large for a card to show is not offered to
the pins either. A pin answers for good and every sandbox (`allow_pinned`), or for
`CONTROL_PIN_LEASE_SECONDS` and only the sandbox whose card it was made from
(`allow_pinned_lease`); the expiry and the sandbox bound how long and for whom it
answers and never what, so nothing below depends on them.

**A pin only allows, because a server's notion of equal is unknown here.** GitHub
reads `Dockade` and `dockade` as one repository. Against an unknown equivalence an
allowlist that misses falls back to a card, while a blocklist that misses lets the
call run — a deny pinned on `repo=secrets` is dodged by `Secrets`. Exact equality is
safe in one direction only, and a pin is written only in that one. The rule is the
ceiling, as a block is for a lease: a pin under `deny` decides nothing.

**The candidates are generic; what they mean is server-specific, and stays with the
human.** This keeps `_persist_candidates`' shape — the backend derives a **bounded**
candidate set, the operator picks from it, and the chosen value is shown verbatim —
without any per-server code. The operator picks *fields*, from the top-level strings,
integers and booleans of the held payload; the *values* are copied from the stored
ask, never from the request that resolves it. A pin has no wildcard syntax, so a
value the agent supplied can only ever match itself — the hole a leading dot opened
on the egress side has nowhere to open here. Which fields actually scope a call
(`owner` and `repo`, a dispatcher's `method`) is knowledge about one server, and the
operator supplies it. MCP's own `readOnlyHint` / `destructiveHint` annotations are
**server-supplied and therefore untrusted**: they may sort and label the
configuration surface ("this server claims these are read-only"), and they must
never decide. A hint may take an option away and never grant one: a call runs before
its card only where the operator asked for that and the server flags the tool
read-only (see "Run then ask"), so a server dropping the hint turns its calls back
into plain asks, and a server lying about it gets no further than the operator's own
flag already took it.

**A pinned call is one the decision and the server read alike.** The gateway parses
the agent's JSON once and sends both `/tool/authorize` and the server a
re-serialization of that one parse (`tool-gateway/app.py`, then `execute.call`), so
a duplicate key cannot show one value to policy and another to the server. What one
parse cannot close is a server that matches keys more loosely than Python, as Go's
`encoding/json` does; the key shape that closes it is `policy._PIN_FIELD_RE`.

**A pin is bound to the arguments it was made under.** The gateway sends
`/tool/authorize` the digest of the schema it served for the tool
(`execute._served_digest`), the card keeps it, and a pin made from the card answers
only calls made under the same digest (`policy._answering_pin`). An upgrade that adds
a field which retargets the call, or a method to a dispatcher's enum, moves the
digest, so the pinned calls get a card naming the pin instead of widening it. Pinning
the same fields from that card rebinds the pin: a new grant under the new schema. A
pin for good rebinds the permanent pin, or makes the card's sandbox's timed pin
permanent; a timed pin rebinds only that sandbox's, and revokes a permanent pin under
the old digest, which answers no sandbox now, so nothing is left dormant. That delete
is a side effect the operator did not pick directly, so the panel says it first and
the answer and a `revoke` audit row say it after
(`holds._resolve_tool_ask_pinned`). So `_decide_tool` reads one input a sibling
supplies, and it can only narrow, since a missing or wrong digest misses every pin.
The sandbox id is a second input, and the agent's own word rather than a sibling's:
it narrows unless another sandbox's id is known, and is no credential (below). The
inventory is
still never an input; it holds the same digest only to show which pins' schemas
moved. The binding lags the server: a call is bound to the schema the gateway last
enumerated, so after a server restarts on a new image a pin can answer under the old
digest until the gateway's next successful enumeration of that server, normally
within `GATEWAY_DISCOVERY_INTERVAL`.

**What a pin does not cover, stated so it is known rather than found.** It constrains
the fields it names and nothing else, so a server that also reads an alias field, or
one it does not declare, widens a pin with nothing to report it. A pin also gives up
the per-call read, and with it the rate limit a human is; every call it answers is
audited, naming the pin. And as with a lease, a new pin does not release a matching
card that is already pending.

**A card names its sandbox by an id the sandbox mints.** Sandboxes of one class share
it, and their addresses are reassigned, so neither the class nor the address says
which sandbox raised an ask. Claude's tier mints a random id each boot
(`claude-sandbox/tier-setup.sh`) and writes it literally into the gateway entry as the
`X-Dockade-Sandbox` header, which Claude Code sends on every request (NOTES.md, "An
`http` MCP server's `headers` reach the server on every request", also on why
literally). agy's tier mints its own the same way (`antigravity-sandbox/tier-setup.sh`)
into the `headers` of its per-container gateway entry, which agy sent on every `/mcp`
request in a probe on 1.5.16 (`NOTES.md` → "agy behind dockade's proxy, measured
before its tier"). The gateway relays it only in its minted shape (`app.sandbox_id`),
the bridge checks that shape again, and the ask records the id and joins on it, so
asks with two ids never share a card. A tier or an older image that sends no id records
none, and its asks join only other asks with none. An operator sees only the first 8
characters, which the sandbox prints at boot: on the card, in the `hold` row's reason,
in the pin panel and in the audit of a timed pin, never the whole id. The id is the
agent's word, not a credential: the agent can read its own and send any header, so the
id may only narrow what a call meets. A timed pin reads it: one made from a card
answers only calls carrying that card's id (`policy._pins_met`), so a call with none,
or another, meets permanent pins only. Leaving the id out loses a sandbox only its own
timed pins, and using another's means sending an id it cannot read; a sandbox
restarted mints a new id, and its timed pins stop answering it.

**An `ask` answers immediately.** The gateway never blocks the agent, and never blocks
a control-plane worker either — two independent choices, both away from the egress
shape. It *registers* the ask with the control plane and takes an id back at
once, rather than having its call held open and woken by a `threading.Event` — so a
tool ask pins no threadpool worker and does not draw on `MAX_WAITERS`, whose whole
purpose is that a slow decision must never starve the `/authorize` path the agent
depends on to work at all. And the gateway answers the *agent* immediately too, with
a **pending result** naming the approval, or an MCP task the client follows by itself if
it can (see "The gateway executes on resumption"), rather than holding the MCP call open.
Nothing is held open at either end, so there is nothing to withdraw: no stranded
caller exists to cancel. A tool the operator set to run first answers the same way;
what differs is behind the token, where its call has already been made and its result
is held (see "Run then ask").

Blocking the agent was available — a per-server `timeout` raises the first-byte timer
to match, so a long wait is configurable — and is rejected on the shape of the limit
rather than its size: it is a hard wall-clock bound with no extension path (progress
notifications do not lift it), and it defaults to roughly a day. Blocking would mean
a design whose failure mode is a stranded call, tuned by a number whose default is
useless. Answering immediately makes the hold window a **human** parameter, free to
be minutes or hours because nothing is waiting on it. The timers are in NOTES.md and
the numbers are deliberately not repeated here — read them as **documented, not
measured**: NOTES.md says so, and the ~28-hour default in particular is worth probing
in-container before anything depends on its exact value. The decision does not: it
rests on the SHAPE of the limit (a hard wall-clock bound with no extension path),
which the documentation is authority enough for.

Three properties make the pending answer safe rather than merely non-blocking:

- **It is a result, not an error.** "Held for approval, id X, retry later" is
  something an agent can act on — do other work, come back. A failure is not, and an
  agent that records the call as failed is the stranded-caller problem arriving by a
  different route.
- **A grant is bound to the payload, not to the tool.** The approval is keyed by a
  hash of the arguments the human actually read, so a retry with *different*
  arguments cannot ride an approval given for different ones. The same hash is in the
  join key, beside the client, the schema digest and the sandbox id
  (`holds._register_tool_ask`): an identical retry attaches to the pending ask instead
  of raising a second card, which is what `_GROUPS` does for egress duplicates.
- **A decided ask is terminal and says so.** `denied`, `expired` and `withdrawn` must
  be unmistakably distinct from `pending`, and unmistakably final, or an agent retries
  a refusal forever.

**Retry pressure is contained by the caps, not by instructions.** The instruction to
retry travels *in the pending result*, where it cannot be forgotten mid-session and
cannot drift from the gateway that emits it — deliberately not a rule in a
`CLAUDE.md`, which would be a copy of a behaviour, read every session for something
that happens rarely, and stale the moment the gateway changed. Nothing enforces an
instruction anyway, so the containment is structural and mirrors the two caps
`control-plane/holds.py` already distinguishes. A repeated *identical* ask is O(1) —
it joins by hash, raises no card, and costs the agent its own context rather than
costing governance anything. What actually needs bounding is the other loop: an agent
opening *fresh* asks with slightly varied payloads defeats hash-joining and floods the
human, which is the attention-DoS `MAX_PENDING_PER_CLIENT` exists for on the egress
side. The tool surface needs that cap most, and its own, since the two surfaces no
longer share a pool.

The cap counts cards on screen at once, and it bounds them over time only while a
slot is freed by a human's answer or the ask window. `withdraw_tool_call` frees one at
the agent's own pace, so an ask the agent withdrew while pending keeps counting for a
short cooldown, `TOOL_WITHDRAW_COOLDOWN` in `control-plane/holds.py`. Short on
purpose: a withdrawal is mostly an agent correcting itself, and the cooldown has to
cost that case little while still bounding the loop. It rides on the per-client cap,
so an operator who turns that cap off unbounds this loop with it.

**Resumption is a tool, keyed on a resume token.** The agent needs a way back to a
pending ask, and the obvious one — retry the original call — is safe but fragile. Safe
because the gateway re-checks policy before executing, so a still-pending ask returns
pending again rather than running. Fragile because joining by payload hash requires the
agent to reproduce the arguments *byte-identically*, and a model asked to retry
commonly reformulates: a reformulated retry hashes differently and opens a **second**
ask, so the flood the caps exist to bound arrives from ordinary model behaviour rather
than from an adversary. An opaque token is copied verbatim, which is the one thing a
model will not quietly rewrite. Hash-joining stays as the backstop for an agent that
retries the original call anyway; the token is the path the pending result names.

The token is not the ask's approval id. That id is the operator's: `resolve` takes it,
and it never leaves the control plane, so nothing the agent side receives — the
pending result, a claim's answer, the gateway's outcome records and logs — can name
it, and a request forged from that side has no real id to send to `resolve`. The
token is minted beside the id, never derived from it, and only claim and withdraw
accept it. Ingest maps an outcome's token back to the id, so one id still joins the
hold, the click, the claim and the outcome in the audit trail. A call a pin answered
has no ask and no resume token, so its allow hands the gateway a call token, minted
the same way, which ingest maps to the pin's card and spends: the card's id joins the
outcomes of the calls its pin let through, and still never leaves the control plane.

**The gateway executes on resumption, not on approval.** Lazily, when the agent comes
back for the result — never at the instant the human clicks. Its client coming back counts:
one that follows the held call as an MCP task polls for it, and the poll that finds the
approval claims it, so the call runs within a poll interval while that client is connected
and never once it is gone. The model does not choose again after the approval; it changes
its mind by stopping the task, which withdraws the ask unless a poll has claimed it. What
a poll may do, and what becomes of the result, is `tool-gateway/DESIGN.md` → "A held call
as a task". Running only on resumption makes the stranded-caller property structural
rather than detected: an approved call nobody returns for simply never runs, so a side
effect cannot happen with no one to receive it — except in the small windows around a
waiting `resume_tool_call` or a poll. Either stops claiming when its client's connection
closes; a client that leaves once
a claim is on its way can still miss a result, and so can one that gives up on a
request while keeping its connection open. Eager execution is the obvious
implementation and it quietly reintroduces the exact failure that answering
immediately was chosen to remove. It also means the agent never
re-sends the payload, so the arguments that execute are necessarily the ones the human
read. The one exception is chosen per tool by the operator: a call set to run first is
made before its card, and what resumption hands over is its held result, never a
second call (see "Run then ask").

**An approval is not a standing authorization.** Deferring execution to resumption
opens a gap between the decision and the side effect, and two things close it, neither
sufficient alone. The grant gets its **own window** — a second timeout, running from
the human's answer rather than from the ask, so an approval nobody redeems expires
instead of staying live for whenever a forgotten session comes back. And the claim
**re-reads policy** before it releases anything: a server can be disabled or a rule
revoked in that gap, and none of those touch the approvals table, so without the
re-read the operator's stop button would reach the decision endpoint and not the one
surface that releases a side effect. This is why the two bounds in
`control-plane/holds.py` are separate numbers and why the claim endpoint depends on
`policy._decide_tool` at all — a claim that trusted its own row would be the
default-allow this whole path is built to avoid.

**Run then ask: the card shows a view of the result, and Allow releases it.**
For a call naming an opaque id (a message id, a DM's channel) the arguments give the
operator nothing to judge by, and only the server can resolve the id. So an `ask` rule
can be set to *run first* (`tool_rules.run_first`, in the Tools tab): the control plane
answers the call `run_first`, the gateway makes it at once, holds the result in its own
memory (`tool-gateway/held.py`), and reports a view of it, its size and the SHA-256
of its wire bytes to `/tool/asks/{token}/result`. Only that report puts the card up.
The view is the result's text, an embedded resource's text included under a line
naming its uri, since a server may return what it read there (a file, a mail body);
the card marks it partial when it is cut or the result holds anything it does not
show (an image, a binary resource, structured content, metadata), all of which Allow
releases too.
The agent gets the usual pending answer and none of the result; Allow releases the held
result the hash names, without dialling again, and a denial, an expiry, a withdrawal or
an uncollected grant discards it. What makes it safe to offer:

- **Two keys, and the server's can only turn it off.** Run first needs the operator's
  flag and the server's `readOnlyHint`, read when the call is decided, against the
  current inventory (`api_tool._runs_first`). It is never a default and never set from
  the hint. The hint guards against an operator setting the flag on a tool that
  writes; it does not guard against a server that lies about it.
- **The call has happened before anyone says yes.** A message marked read, an
  access-log entry, rate limit spent: a denial has them too. A gateway whose held map
  is full refuses before the call rather than after it. That is the price of the
  mode, which is why it is per tool and off unless set, and why the Tools tab says so
  before it sets it.
- **The operator approves what is released.** The release is checked against the hash
  the card showed, and a gateway that restarted holds nothing: the agent is told the
  call was made and nothing is released, and the approval is spent.
- **The ask exists before the call.** It is registered `preparing`, so the caps and the
  join apply and its `hold` row precedes the call; an identical call joins it and runs
  nothing. A `preparing` ask is in no listing and cannot be resolved, and it expires
  after its own bound, which outlasts the call and both control-plane answers
  (`tests/test_topology.py`).

What the store keeps of it, and for how long, is the control plane's
(`control-plane/DESIGN.md`, "Run first is a flag under `ask`"); the server-provided
preview, the other shape the task weighed, is not built.

**One id at a time, and no roster of pending work.** A lookup scoped to a single
approval is all resumption needs. Listing what is pending is a different capability and
is deliberately not offered: the gateway's agent-facing listener binds `sandbox-net`,
which every tier shares, so a roster would leak approvals the caller never raised — and
past the leak it hands the agent a read on the operator's queue, a nudge surface kept
away from it everywhere else here.

**The agent gets no read on the policy export.** Nothing dockade ships, whether a
native tool, a server or a route on the tool listener, returns the export or a cut of
it to the agent; a server the operator registers is the operator's own affair. Today,
beyond the committed seed (`policies/egress-allowlist.txt`), the agent sees policy
where it meets it: its curated tool list, the ask marking, the ruling on a call it
makes, and a host it may reach unasked, found by trying it, each try audited and an
unknown host held where the operator sees it. The export would hand every tier, all
sharing the gateway's `sandbox-net` listener, the names of denied tools, every
permanent pin's values, every registration, and every class's egress, repo and push rules,
in one read no one is asked about. Served from the tool listener, it would also cross
the line `test_the_views_that_read_the_store_are_management_only` draws, which keeps
the store's views off every enforcer bridge, and a compromised gateway would read all
of policy rather than its roster. The operator's copy is the download
(`control-plane/DESIGN.md` → "The policy export").

Resume and withdraw are the gateway's own tools, proxied from no server; the rules the
next one must meet are in `tool-gateway/DESIGN.md` → "Gateway-native tools are a
category" and the paragraph above.

**Elicitation routes to the wrong human.** Worth naming because it is the protocol's
own answer to everything above: MCP lets a server ask the *client* to prompt its user
(`elicitation/create`), which is the human-in-the-loop primitive this section otherwise
builds by hand. It is unusable for approvals here. The approving human sits at the
control-plane UI, in a different trust domain from the agent's session, so routing the
decision through the agent's own client would put it inside the boundary being governed
— where "no Claude Code settings file is a containment boundary" already applies.
Whether the client implements it is therefore not worth establishing for this purpose.
What MCP does supply is the brokering half: a curated `tools/list` is exactly the
configuration-artifact roster above (the `list_changed` notification that would
announce a change is not offered here — see "The gateway pulls").
The deferred half it supplies only as an extension, tasks, to a client that declares it on
the call; the gateway uses it there (`tool-gateway/DESIGN.md` → "A held call as a task").
For any other client there is no accepted-come-back-later, no resumption primitive and no
timeout extension (see NOTES.md), which argues *for* answering immediately rather than
against it: fail-fast asks the protocol only for what it natively has, a result now and
another tool call later.

How a tool ask's payload is shown to the person deciding — raw and authoritative,
escaped where an invisible character would let the browser reorder it, and why an opaque
identifier is left unresolved — is the page's own code, and is designed in
`control-plane-ui/DESIGN.md` → "Presenting a payload for approval".

**Two failure modes the egress proxy does not have.**
- **Executing after the caller is gone.** If a held call outlives the client's MCP
  tool timeout, a human approves, the gateway executes, and the agent has already
  recorded a failure — a message sent that nobody wanted, invisible to both sides.
  The proxy has no side effects to strand, which is why this appears for the first
  time here. **Answering an `ask` immediately removes it** (see "An `ask` answers
  immediately"): for the ask itself nothing is held open, so there is no caller to
  lose and no disconnect to cancel on; a waiting `resume_tool_call` does watch for a
  closed connection and stops before its next claim (`tool-gateway/DESIGN.md`). A blocking gateway would have to cancel on disconnect and
  keep its hold window under the client timeout, and the timers that rule that out
  are in NOTES.md (documented, not measured — see "An `ask` answers immediately").
- **The response is the channel.** The gateway governs the *request*, but what steers
  an agent is the third-party text arriving in its context — an `allow`-ed,
  read-only tool is unaudited intake of the same shape as WebSearch, and content in
  it can name tools (see "Two axes, not one" in `tool-gateway/DESIGN.md`). The audit
  must therefore record the response side, at minimum size and hash, because the
  forensic question is *what entered the agent's context*.
- **A record written after an irreversible act cannot fail closed; it can only
  buffer.** This is why the gateway's outcome stream is a file the control plane
  drains (`tool-gateway/outcomes.py`, the `tool-audit` volume) and not a POST to the
  bridge it already dials. Authorization is a round trip *before* the side effect, so
  an unreachable authority means refuse, nothing ran, and fail-closed is a complete
  answer. The outcome is written *after*, where a failed POST means the call happened
  and nothing recorded it — the hole itself. Buffering also keeps tool-result latency
  off the authority's availability, which nothing else in the data plane does, and
  adds no write surface to the crown jewel. The ingest side is the same arrangement
  the egress proxy already has, and gets exactly-once for free: the cursor lives in
  the same SQLite as the rows, so draining and advancing are one transaction. A git
  push's upstream result is the second case, and takes the same shape: a line in a file
  of the git service's own (`ingest.GIT_PUSH_STREAM`, the `git-audit` volume).
- **Only the gateway can say how a call ended, and the reason is structural.** The
  control plane's claim row is written *before* the call runs, so the authority has
  answered and gone by the time the call succeeds or fails; an approved write that
  GitHub then refuses looks, in its trail, exactly like one that landed. The split
  that follows: **outcome** (a status and a reason — cheap, and the question an
  incident actually asks) is separable from **content** (what entered the context),
  and they have different destinations. The body belongs in the gateway's own
  rotating file, on the `tool-content` volume no other container mounts, which is
  bounded and disposable; only the facts — size, hash and the dial's duration — ride
  the outcome stream into the crown-jewel store, which is neither. That is what keeps
  response bodies out of the control plane's container, out of the store, and out of
  anything that renders it, bar one bounded exception the operator opts into: a call
  run first puts a cut view of its result on its card until the ask closes (see "Run
  then ask"). The hash is over the result's bytes as the agent was sent them
  (`protocol.encode` encodes the result once and splices those same bytes into the
  reply), so it finds the body, and proves it when the record kept the body whole. The
  `resultType` that MCP revision 2026-07-28 adds is outside it
  (`tool-gateway/DESIGN.md` → "Two revisions, one path to a call").

**A server's own egress can be held while a tool call waits on it.** The call's timeout
is under the hold window, so the call whose request raises the card ends as the
gateway's `timeout` if nobody answers while it waits, unless the server gives up sooner
and reports an error of its own. A repeat while the card is up joins it and waits out
only what is left of its window. If nobody answers that either, what is left decides
how it ends. With more than one call timeout left, it ends as the gateway's `timeout`
too; with less, the server gets the proxy's 503, and the agent the server's own error.
The gateway is not in the server's egress path and cannot know which happened, so its
`timeout` says what it may mean (`execute.TIMEOUT_ADVICE`), to the agent and on the
outcome row, and nothing more connects the two:

- **The call does not outlast the hold.** A client nobody can configure gives up at
  about 60 s (NOTES.md's timer table), each waiting call pins a gateway worker, and a
  server that needs two hosts meets two holds in turn.
- **The hold does not shrink under the call.** The window is the human's time to answer.
  A shorter one for class `mcp` alone would buy a clearer error by leaving under a
  minute to prevent it.
- **The page does not link them.** It could, by class and time, from the cards and
  outcome rows it already reads. The hint would last only while the card is up, about a
  minute after the timeout, and would show an overlap, not a cause, since a server also
  makes requests with no call in flight. The row's reason says as much, and stays.
  Naming the server in a link would also need the gateway to record the address it
  dialled.

The card outlives the call. An allow-once given after the timeout, with no repeat
waiting on the card, releases a request whose caller has probably gone, so a lease or a
rule is what makes the next call work.

**Which servers may be admitted: narrow, named tools.** The three states only have
purchase when a tool is narrow and named. A tool whose payload is a **program** —
SQL, PromQL, a shell string, a generic `http_request` — collapses
allow/deny/ask into allow-everything-or-nothing: per-tool policy governs nothing,
every call is an `ask` a human must read a query to judge, and the credential is the
only real boundary left. Such a capability is admitted only when the **credential
itself** is the boundary (read-only against a replica, where `allow` is safe by
construction), or as a handful of named parameterized operations — and that is a
skill, not MCP. This sharpens the skills-versus-MCP line rather than reversing it:
skills for capabilities we can name, the gateway for third-party tool surfaces we
did not design.

**First server: GitHub — shipped as `mcp-github` in `mcp-servers.yml`, ahead of the
gateway that now fronts it.** It is the capability actually missing rather than a
demonstration — `gh` is deliberately absent, no write-capable credential lives in
the sandbox, and the git service pushes a branch but opens no PR, so a fine-grained PAT
held beside the server is what lets the agent finish a unit of work. It is also kind to the parts that are
hard, in ways the alternatives are not: payloads are human-legible (a PR body, a
branch name) rather than opaque IDs, authentication is a static token rather than an
OAuth flow the gateway would have to own, and reads/comments/merges land cleanly on
the three states. And it is unkind in the one place that argues *for* it: issue and
PR bodies are attacker-authored text read by an agent with write access to the same
repo, so the response-side channel above is confronted on server one rather than
discovered on server four — which is also where a per-tool **repo allowlist** earns
itself. Likely order after that: observability (near-all read, so it proves the
topology cheaply), then Slack (opaque channel IDs, and `ask` at its least
decaying), then Atlassian (OAuth plus ADF payloads — the renderer's stress test, not
what should drive its design). Corporate servers also raise a custody question that
GitHub-on-your-own-repos does not; one gateway instance per credential domain is
cheap to decide early and awkward late.

Two consequences of the container-per-server rule, worth stating because they are
choices and not oversights. **Hosted servers are excluded** — Sentry, Atlassian and
Linear all offer one, and none can be a container on `mcp-net`; if one is wanted
later, wrap it in a local container so "the gateway only dials siblings" survives
and the remote hop sits behind the egress proxy where it belongs. And **stdio
servers need an HTTP transport**, because a pipe does not cross a container boundary
and spawning one from the gateway would need the docker socket, which nothing here
may hold. GitHub's server has an `http` subcommand; a stdio-only server needs a shim
in its image, which is a real cost when choosing the next one.

**A server's own restriction flags are defence in depth, never the boundary.** The
GitHub server's `--read-only` was silently inert in `http` mode through v0.32.0 (fixed
in v0.33.0) — write tools stayed in `tools/list` and executed. Set them anyway; rely on
the gateway's deny state, and verify `tools/list` rather than the flag.

**The MCP gateway owns PR objects and the GitHub API write set.** The split with the
governed git service is in "Git service — the governed git path": the service owns
branch refs and commits (fetch and push); the gateway owns PR objects (create and
update). `merge_pull_request` stays denied outright — merging moves the ref
server-side where nothing watching the wire sees it, and remains the operator's step.
The file-writing tools (`push_files`,
`create_or_update_file`, `delete_file`, `create_branch`) and
`update_pull_request_branch` (which moves a branch ref through the API) are the
operator's per-tool policy, default-deny as every tool.

Three consequences, in the order they bite. `GITHUB_READ_ONLY` stays on until the
gateway fronts the server — which it now does. `mcp-servers.yml` still defaults
`GITHUB_READ_ONLY` on (`${GITHUB_MCP_READ_ONLY:-1}`), while an operator may turn it
off in `.env` with `GITHUB_MCP_READ_ONLY=0`; whether the catalogue default itself
should flip is the operator's call. With it off, the write set is offered through the
gateway, and the gateway's `deny` is the boundary for it — which is what "a server's
own restriction flags are defence in depth" has to survive (see "Status"). Per-tool
repo scoping stops being optional, putting the unmeasured `x-mcp-header` override
question (NOTES.md) on the gateway's critical path. And a dispatcher tool means one
name decides several operations, so the argument-shaped `ask` ladder is needed for
the write set rather than deferrable past it.

*Reasoned from the REST surface, not measured.* The write tools are enumerable —
`make mcp-tools SERVER=github` with `GITHUB_MCP_READ_ONLY=0` prints their schemas —
and confirming this before allowing any of them is cheap. `push_files` is the one
to look at first: it builds a commit through the Git Database API, where a ref update
*can* carry `force`, unlike a create-or-update-file tool that appends a commit and
fails on a stale blob sha.

**Telling the sandbox it exists: `--mcp-config` + `--strict-mcp-config`, from the
wrapper (`claude-sandbox/claude-wrapper.sh`).** Four channels can declare an MCP server, and the choice is not a matter
of taste — a settings block, which would have been the obvious fit for this repo's
materialize-each-boot config, **does not work at all**: `mcpServers` in a settings
file is silently ignored (measured; see NOTES.md). What remains is a project
`.mcp.json`, the per-project `local` scope, the `user` scope in
`$CLAUDE_CONFIG_DIR/.claude.json`, and the `--mcp-config` flag.

`--mcp-config` wins on three counts, and only the first is ergonomic. It takes an
inline JSON string or a file path, so the gateway entry can be a **baked,
root-owned file** the agent cannot edit — the same shape as `statusline.sh`, and one
step past materialize-each-boot, since nothing is written into the config volume to
drift in the first place. And `--strict-mcp-config` makes the wrapper's set
**exclusive for the session** — a `claude mcp add` by the agent does not join it,
where `--mcp-config` alone is merely additive (both measured).

`.mcp.json` is disqualified twice over, and the second reason is what makes strict
mode load-bearing rather than tidy. Writing one would put config into the human's
live checkout — but the sharper problem is *reading* one: the workspace is a checkout
the agent clones into, so a repo can ship an MCP server with itself, and in `-p` mode
that server starts with no approval gate at all (measured — see NOTES.md). What
arrives is not capability, since a repo-supplied server inherits the same nothing
every agent-added server does; what arrives is **steering** — tool names,
descriptions and outputs entering the agent's context from an untrusted repository,
the same channel as the response-side risk above. Strict mode makes a `.mcp.json`
in the workspace inert, which is the honest fix; the trust prompt is not.

That exclusivity is **mistake-prevention, not containment**, and the distinction is
the same one this design draws everywhere: the agent could relaunch `claude` without
the flags. What makes that harmless is not the flag but the capability argument
above — a server it adds has nothing behind it. The flag's real value is that the
sandbox's tool surface is *reviewable in the repo* rather than accumulated in a
volume.

**Reaching the gateway takes three grants, not one, and two of them are invisible when
missing.** The flags above are only the third. The sandbox needs a firewall `/32` to the
gateway's agent leg — siblings are unreachable by default, per service and never as a
subnet allow — and it needs the gateway **exempted from the proxy environment**. That
second one is the trap: an MCP client that honours `HTTPS_PROXY` sends its requests to
the egress proxy, whose relay guard hard-blocks private ranges, so the agent gets
`egress denied by policy` for its own tool gateway. The error names the wrong component
and describes a refusal governance never made. Both failures look like a gateway that is
down, which is why `tests/test_sandbox_wiring.py` holds all three together — no single
file can see more than one of them.

**The flags belong in a root-owned wrapper on `PATH`, not in the `.bashrc.tier`
alias.** An alias is only expanded by an interactive shell, so `claude -p` from a
script or a hook would silently run without them — and `-p` is precisely where a
workspace `.mcp.json` was measured starting a server unprompted. The wrapper also
keeps `claude-yolo` correct for free, since that alias resolves through it.

Whether the entry is passed at all belongs to the **launcher's mode decision**,
alongside governed-versus-standalone — not a runtime probe, because "running is not
ready" (see Startup ordering) and a dead entry costs a startup error and misleads
the agent about its own capability. The two flags are separable, and that decides
the gateway-absent case cleanly: pass `--strict-mcp-config` **unconditionally** and
add `--mcp-config` only when the gateway is up. Strict with nothing supplied yields
zero MCP servers (measured), so "no gateway" means a provably empty tool surface
rather than whatever the config volume happens to have accumulated. The baked
`CLAUDE.md` must also say that a gateway tool call can come back as a pending id or a
background task, and that either may wait on a human, or an `ask` is indistinguishable
from a failure.

**agy has none of those flags, so its tier takes the weaker channel.** agy reads MCP
servers from `~/.gemini/config/mcp_config.json` and from a workspace's
`<workspace>/.agents/mcp_config.json`, takes no flag naming a file, and has no strict mode. So
`antigravity-sandbox/tier-setup.sh` writes the gateway entry into the user-owned file
on each boot, per container and never in the config volume, since it carries the
boot's sandbox id. The agent can edit it, and a workspace's file adds servers beside
it: steering, not capability, for the reason above. Its tool surface is reviewable in
the repo only as far as the image's file goes.

### Git service — the governed git path

Decided on 2026-12-20; fetch and push's phase 1 are built, phase 2 is not (see
"Status"). The service owns branch refs and commits — fetch and push — while the MCP
gateway owns PR
objects (create and update). `merge_pull_request` stays denied, and merging stays the
operator's step.

**Why a new enforcer, and not the egress proxy.** The proxy tunnels TLS and sees a
host, so the most it can decide is "github.com", which is all of GitHub. A repo is in
the URL path, inside the tunnel. So the git service terminates git's smart HTTP
itself, on `sandbox-net`, and asks per repo. None of its own code parses git's wire
protocol: a fetch passes through as bytes, and stock git receives a push
(`proxies/git/DESIGN.md` has its routes, refusal shapes, caps and push half).

**Two bridges and a class.** It asks the control plane on `git-authorize-net`, a
bridge of its own, for the reason every enforcer has one: no two enforcers share a
bridge. It fetches through the egress proxy, never with an `egress-net` leg of its
own, over `git-egress-net`, so the proxy still sees, decides and audits every upstream
connection, and the ingress network makes the git service a client class of its own,
`git`. Its `sandbox-net` address is below the pool and in no class, and it never dials
the proxy there. So two decisions stand between a sandbox and a fetched repo: the
repo, per class `sandbox`, on the control plane's repo surface, and `github.com`, per
class `git`, on the egress surface. The second comes from an ordinary egress hold the
first time, or a rule the operator writes ahead: repo rules have no seed, and the host
seed fills only an empty store, so writing it any other way would be policy nobody
approved.

**A held fetch is bounded by the hold, not by git.** git sets no timeout of its own on
a slow `info/refs` (`NOTES.md` has the measurement), so a held advertisement waits for
the control plane's `CONTROL_HOLD_TIMEOUT`, which the service's `GIT_CONTROL_TIMEOUT`
outlasts, as its upstream timeout outlasts the proxy's `EGRESS_CONTROL_TIMEOUT`
(`tests/test_topology.py` holds both orders). On a fresh store the first fetch can
wait on two holds in turn, the repo card and then the class `git` egress card, which is
past the agent's default shell timeout, where Claude Code's main conversation moves the
command to the background and git waits on; and an egress card answered allow-once releases
one connection, so each later request of the fetch raises another. Hence the README's
advice to write the class `git` rule for github.com ahead.

**How a sandbox is pointed at it.** By an `insteadOf` rewrite of each github.com
form (`https://github.com/`, `git@github.com:`, `ssh://git@github.com/`) to the
service's address, written into `/etc/gitconfig` at boot by `init-firewall.sh`, in
the same governed-only branch as the service's firewall grant, from the address the
launcher discovered (decided at approval: baked into the image it would break
standalone and service-less fetches and ignore the launcher's overrides). The
service's name and address join `NO_PROXY`, or git's libcurl would ask the proxy,
which refuses a private address. A push follows the same rewrite, with no
`pushInsteadOf`. Tier 2 gets none:
it has no route to the service. The rewrite is mistake-prevention, not a boundary:
`GitHub.com`, `git -c`, `GIT_CONFIG_NOSYSTEM` or a repo's own config steps around it
and leaves the fetch to the egress proxy's rules for the agent's class, where no
GitHub host is allowed, so it is held and fails closed (except in `antigravity-sandbox`,
where `--no-proxy github.com` causes a rewrite-skipped or service-less fetch to fail
locally at DNS/iptables unless overridden, still failing closed). Two consequences follow for
every governed sandbox. A fetch into `/workspace` moves the
host checkout's `refs/remotes` at once. And Claude Code's own fetch of the default
branch when it creates a worktree now reaches the service: on a repo not yet allowed
it gives up after its few seconds for the cached ref, leaving a repo card nobody asked
for, and on an allowed one it moves the host's `refs/remotes` too. The operator's remedy is a repo rule for their own repos, written
ahead.

**Why split ownership.** The commit is the record: review-before-push,
`Registry task N.` in the body, multi-commit branches, amends after review, and
patch-id after merge. The GitHub API route makes one rebuilt commit per call from
file contents, with an `ask` call's arguments capped at `TOOL_ARGS_MAX` in
`control-plane/holds.py`, losing commit identity, the commit series and amends.

**Two roads may exist.** The GitHub file-writing tools (`push_files`,
`create_or_update_file`, `delete_file`, `create_branch`) and
`update_pull_request_branch` (which moves a branch ref through the API) are the
operator's per-tool policy, default-deny as every tool. The push/pull path through
the git service is the paved road, and nothing here forbids the other road: each road
is default-deny, audited, and opened by the operator's rule, card or task approval.
The cost is explicit: `--force-with-lease` stops only a race, so a forced push to a
task branch (amend after review) overwrites any commit the API wrote there — shown as
force in phase 1, and not shown in phase 2.

**Push invariants.** These bind every push slice:

- *Receive, then push upstream.* The service keeps a bare mirror updated through the
  egress proxy, receives the push with `receive-pack`, `transfer.fsckObjects` and size
  limits, decides with every object present, and on allow pushes upstream with
  `--force-with-lease=<ref>:<old>`, so what was checked is what lands. A
  pass-through's thin pack cannot show commit subjects or a diffstat.
- *Hard refusals, whatever any claim says:* `main`, the default branch, tags, and ref
  deletion. Force-push to a task branch is allowed (amend after review).
- *Credential custody:* the write credential lives in the git service alone, never in
  the sandbox.
- *No widening:* a fetch rule or lease never grants a push, nor a push rule a fetch.

**Phase 1.** Every push but one a push rule covers holds on a blocking card showing the
branch, old → new SHA, force or fast-forward, commit count, subjects and diffstat. The
wait is bounded by the hold timeout, not by git, which sets none (`NOTES.md`, "How git
reads the git service's refusals"). An allow given after the agent's git has gone
still pushes, the operator's choice: the answer is not spent for nothing, and the lease
still refuses a branch that moved. Its cost is that a commit amended meanwhile can land
with nobody waiting for it. The hook's answer reaches git as `remote:` lines, and every
decision and upstream result is audited. The card, its refusals and the result's record
are the control plane's (`control-plane/DESIGN.md`, "The push surface").

**A push rule takes the operator's check off one kind of push:** the operator names a
repo and a client class, and a push of that class that creates a new `task-*` branch
there lands with no card, audited under the rule. Their next check is the PR's creation,
or the merge once the gateway's rule for creating PRs is open. A reviewed commit is
normally pushed once, to a new branch, so this is expected to be most pushes, which was
not measured. An update still holds, so a commit the operator has looked at is never
replaced unseen. What it rests on, and what it costs:

- *"New" rests on GitHub, not on the mirror.* The hook reads the branch from GitHub before
  it asks, and the push upstream carries a lease on no such branch, so a stale mirror can
  fail a push and never overwrite one (`proxies/git/DESIGN.md`, "The push half").
- *CI credentials are the condition.* Agent-written code reaches GitHub unseen, and runs
  in the repo's workflows once a PR opens, or at the push where a workflow runs on one.
  That code can read any credential a workflow holds while it runs. So before a rule is
  written each of those must be read-only, and the owner's write token must lack GitHub's
  Workflows permission, or a pushed branch could choose what a workflow runs and with
  which secrets. dockade cannot check either: both are the operator's, per repo.
- *In a public repo it publishes.* A sandbox of the class can put anything it can read in a
  new task branch, with no question asked, and the credential conditions do nothing about
  that. It is the operator's to weigh when writing the rule.
- *It is bounded by class, not by session or count.* Any sandbox of the class may create
  any number of task branches there, and one deleted on GitHub, after a merge say, counts
  as new again.

**Phase 2 (owned here).** Task 119 keeps the general progressive auto-approval
mechanism and its never-auto list. A push rule is a first, narrower case, written by the
operator and learning nothing; this is the next. A push to a
`task-<id>-<slug>` branch by the live claim that named it, on an open task, passes
with no card ("create, then own": a claim's first push creates the branch, and only
while that claim is live may it update it), audited as an auto-approval. Any other
push, or one the registry cannot answer, gets the phase-1 card unless a push rule covers
it. This makes the task
registry an input to policy: its link must keep the registry off `sandbox-net` and
the control networks, and the registry must enforce the prefix wherever a claim names its branch
(`claims.check_branch`: `claim_work` and `update`) for covered repos only, since the
registry serves other repos too. What it adds to a push rule is the update of a branch by
the session that owns it, and it is weighed again once the rule has seen use. PR creation
stays under its own gateway rule (which the operator may pin on `{owner, repo}`); the
operator's gate moves from push to merge only once that rule is open.

### Task registry — an MCP server with an operator side

The work list agent sessions and the operator share. Who writes what, and why, is in
`task-registry/DESIGN.md`; here is what spans components: where it sits, and who can
reach each of its two surfaces.

**Behind the gateway, so an agent's write is a governed tool call.** Agents reach it
only as `mcp__gateway__tasks__…`: the operator registers server `tasks` in the Tools tab,
with the descriptor's template `Bearer {secret}`, and each tool is denied until a rule
allows it. The gateway's audit row records an agent's write; the operator's writes
have no gateway in front of them, so the registry records those itself, in its history.
Each claim move is a tool of its own, `claim_plan` and `claim_work`, so a rule can gate
starting work apart from starting a plan, and either may be `ask`: the gateway records
a reply's status, never the token it carries. The tools that carry a claim's token
(`update`, `submit_plan`, `submit_work`, `send_back`, `release`, and `edit_proposal`,
which a holder calls with it) stay at allow: an `ask` card shows a call's arguments
and the store keeps them, while an allow row records none (`control-plane/api_tool.py`).
None of the registry's tools should run first either: its card would show the reply,
a claim's token included.
So the operator's check on a plan is the approval, the operator's `approve` on a
`refined` task, which also answers the plan's decisions, never an `ask` on
`submit_plan`; no agent tool carries an answer.

**Two surfaces, two networks, one process.** The agent listener is on `mcp-net`, where
every MCP server can dial it, so it answers only the secret the gateway holds for
`tasks`; `make tasks-up` writes that file, the one secret nobody issues, and the
registry is given it alone. The operator listener takes no token, so its network is
the permission: `tasks-operator-net`. Each binds its own leg's address alone, and
`task-registry/serve.py` refuses to start otherwise, since an operator listener on
`mcp-net` would hand every server the operator's writes. The bind alone does not
choose the leg a packet arrives on: Linux takes a packet for any of its addresses on
any interface, so each listener also refuses a peer outside its own network, and no
neighbour can route or forge such a packet, since every service drops every capability
(`EveryServiceDropsEveryCapabilityTests`, which holds the gateway's agent listener and
the control plane's management listener to the same). Nor does the registry forward
between its legs, so it carries no neighbour across to the other network's members. One process because both serve
one SQLite store.

**Declared in `docker-compose.yml`, behind a profile, and nothing outside it depends on
it.** Not
in `mcp-servers.yml`, whose servers sit on `mcp-net` alone: a second leg is topology.
`make up` starts none of it; `make tasks-up` starts it with its page. A registry that
stops keeps the tools the gateway has already listed, since a restart
must not look like a withdrawal (`tool-gateway/surface.py`), and each call fails as
unreachable; disabling `tasks` in the Tools tab is what withdraws them. That memory is
the gateway process's own: a gateway that starts while the registry is down lists none
of its tools until it next dials it and is answered (on a roster change, or the slow
tick in `tool-gateway/app.py`), and a tool with no allow or ask rule is never listed.

**It parses agent text, so it joins no network the agent or the control plane is
on.** Never `sandbox-net` or a control network, and no egress leg; from `mcp-net` it
reaches the servers, as any server does, but not the outside: the egress proxy refuses
its address whatever policy says.

**Its page is a UI of its own, with no leg on `control-net`.** The operator reads and
moves the work list in `tasks-ui`, a container beside the registry in its profile,
and not in the approval UI, for three reasons that hold together:
- Nothing that reads the registry is a step from the management API. The page's relay
  takes in what agents wrote, through a registry they reach by the gateway; in the
  approval UI it sat in a process on `control-net`, kept from it by its bind, its peer
  check and every service's dropped capabilities, and the relay's own HTTP client was
  still exposed to what the registry answered. Here a compromised registry has
  `mcp-net` and `tasks-operator-net`, a compromised page `tasks-operator-net` and
  `tasks-ui-net`, and neither a control path.
- Another origin in the browser. The page that renders the most agent prose is on
  another loopback port, so a slip in its rendering runs where the approval UI's
  cross-origin guard refuses every state change (`Sec-Fetch-Site` other than
  `same-origin`, or another port's `Origin`; `ui-common/guards.py`): it cannot press
  an approval button. The approval card shows agent-chosen arguments too, so this
  narrows that exposure rather than ending it.
- The two lifecycles match. The page runs exactly when the registry does, so the
  approval UI keeps no "not running" state for a service `make up` never starts.

The approval page links to it, an address and nothing else (`CONTROL_UI_TASKS_LINK`).
`tasks-ui` binds its `tasks-ui-net` address alone and answers that network's peers
only, as the registry's listeners do theirs, so a registry compromised through a body
or a note does not find its relay. In the other direction the relay is the operator
listener's one client, so its table of registry routes (`tasks-ui/app.py`), the page's
reads and its writes, is the whole of what a browser on the loopback port can do
there. Its own design, the page's not-running state, how it spells agent prose and
what it makes of a write whose answer was lost, is `tasks-ui/DESIGN.md`.

## Startup ordering — "running" is not "ready"

Every infrastructure service declares a `healthcheck`, and each launcher gates on it via
`sc_wait_healthy` in `sandbox-lib.sh`. This is an **audit-integrity** measure
before it is an ergonomic one.

The egress proxy fails closed when the control plane is unreachable (`addon.py`
`_authorize`). That is the right behaviour, but it means a proxy that accepts
traffic *before* the backend serves `/authorize` does not stall the agent's first
requests — it **denies them and writes those denials to the audit log**, where
they are indistinguishable from policy decisions. The audit log is the artifact
this whole design exists to keep trustworthy, so boot ordering must not be able to
forge entries in it. Two gates close the window: `depends_on: condition:
service_healthy` (proxy and UI both wait for the backend), and each governed launcher
waiting on the proxy's own health before starting a sandbox.

The probes are deliberately shallow — a TCP connect for the proxy, a static
`/healthz` for the Python services. In particular the proxy is **not** probed
by making a real CONNECT through itself: that would exercise the policy path end
to end, but it would also write an audit record every interval, and a periodic
synthetic `deny` is exactly the signal a human reviewing the log is watching for.
A probe must not pollute the evidence it is protecting.

Tier 2's gate is about capability rather than audit: `llama-server` binds its port
immediately but returns 503 until the model is loaded and offloaded (minutes for a
large GGUF — `opencode-sandbox/NOTES.md` has the measured load times), and inference is
that tier's only capability, so `run-opencode-sandbox.sh` waits rather than letting
opencode's first turn fail. `sc_wait_healthy` treats `unhealthy` as retryable, since a load that
outruns its `start_period` passes through that state on the way up; only the
timeout is fatal. A container that declares no healthcheck is not gated at all —
absence of a probe is not evidence of a problem.

## Resource limits — blast radius, not boundary

Every sandbox tier is capped by its launcher — memory, CPUs and pids, with tier 2's
memory lower — and memory and CPUs are overridable per launch via `SANDBOX_MEMORY` /
`SANDBOX_CPUS`; the defaults sit at the top of each `run-*-sandbox.sh`. The infra
services are capped per service (`mem_limit` in `docker-compose.yml` and
`mcp-servers.yml`). Everywhere, swap is disabled by setting the swap ceiling equal to
the memory ceiling (`--memory-swap` / `memswap_limit`, which `tests/test_topology.py`
holds equal for every capped service): Docker otherwise defaults swap to 2x memory, so
a bare cap really means that much RAM plus as much again in swap — on a host with less
than twice the cap, a ceiling above what exists is no ceiling at all. These are
**not** a containment boundary and nothing about the threat model rests on them — the
boundary is capability (network segmentation, dropped caps, non-root, no control-plane
route).

The sandbox numbers are sized for the **workload, not the agent**: a measured Claude
session peaked well under the cap (figures in `NOTES.md`), so the agent process is
never what needs the headroom — `tsc`, `jest`, `cargo` or a language server on a
large tree is. Hence a modest default plus a per-workspace
override, rather than carrying the worst case for every launch. Tier 2 is lower
still on the merits: opencode is a thin client (inference lives in the `llm`
service) and the tier has no egress, so `npm install` / `pip install` cannot fetch
— its workload cannot grow the way tier 1's can.

What they buy is blast radius. The host OOM killer scores by footprint and kills
across the whole host, so an unbounded egress proxy under a connection flood could
get the **control plane** killed instead of itself. Per-container caps turn "the
kernel picks a victim" into "the container that misbehaved is the one contained."
The agent cannot exhaust host RAM directly, but it can drive proxy and tool-gateway
memory through connection volume, and tool-gateway memory through the tool calls whose
replies it chooses: those are the residual paths.

Every direction of failure here is fail-safe: lose the control plane and the addon
denies; lose the proxy and `sandbox-net` (internal) leaves no egress at all. The
infra caps are therefore sized to *never fire* in normal operation, because an
OOM-killed control plane writes denials to the audit log — the same pollution the
readiness gating exists to prevent. The `llm-*` services carry no cap at all, by
choice, for reasons that are the inference service's own (see "The service is
deliberately uncapped" in `opencode-sandbox/DESIGN.md`).

That promise has two exceptions: the tool gateway's cap and a catalogue MCP server's.
The gateway's is the first exception to never firing, and the one infra cap not fixed
in compose: `GATEWAY_MEM_LIMIT` sets both its keys, default `1280m`. Its servers'
replies, not dockade, decide what it holds, and a reply under the size cap can cost
many times its size depending on its shape. The default is sized for one tool call's
reply at the default size cap in the costliest shape found (figures in `NOTES.md`, "What
one tool reply costs the tool gateway in memory, by shape"), which holds only while text
made from a reply is bounded as it is built, not cut afterwards. A server's tool listing
costs more for its size and has a smaller size cap (`LISTING_MAX` in
`tool-gateway/discovery.py`), sized so that one server's listing fits in what the
costliest call leaves free. What parsed requests hold together is bounded too, by their
size cap and the number of worker threads (`BODY_MAX` in `tool-gateway/app.py`); how many
connections are open is not. So the cap can still fire when very many connections each
hold a request, when several large replies, or several servers' costliest listings, are
held at once (registry task 801) or when the operator lowers it in `.env`, and when it
fires during a call, the call may have run and its outcome row is lost.

A catalogue MCP server's cap is the second exception to never firing: an upstream can
serve a response larger than the gateway will pass, so a fixed server cap may fire on
an oversized reply (for `mcp-github`, measured in `NOTES.md`, "What mcp-github costs
in memory, by response shape"). That OOM is accepted rather than chasing an unbounded
upstream ceiling: the gateway would refuse the reply anyway, and under
`unless-stopped` the container restarts once per offending call.

## Local inference — an ungoverned LLM tool

The inference service (the `llm-*` profiles in `docker-compose.yml`) and tier 2, the
local-model sandbox that is its only consumer, are designed in
`opencode-sandbox/DESIGN.md`, with the evidence in `opencode-sandbox/NOTES.md`: why the
service is ungoverned, the accelerator profiles, the tuning, what the model is for, and
how the tier is built. What stays here is where tier 2 meets the rest of the system:
why tier 1 cannot reach the service, and the firewall every tier runs.

### Why tier-1 Claude cannot reach it — deliberately

Sibling containers on sandbox-net are not reachable from the tier-1 sandbox: they
hit the default `REJECT` in `init-firewall.sh`. Confirmed from inside a running
sandbox — the name `llm` resolves via the embedded resolver, then the connection is
rejected in ~1 ms.

That gap is intentional. Default-deny means a capability is granted when it has a
consumer, not when it becomes technically possible, and the case for tier-1 Claude
using a 9B local model is weak: it is strictly less capable at everything the
agent already does well. The arguments that survive scrutiny are narrow —
**embeddings** (where the quality gap to a frontier model is small and the
capability is genuinely absent today), use as a **test fixture** for the repo's own
LLM-shaped development, and **bulk triage** where delegating keeps content out of
the agent's context *and* out of the network. None is currently pressing.

The mechanism to close it now exists — the LOCAL-mode `/32` allow described below —
so granting it later is a launcher change, not a design change. It stays ungranted
until a consumer justifies it.

### Tier 2, and what it shares with tier 1

The concrete motivation for the wiring above is not a tier-1 cloud agent but a
**second agent tier driven by the local model**, which is a genuinely different
containment posture. One row per launcher, built or planned:

| Launcher | Tier | Brain | Egress | Credentials | Governed by |
| --- | --- | --- | --- | --- | --- |
| `run-claude-sandbox.sh` | 1 | Claude (Anthropic API) | proxy → allowlist; Anthropic's lifeline unheld | Anthropic session login, in `claude-sandbox-config` | egress proxy + control plane |
| `run-codex-sandbox.sh` (planned) | 1 | Codex (OpenAI) | proxy → allowlist; its model host held on first use | OpenAI session login, in a config volume of its own | egress proxy + control plane |
| `run-antigravity-sandbox.sh` | 1 | Antigravity, `agy` (Google) | proxy → allowlist; its model host held on first use | Google session login, in `antigravity-sandbox-config` | egress proxy + control plane |
| `run-opencode-sandbox.sh` | 2 | local LLM | **none** | **none** | nothing to govern — no egress exists |

Every tier-1 row is a cloud agent, and what a new one needs is already decided: its
vendor's session login and never an API key ("Capability inventory (v1)"), the shared
agent class with the standing grants that come with it ("Policy is scoped to a
client class"), and its own table of server-side tools ("Server-side execution:
accepted governance blind spots"). Where its registry agent id comes from is in
`task-registry/DESIGN.md` → "Who an agent is".

Tier 2 holds **no credentials at all** — the credential invariant's "only what it
must" reduces to nothing. Built as `opencode-sandbox/` + `run-opencode-sandbox.sh`;
launch with `make opencode`.

How it is built, and what verified it, is in `opencode-sandbox/DESIGN.md` → "Built —
the tier-2 local-model sandbox". What it shares with tier 1:

**One boundary implementation, two grants.** The extraction into `sandbox-common/`
(`init-firewall.sh`, `entrypoint.sh`, `boundary-check.sh`) plus `sandbox-lib.sh` for
launcher plumbing means every tier runs *byte-identical* enforcement; each image
supplies only a `tier-setup.sh` hook for its own declarative config. A firewall fix
lands in every tier at once, and no tier can drift into a weaker posture
unnoticed. `init-firewall.sh` has a **third mode** alongside GOVERNED and STANDALONE:

| Mode | Selected by | Permits |
| --- | --- | --- |
| GOVERNED | `EGRESS_PROXY_IP` set | loopback, embedded DNS, established, `/32` → egress proxy, `/32` → tool gateway (tier 1, when found) |
| LOCAL | `SANDBOX_MODE=local` | loopback, embedded DNS, established, `/32` → `llm:8080` |
| STANDALONE | neither | direct `ipset` IP-allowlist (proxy-less fallback, Claude's tier only; the allowlist's permanent hosts are Anthropic's) |

LOCAL **fails closed**: if `SANDBOX_MODE=local` and `LLM_IP` is unset or not an
IPv4 address, the firewall aborts rather than booting an agent whose one intended
destination is unreachable. The egress-proxy allow is explicitly gated off in this
mode, so the proxy is not merely unused but unreachable.

The agent instructions are shared where true for both: one source, rendered per tier
(`sandbox-common/instructions/render.py`).

**Open — the unattended worker tier, deliberately undesigned:**

- **Is the scheduled worker tier 2 in a different mode, or a tier 3?** What is
  built is the *interactive* local-model sandbox. An unattended scheduled worker
  differs in the way that matters most: with no human present, every hold degrades
  to a deny, so a worker can only ever do what is already pre-approved and can
  never escalate. That is a different policy posture, not a different
  configuration — which argues for a separate tier even though the image would be
  near-identical.
- **Should tier 2 ever get governed egress?** Today it has none, which is what
  makes its boundary evidence so clean. Granting it would make tier 2 a second
  egress-proxy client — which is now a solved shape rather than an open question:
  give its network a class in `policy.CLIENT_CLASSES` and its rules are its own
  (see "Policy is scoped to a client class"). Still not needed until a worker task
  needs to fetch something.
- **Where does worker output go, and is it audited?** An unattended job's output
  *is* its consequential action, but with no egress there is nothing at the
  network choke point to log. "Everything consequential is audited" currently has
  no answer for an agent whose only output is a file.
- **Unattended blast radius.** Wall-clock, iteration and token budgets are
  required, not optional — see the 7.4-minute greeting in
  `opencode-sandbox/DESIGN.md` → "Tuning decisions".
- **No concrete first task yet.** The worker tier should not be designed further
  in the abstract.

## Testing and CI

**The unit suite is dependency-free on purpose** (`tests/`, run by `make test`).
`fastapi` / `pydantic` / `mitmproxy` are stubbed in `tests/_loader.py` and SQLite runs
on a throwaway temp file, so `python -m unittest` needs no pip installs and no running
services — which is what lets the same gate run on a dev machine, in CI, and inside the
sandbox image that bakes the linters. `make test` reports the current count; it is
deliberately not restated here, because a number in prose only ever rots.

What it covers is the **security-load-bearing decision logic** on both sides of
`/authorize` — the proxy's guards and hooks, the control plane's decide, hold and
resolve path — and per-function detail belongs in the test names, which read as
sentences for exactly that reason: `tests/` is the inventory, not this file.

Two things are worth stating because the code shape depends on them. The **hold-cap
reservation was extracted** out of the `authorize` handler into `_reserve_hold` /
`_release_hold` (behaviour-preserving) purely so the cap logic could be asserted without
the FastAPI machinery. And these are properties `boundary-check.sh` structurally cannot
reach: it observes reachability from the sandbox's vantage point, so a full hold
cap's rejection shows there only as the proxy's not-decided `503`, and its concurrency
behaviour not at all.

**The CI gate runs the same `make` targets rather than reimplementing them**
(`.github/workflows/check.yml`), so there is one definition of "does this repo pass" and
a CI failure reproduces locally with `make check-strict` on the same Python minor (the
divergence bullet below). Two parallel jobs — lint + consistency + tests (about a minute)
and the build verification of every image — so a shellcheck typo is not queued behind an
image build. A third, beside them, runs the approval and tasks pages' browser tests
(`make ui-test`), some of them on the real control plane and UI server, which `check`
leaves out so that it stays browser-free and installs nothing
(`control-plane-ui/DESIGN.md`). A fourth runs the egress addon's tests on the proxy's
Python, a second interpreter and so a job of its own; its failure reproduces with
`make test-egress-addon` on that minor.

**The build job then runs `make check-boundary`, which is the only automated evidence
that containment still holds.** Everything else in the gate reads the boundary rather
than crossing it: shellcheck reads `init-firewall.sh` as text, `tests/test_topology.py`
reads the compose files as text. Between them they assert what the boundary is
*declared* to be, which leaves a firewall regression invisible to every other check here
— the strongest containment evidence the repo has was a manual `make boundary`. So the
job stands the stack up and runs `boundary-check.sh` inside a real Claude sandbox, from
the agent's own security context. It rides on the build job because that job has already
compiled the images; a job of its own shares no layer cache and would rebuild every image
to run a two-minute check. What CI cannot cover stays manual and is named in the
workflow: tier 2 needs a GPU, standalone mode needs a host with no compose infra.

**Strict mode is the part that makes the gate mean anything.** Every stage degrades to a
SKIP when its tool is absent, which is right on a dev machine (running the checks you
*can* run beats running none) and a trap in CI: a runner without hadolint prints `SKIP
hadolint` and passes green, verifying less than the badge claims with nothing anywhere
saying so — the same "silently checks nothing" failure the `LAUNCHERS` glob guard fails
closed against. `DOCKADE_REQUIRE_TOOLS=1` turns every such skip into a failure. It lives
in the **Makefile, not the workflow YAML**, because the Makefile already owns
what-must-be-true and a requirement encoded only in CI is invisible to whoever runs the
checks by hand.

**The linters are pinned; base images and runner-image tools still float.**
`hadolint`, `ruff`, `yamllint` and `gitleaks` are pinned in `claude-sandbox/Dockerfile` and read
from there by CI, so a bump is a reviewed diff rather than drift — and nothing
announces a new release automatically, the weekly run included; bumps come from
periodic version surveys. `ruff.toml` still pins the rule *selection* as well, since
a bump brings rules newly added to the selected families. Service and sandbox base
images float by tag (the egress proxy's base is digest-pinned), and `shellcheck` and
`node` come from the runner image. For what still floats, the accepted cost is that a
green commit can go red with no code change, so a weekly schedule surfaces it on its
own rather than ambushing the next pull request, and every tool's version is printed
so a verdict traces to what produced it. Three consequences that are load-bearing
rather than incidental:

- **These pins are *derived* from `claude-sandbox/Dockerfile`'s `ARG`s**, not restated
  (for hadolint and gitleaks, the checksum too), and CI fails loudly rather than
  falling back to `latest` or unpinned pipx installs, or to an unverified binary.
  `antigravity-sandbox/Dockerfile` copies those `ARG`s, held equal by
  `tests/test_topology.py`'s `SandboxToolchainPinsAgreeTests`, so CI and the tier-1
  images cannot drift apart and a deliberate bump moves all three together. CI has
  gitleaks only to run the commit hook's tests; it does not scan this repo.
  `.hadolint.yaml` leaves `DL3013` enabled so a future unpinned pip or pipx install
  fails the gate.
- **The pipx linters install into a private `PIPX_HOME` under `RUNNER_TEMP`.** The
  runner image ships its own pipx tools in a shared, root-owned `/opt/pipx`, where a
  plain install silently no-ops (leaving the image's version) and `--force` fails
  outright. Ours cannot collide with either.
- **A divergence is harmful when it produces surprise *after* a push** — not "CI should
  be stricter". Unpinned `hadolint` and `ruff` were harmful because CI was the newer,
  stricter side (CI fetched every run while a sandbox kept what it was built with), so
  a failure could appear only post-push. `shellcheck` is the reverse (the local gate is
  newer, so it catches first) and needs no pin. The interpreter is pinned for the same
  reason: the service images and CI's `checks` job run one Python minor, the images'
  base tag and that job's `PYTHON_VERSION`, moved together and held equal by
  `tests/test_python_pin.py`, so CI tests on the services' Python. That job restates the
  minor rather than deriving it from a Dockerfile as it does the linters' versions: a
  restated value with its guard in `make test` fails before the push, while a derived
  one is first read in CI. The browser job, which runs two of the services, does derive
  it, from `control-plane/Dockerfile`: a second restated copy would be one more to move,
  and what a broken derivation costs is accepted, a job that fails loudly but only after
  the push. The egress proxy is outside that rule: its Python is the one
  mitmproxy's image ships, moved by the digest pin, so it may differ from
  `PYTHON_VERSION`, and holding the two equal would let mitmproxy's releases choose the
  services' Python. `proxies/egress/Dockerfile` records the minor, the image build fails
  when the record is wrong, and the `egress-addon` job runs the addon's tests on it. That
  job does derive its minor: the build already checks the value, a copy would be a third
  to keep equal, and `tests/test_egress_python_pin.py` holds the shape of the derivation
  before the push. The sandbox's Debian `python3` is the divergence left: a test that
  depends on the minor can pass there and fail on CI, in any of the three jobs. It is accepted
  because matching them costs further interpreters in the sandbox image.

The services' Python dependencies follow the same reviewed-bump posture as the
linters, and go further by locking transitives: each FastAPI service's
`requirements.txt` is locked to its full resolved closure, installed with `--no-deps`
and `pip check` so an incomplete lock fails the build, and held together by
`tests/test_service_pins.py`. Their behaviour is the services' behaviour, so a change
to any of them is a reviewed diff rather than whatever a rebuild resolves.

**The build job earns its minutes.** Its first run found a bug unobservable locally:
`run-opencode-sandbox.sh` was `100644` in the git index while `755` on disk, so it
worked on the machine that wrote it and *any fresh clone* got exit 126. `core.fileMode=false`
— which git sets automatically on a filesystem whose exec bit it cannot trust, i.e. the
bind mount this repo is worked on through — is why nothing flagged it. `make consistency`
now asserts every launcher is `100755` **in the index**; the full reasoning is in that
guard's comment in the `Makefile`, next to the code it constrains.

**No Docker layer cache, and that is settled rather than deferred.** Caching on hosted
runners needs `--cache-to/--cache-from type=gha` on the build, which `docker compose
build` does not accept — so it would mean diverging CI from `make verify-build`, the
property that makes CI reproducible locally. The measured cold build came in far below
the 5–15 minutes that would have justified the divergence, so it buys nothing (that
figure and the image sizes from the same run are in `NOTES.md`). Worth knowing that
**tier 2 is smaller only by the browser Claude's tier-1 image carries** — without it
both came out at about 1.2 GB, despite tier 2 being the thinner *tier*: "thin client"
describes where inference runs and what capability it holds, not the toolchain both
tiers inherit from `sandbox-common`.

*Each of the incidents above is recorded blow-by-blow in the commit that fixed it, which
is the copy that is dated and cannot drift. What is kept here is the resulting invariant.*

## Status

| Step | What | State |
|------|------|-------|
| — | sandbox image + launcher, Claude's tier 1 and tier 2 | **done** |
| — | tier-1 Codex sandbox — `run-codex-sandbox.sh` | planned |
| — | tier-1 Antigravity sandbox — `run-antigravity-sandbox.sh` | **done** |
| — | operator customization from `~/.config/dockade/<tier>/` — instructions appended at boot, the banner's `Custom:` line | **done** |
| — | operator customization — the operator's own image layer | **done** |
| — | operator customization — user settings merged over the baked ones | **done** |
| 0 | egress proxy, compose infra | **done** |
| 1 | proxy is the sole egress (`sandbox-net` internal) | **done** |
| 2a | control plane: policy store + audit | **done** |
| 2b-1 | hold-for-approval, blocking with default-deny | **done** |
| 2b-2 | `control-plane-ui` split out as its own container | **done** |
| 2b-3 | control-plane API surface split across two internal nets | **done** |
| — | unit suite + CI gate | **done** |
| 2c-1 | audit browsing — filters + the paged record view | **done** |
| 2c-2 | egress rule editing (atomic mutation) | **done** |
| — | secret scan on commit in the tier-1 images — gitleaks behind a system git hook | **done** — skippable by design; staged changes only, not commit messages |
| 3 | skills + the other quality-gate hooks (format/test on write) in the image | planned |
| 4 | pull-through package cache | planned |
| — | governed git path — clone/fetch: `git-service` on `sandbox-net`, `git-egress-net`, class `git`, read tokens in `GIT_SECRETS` | **done** — governed sandboxes are pointed at it (`insteadOf` at boot), and no GitHub host is allowed for the agent's class |
| — | governed git path — push, phase 1: the control plane's side — `POST /git/push`, `push_approvals`, push cards, the result stream's ingest, and the push card on the approval page | **done** |
| — | governed git path — push, phase 1: the git service's receive-then-push — `proxies/git/push.py`, write tokens in `GIT_SECRETS`, the `git-audit` and `git-mirror` volumes | **done** |
| — | governed git path — push rules: a new task branch of a chosen repo pushed with no card — `push_rules`, `/api/git/push-rules`, the decision, the export and the Policy tab's form | **done** |
| — | governed git path — push, phase 2 (claim-scoped auto-allow, create-then-own) | planned |
| — | the git path's control-plane surface — `repo_rules`, `repo_leases`, repo cards with no allow-once, the repo hold, `/api/git/rules` and `/api/git/leases` | **done** — `POST /git/authorize` served on `git-authorize-net` |
| — | the git service's bridge — `git-authorize-net`, fourth listener serving `POST /git/authorize` and `POST /git/push` | **done** |
| — | GitHub write set — catalogue defaults `GITHUB_READ_ONLY` on (`.env` override offers it behind the gateway, with `deny` as the boundary); per-tool repo scoping; file-writing rules are the operator's | planned |
| — | pinned allows — `tool_pins`, read under an `ask` rule only; listed and revocable in the Tools tab | **done** |
| — | run then ask — `run_first` under `ask`, read-only tools only; the call held before its card, released on approval | **done** — no server-provided preview |
| — | pinning from a tool card — `allow_pinned` and the field picker | **done** |
| — | timed pins — `allow_pinned_lease`, `expires_at` on `tool_pins`, the pin panel's timed button | **done** |
| — | `mcp-net` + MCP server catalogue (`mcp-servers.yml`) | **done** |
| — | per-client-class egress policy | **done** |
| — | tool policy: store (`tool_rules`, `mcp_servers`) + config API (`/api/mcp/…`) | **done** |
| — | tool asks: `tool_approvals`, the ask registry, one merged queue, `resolve` split | **done** |
| — | the tool card — raw payload, per-surface actions | **done** — no schema-driven view; the raw payload is the whole of it |
| — | timed grants (`leases`) — `allow_lease`, the live-lease strip, revoke | **done** — exact host only; no breadth ladder |
| — | the gateway's bridge — `tool-authorize-net`, third listener, decide/roster/inventory/claim | **done** |
| — | `tool-gateway` placement — triple-homed, agent leg only, bind guard | **done** |
| — | launch gate — nothing but the egress proxy and the tool gateway on both `sandbox-net` and `mcp-net` | **done** — checked at launch only |
| — | MCP servers outside the catalogue — a compose project of their own on `mcp-net`, a reserved address block, `mcp-local.example.yml` | **done** — a server without a pin lands in the dynamic pool, off every pin, and the gateway refuses a registered server's name that answers from two `mcp-net` addresses; nothing checks an address the server does pin, or a name it shares with a server that is stopped |
| — | gateway discovery — roster pull, `tools/list`, policy-vs-server report | **done** — reports to the log; writes no rule |
| — | MCP client credentials — read-only mount, path derived from the server name | **done** — the gateway holds the directory; the task registry, its own file alone |
| — | encrypted MCP secrets and git tokens at rest (`secrets-store.sh`) — opt-in age store unlocked to a tmpfs per consumer | **done** — per-secret `.age` files, passphrase-free `secrets-set` and `git-token-set`, epoch-bound containers |
| — | MCP server registration — UI tab: register, enable/disable, revoke | **done** |
| — | tool inventory — gateway pushes, control plane holds it in memory | **done** — audited on change |
| — | tool policy UI — pick from the inventory, write allow/ask/deny, promote | **done** — every row in `tool_rules` now has an operator surface |
| — | curated tool list on the agent leg — MCP listener, `tools/list` | **done** |
| — | MCP gateway — per-tool allow/deny/ask on `tools/call`, the pending ask, `resume_tool_call` | **done** |
| — | `withdraw_tool_call` — the agent retires its own pending or unclaimed ask; the bridge's fifth endpoint | **done** |
| — | tell the sandbox it exists — firewall grant, proxy exemption, `--mcp-config` from a wrapper | **done** |
| — | tool audit is joinable — `server`/`tool`/`approval_id` columns; `approval_id` on a card's own rows, and on the calls a pin answered, their outcomes and the pin's revoke, credited to the card that last set the pin | **done** — not on a rule revoke that removes expired pins with it |
| — | the gateway records how a call ENDED — its own JSONL stream | **done** |
| — | outcomes ingested — second stream, `status` column, `outcome` in the audit vocabulary | **done** — one approval id now selects the hold, the answer, the claim and the result |
| — | what a call returned — the body to the gateway's own `tool-content` file, its size, hash and duration to the audit row | **done** |
| — | task registry — the store, the agent listener (MCP, behind the gateway's secret), the operator API | **done** |
| — | task registry as a service — `tasks` behind a profile on `mcp-net` + `tasks-operator-net`, one listener per leg | **done** |
| — | task registry, agent side — where the id comes from in the image's instructions, dockade's repo name and checkpoints in `AGENTS.md`, the id in the status line | **done** |
| — | task registry backups — its store and a markdown export in `make backup`, `make restore-tasks` | **done** |
| — | task registry view — the operator listener's one client | **done** — reads, and the operator's writes: moves, approving with answers, breaking a claim, spec edits, reparenting, creating a task, notes and the moves on them, and the repo list's |
| — | the task registry's own UI — `tasks-ui`, on another origin and with no `control-net` leg; what both UIs share in `ui-common/` | **done** — the approval page links to it; the page opens on an inbox worked out from task state |
| — | task registry plans — `refined`, claims that refine a proposal, `submit_plan` and `submit_work`, every plan kept; the store's first migration | **done** — the tasks page shows a task's plans |
| — | task registry decisions — a plan's questions for the operator in `submit_plan`, answered by the operator API's `approve`, which opens the task or sends it back | **done** — the tasks page draws them above the plan and answers them with the approve |

The rationale for each shipped item lives under **Governance surfaces** above, not here
— a status line goes stale, the reasoning does not. This section is deliberately the
only place that tracks *sequence*; nothing else in this document should need updating
when a step lands.

**Transitional allowlist entries (remove at the cache phase):** the
**standalone-mode** firewall allowlist and the control-plane policy seed still
whitelist package registries (npm/PyPI) only because the pull-through cache
that should mediate them doesn't exist yet. (Governed mode — the default —
already gives the sandbox no direct egress at all; there the entries live on as
proxy policy, not firewall rules.) In the target design packages come from the
pull-through cache (upstream via the egress proxy). Only the Anthropic API/auth
lifeline is permanent, and it already routes through the proxy as an always-allow in
governed mode. The allowlist is grouped PERMANENT vs TRANSITIONAL in
`init-firewall.sh` to make this explicit.

## Open decisions

The unattended worker tier's questions are kept with it, under "Tier 2, and what it
shares with tier 1". What is open here:

- **Web search backend** — which third-party search API for the `websearch`
  skill (Brave / SerpAPI / Google CSE).

## Future improvements
- Separate test/build runner containers for isolation + parallelism.
- Selective MITM on credentialed hosts → true brokering so even self-use keys leave the
  sandbox.
- Docs mirror / offline docs tool.
- Progressive auto-approval driven by accumulated policy + audit history.
- **Human-presence on approval (WebAuthn user-presence, or an out-of-band confirm).**
  It narrows host-local forgery of an approval rather than closing it: see "The ceiling
  on host-local forgery" (the browser-enforced limit it answers is "Browser-facing
  guards on the frontend (and their honest limit)" in `control-plane-ui/DESIGN.md`).
  Worth building where that narrowing is the whole threat — a deployment where untrusted
  code never runs as the operator's user — or when the PRF work (task 385) needs the
  credential anyway, not because "the UI has no auth"; naive auth does not help, since
  any credential at rest on the host is readable by the same process. The MCP gateway
  raises the stakes of this item without changing its reasoning: a forged egress
  approval lets a socket out, a forged `ask` sends the mail.
- **`boundary-check.sh` manufactures the most alarming rows the audit log can hold** —
  control-plane relay attempts, SNI fronting, metadata-IP SSRF — and they are
  indistinguishable from an agent genuinely attempting them. That is arguably correct:
  the sandbox really did make those requests, and a probe that produced no audit row
  would not be testing the real path. It also sits deliberately opposite the decision
  recorded for the egress proxy's healthcheck in `docker-compose.yml`, which is *not* a
  real CONNECT precisely so a periodic synthetic deny never pollutes the record. The
  distinction that justifies both: that one fires on a timer forever, this one only when
  a human asks. Left as-is, filed because "remember what you ran" is not a property of a
  log.

## Layout

See `README.md` → Layout for the current tree. Companion documents: `NOTES.md` holds
the evidence behind decisions recorded here (see AGENTS.md → "Where writing goes" for
which file takes what). A component whose reasoning is its own keeps it beside its code:
tier 2 in `opencode-sandbox/DESIGN.md` and `opencode-sandbox/NOTES.md`, the control
plane in `control-plane/DESIGN.md`, its frontend in `control-plane-ui/DESIGN.md`, the
egress proxy's own refusals and its side of `/authorize` in `proxies/egress/DESIGN.md`,
the git service's routes, refusal shapes and push half in `proxies/git/DESIGN.md`, what the MCP gateway shows and runs in `tool-gateway/DESIGN.md`, and who writes what in
the task registry in `task-registry/DESIGN.md`. Still-planned
additions to the tree:

```
dockade/
  tools/              # ungoverned data-plane services (cache, scratch DB, ...)
  claude-sandbox/
    skills/           # sanctioned capability + workflow interface
    hooks/            # quality-gate hooks (format/test on write)
```
