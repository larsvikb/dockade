# dockade

[![check](https://github.com/larsvikb/dockade/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/larsvikb/dockade/actions/workflows/check.yml)

Run an AI coding agent (Claude Code) in a **capability-limited Docker sandbox**
so it can do strong work in a controlled, auditable way.

Two goals:

- **Governance** — every consequential action goes (eventually) through an
  auditable choke point. Containment is by *capability*, not configuration: the
  blast radius is exactly what the sandbox can reach directly, kept near zero.
- **Enablement** — the agent image encodes a "paved road" so good work patterns
  happen by default.

The agent can run in **yolo mode** (`--dangerously-skip-permissions`) without
per-action prompts. That's safe not because the agent is trusted, but because
the sandbox is deliberately impoverished: no direct network egress beyond a
strict allowlist, non-root user, dropped Linux capabilities, no host Docker
socket, and (by design) no route to a control plane.

> **Status.** The sandbox has no direct egress: a governed **egress proxy** is the
> sole path off-box, and it defers every decision to a **control plane** the agent
> cannot reach, where a human approves an unknown host in a live UI and every
> decision is audited and browsable. Third-party tools reach the agent through the
> **MCP gateway**, under per-tool allow/deny/ask policy; what a vendor runs on its own
> side is outside both ("Known blind spots" below). What has landed and what
> is still planned is one table, [`DESIGN.md` → "Status"](DESIGN.md#status).

## Quickstart

**Prerequisites:** Docker Engine 25.0.5 or later, or 23.0.11 or later in the 23.0
series, and `bash`, plus GNU make for the `make` targets such as step 1's `make up`
([`CONTRIBUTING.md` → "Setting up"](CONTRIBUTING.md#setting-up) gives the make and
bash versions, and what an operator image layer adds), and a git identity on the host
(`git config --global user.name` / `user.email`) if you want to commit from inside
the sandbox. Older engines, Docker's own 24.0 releases included, lack the fix for
[CVE-2024-29018](https://github.com/moby/moby/security/advisories/GHSA-mq39-4gv4-mvpx)
and can forward DNS lookups out of an internal network; `docker version` shows yours
under "Server".

```bash
# 1. Bring up the shared infrastructure once (every compose service without a profile).
#    Sandboxes route their traffic through it and it audits every connection.
cd /path/to/dockade && make up   # or by hand, making the secrets directories first,
                                 # as compose will not (with an encrypted store, use
                                 # `make secrets-unlock up` so MCP_SECRETS,
                                 # GIT_SECRETS and DOCKADE_SECRETS_EPOCH are exported):
#   d=${XDG_CONFIG_HOME:-$HOME/.config}/dockade; mkdir -p -m 700 "$d/secrets" "$d/git-secrets"
#   MCP_SECRETS=$d/secrets GIT_SECRETS=$d/git-secrets \
#     docker compose -f docker-compose.yml -f mcp-servers.yml up -d --build

# 2. From the directory you want the agent to work in, launch a sandbox:
/path/to/dockade/run-claude-sandbox.sh

# Or point it at a specific workspace:
/path/to/dockade/run-claude-sandbox.sh /path/to/project

# Rebuild the sandbox image (after changing the Dockerfile, or switching hosts):
/path/to/dockade/run-claude-sandbox.sh --rebuild
```

Step 1 is optional: without it, `run-claude-sandbox.sh` still runs the sandbox
**standalone** (direct egress governed by the in-container firewall, no proxy
audit). Standalone needs kernel ipset support, which stock WSL2 kernels lack —
there, bring the infra up and use the proxy path. A standalone sandbox cannot reach
GitHub, so fetch on the host. With the infra up, the launcher auto-detects the proxy, routes the
sandbox's HTTP(S) through it, and allowlists it in the firewall. You can start
**several sandboxes** against one proxy — each gets a unique name (override with
`SANDBOX_NAME`). Held requests are approved, and the audit trail browsed, in the UI
at `http://localhost:28090` (the default `DOCKADE_UI_PORT`); the raw stream is
`docker compose logs -f egress-proxy` (or the `dockade-egress-audit` volume).

On first run the image builds and you'll be dropped into a shell in the
container. **Authenticate once** by starting Claude Code and completing the
interactive Claude subscription login — the credentials persist in a named
volume, so you won't need to log in again on later runs.

Then, inside the container:

```bash
claude          # normal, permission-prompting mode
claude-yolo     # bypass-permissions mode — a conscious opt-in (see below)
```

## Sandbox tiers

Every tier runs the **same** boundary implementation (`sandbox-common/`), and the
tiers differ only in the capability granted:

| | Brain | Egress | Credentials | Launch |
|---|---|---|---|---|
| **Tier 1** | Claude (API) | governed — egress proxy → allowlist | Anthropic session | `make claude` |
| **Tier 1** | Antigravity, `agy` (Google) | governed — egress proxy → allowlist | Google session | `make agy` |
| **Tier 2** | local LLM on `sandbox-net` | **none at all** | **none at all** | `make opencode` |

The second tier-1 sandbox runs Google's Antigravity CLI, `agy`, with its own image
and config volume (`antigravity-sandbox-config`). It has no standalone fallback, so
it needs the infra up:

```bash
make up && make agy   # or /path/to/dockade/run-antigravity-sandbox.sh /path/to/project
agy                   # inside: sign in once, then work
agy-yolo              # agy --dangerously-skip-permissions — a conscious opt-in
```

- **Signing in.** Start `agy` and take its headless sign-in: it prints a Google URL
  to open in a browser on the host, and takes the code that page gives back. The
  token lands in the config volume, so later launches and sibling sandboxes are
  signed in. The volume also keeps the account's email address, in the token and in
  agy's logs, and every conversation.
- **Hosts to approve.** agy's Google hosts are held on first use like any other
  host. Approve each as an exact-host rule, never a `*.googleapis.com` wildcard:
  `daily-cloudcode-pa.googleapis.com` (the model; `--boundary-check` fails until it
  has a persisted rule), `oauth2.googleapis.com` (the sign-in), and
  `www.googleapis.com` (user info / eligibility check — failed without it on agy
  1.6.4). `aicode.googleapis.com` (feature flags such as remote control),
  `play.googleapis.com`, `lh3.googleusercontent.com`, and `www.gstatic.com` (plugin
  marketplace catalogs) were not needed for prompts and commands (measured with `-p`
  on agy 1.6.4; `aicode.googleapis.com` was refused by a test relay only). Leave `jetski-webchannel.googleapis.com` (remote control) and the
  `…us-central1.run.app` update host unapproved: the image turns updates off, so a
  rebuild is the update (`--remote-control` still requested the update host even with
  auto-update disabled).

  `github.com` is a separate case. In a repo with a github.com remote, agy itself
  connects to it when a conversation or a subagent starts, a card nobody asked for. It
  does not go through git, so the git service's rewrite misses it. By default,
  `run-antigravity-sandbox.sh` passes `--no-proxy github.com` to `sc_governed_egress`,
  adding `github.com` to `NO_PROXY` / `no_proxy` for the Antigravity tier alone, so
  agy's startup `CONNECT github.com:443` fails locally at DNS/iptables without raising a
  card. Refusing it did no harm in short runs on agy 1.6.4; longer sessions and other
  features were not tested (NOTES.md, "agy behind dockade's proxy, measured before its
  tier"). This is noise reduction, not containment: `sandbox-net` and the firewall still
  drop direct outbound traffic.
  - *Unaffected:* fetches and pushes through the git service (whose `/etc/gitconfig`
    rewrite hits the service directly and whose upstream is class `git`),
    `raw.githubusercontent.com` / `objects.githubusercontent.com`, and Claude
    sandboxes (whose `NO_PROXY` / `no_proxy` are unchanged).
  - *The cost:* Go's `httpproxy` requires a bare `github.com` entry (a leading dot
    excludes the apex in Go), so suffix-matching clients (`curl`, `git`, `wget`,
    Python's `urllib`, Go, Node 24's `fetch`) also bypass the proxy for `*.github.com`
    (such as `api.github.com`), failing at DNS with no card or audit row; Node 24's
    `http`/`https` modules still proxy `*.github.com`. For an intentional proxied request
    from the Antigravity tier, pass `curl --noproxy ''`, or run one external command
    with `env -u NO_PROXY -u no_proxy` (which drops local and service exemptions too, so
    never use it for `localhost` or the git service).
  - *Optional `block` rule:* if you also want the proxy to refuse bypassed or
    overridden direct `github.com` requests without a card, you can add a `block` rule
    for `github.com`, with no leading dot, for class `sandbox` in the approval page's
    rules view. It refuses without a card and wins over any allow rule or lease of that
    class, without touching class `git` or subdomains such as `api.github.com` (which
    `.github.com` would block too). Because Claude and agy share class `sandbox`, it
    also refuses github.com pages, release downloads, and any git fetch or clone that
    does not go through the git service in Claude sandboxes; without the rule those are
    held for your approval there.
- **Which account.** Everything agy sends, the workspace, `/refs` and gateway results
  included, goes to Google under the terms of the account you sign in with, and a
  personal account's terms may let Google use and review it. dockade checks nothing
  about the account: choose it to suit the work.
- **Modes.** The image sets the mode agy's docs call default. In it, plain `agy` asks
  before every command, while the image's settings allow `mcp(gateway/*)` so gateway
  tool calls go straight to the gateway's own policy (one approval per held call, not
  two). It turns agy's own terminal sandbox off, since that cannot start in
  this container; the container is the boundary. agy asks once to trust each
  workspace, and the trust is kept across restarts in the config volume, which every
  agy sandbox shares. It is kept by the container path, `/workspace/<folder-name>`, so
  another checkout in a folder of the same name is trusted too.

Tier 2 is an [opencode](https://opencode.ai) agent driven by a local model served
in-cluster by llama.cpp, and its grant is defined by *subtraction*: no proxy, no
upstream DNS, no credentials, no route anywhere except the inference service. That
makes it both a genuinely offline agent and the sharpest test of the boundary — its
`boundary-check.sh` **inverts** the Anthropic check, asserting the API is
*unreachable*. It needs a model running first:

```bash
# put a GGUF in ./models, set DOCKADE_LLM_MODEL in .env, then:
docker compose --profile llm-intel up -d llm-intel    # Intel/WSL (SYCL)
docker compose --profile llm-nvidia up -d llm-nvidia  # NVIDIA (CUDA)
docker compose --profile llm-vulkan up -d llm-vulkan  # AMD or Intel, native Linux
```

The three are mutually exclusive — they share one address and one `llm` alias, so
the agent's endpoint is `http://llm:8080` whatever the host has. `llm-vulkan` also
needs `DOCKADE_RENDER_GID` (the host gid owning `/dev/dri/renderD128`) and is the
one variant not yet verified on hardware.

See [`opencode-sandbox/DESIGN.md`](opencode-sandbox/DESIGN.md) for the accelerator
setup, the tuning decisions, and why the LLM service is ungoverned (it has no egress
of its own to govern); [`opencode-sandbox/NOTES.md`](opencode-sandbox/NOTES.md) has
the measured throughput behind those decisions.

## What the launcher does

`run-claude-sandbox.sh`:

- **Builds the image** if missing (or on `--rebuild`), matching the sandbox
  user's uid/gid to the host so bind-mounted files stay writable from both
  sides (important on WSL).
- **Attaches to `sandbox-net`** — the internal network owned by the compose
  infra — and **discovers the egress proxy** on it, pointing the sandbox's
  `HTTPS_PROXY` at it and allowlisting it in the firewall. If the infra isn't up
  it falls back to creating a plain bridge for standalone use. You can run
  **several sandboxes** against one proxy (unique names; override `SANDBOX_NAME`).
- **Mounts your workspace** at `/workspace/<folder-name>` (read-write), where
  the session starts, and a named config volume at `/config` (isolated from the
  host's `~/.claude`). Claude Code keeps each project's memory and sessions by
  that path, so a project keeps its own, and two checkouts in folders of one name
  share them. A folder name that starts with `-` or `.`, or holds anything but
  ASCII letters, digits, `.`, `_` and `-`, or a path holding `:` anywhere in it,
  is refused; rename or clone it.
- **Mounts your plugin marketplaces** at `/marketplaces` (**read-only**) when
  `~/.config/dockade/claude/marketplaces` exists, prints each checkout's commit,
  date, last successful fetch and commits behind upstream (noting stale or
  failed-fetch checkouts), and registers them at boot — see *Plugins and
  marketplaces* below.
- **Mounts reference material** at `/refs/<name>` (**read-only**, every tier)
  for each directory in `SANDBOX_REFS` — see *Reference material* below.
- **Adds your own instructions** from `~/.config/dockade/claude/CLAUDE.md`,
  mounted **read-only**, after the image's — see *Your own instructions* below —
  and merges your own `settings.json` from there over the image's — see *Your own
  settings*.
- **Adds a JDK** when `SANDBOX_JDK` is set, under its own image tag — see
  *Java in the sandbox* below.
- **Builds your own image layer** when `~/.config/dockade/<tier>/Dockerfile`
  exists (`<base>-operator`), gated on context changes and checked against the
  base image — see *Your own tools in the image* below.
- **Forwards your host git identity** into the container (it is not baked into
  the image).
- **Runs the agent** as non-root — the container starts as root only to arm the
  firewall and materialize config, then drops to the `sandbox` user via gosu —
  with `--cap-drop=ALL` plus only the capabilities that root setup needs,
  `--security-opt no-new-privileges`, and memory/CPU/pids limits.

There is deliberately **no flag to disable the firewall** — a yolo agent with
open egress is exactly the state this sandbox exists to prevent.

## How containment works (v1)

| Layer | Mechanism |
|-------|-----------|
| **Network egress** | With the infra up, `sandbox-net` is `internal: true` — the sandbox has **no route to the internet at all**; the only path off-box is the **egress proxy**, which reaches the internet on a separate `egress-net`. The proxy enforces a **domain**-level allowlist with per-connection audit (closing the shared-CDN/fronting gap that an IP-level rule can't, for the names the proxy can read). The in-container firewall (`init-firewall.sh`) is now **defense-in-depth**: in governed mode it permits only the proxy, the tool gateway, the git service and embedded DNS, so even if it failed there's no route out. IPv6 fully denied. Without the infra, the launcher falls back to **standalone** mode (non-internal net, direct `ipset` IP-allowlist) for proxy-less use. |
| **Privilege** | Non-root `sandbox` user; `--cap-drop=ALL` + minimal adds; `no-new-privileges`; no host Docker socket. |
| **Filesystem** | Only the bind-mounted `/workspace/<folder-name>` and the `/config` volume are *persistent* writable state (the rest of the container filesystem is writable but ephemeral). |
| **Config** | `CLAUDE_CONFIG_DIR=/config`; user settings are re-materialized from a baked template on every boot, with your own from `~/.config/dockade/claude/settings.json` merged over it, so config always matches the repo and your config home, and volume wipes lose only credentials/runtime state. |

**Not a containment boundary:** no Claude Code settings file. Under
organization authentication, Claude Code loads the org's *remote* managed
settings and ignores any local managed file, so hard policy belongs in the org
admin console — not in this repo. User-scope `settings.json` is used only for
mistake-prevention/steering. See [`DESIGN.md`](DESIGN.md) and
[`AGENTS.md`](AGENTS.md) for the full reasoning.

**Known blind spots:** each cloud tier's CLI runs some tools on its vendor's side,
where the firewall cannot see or block them. Claude's is `WebSearch`, read-only and
consciously left enabled. Not accepted, and still open: a request the agent writes
itself with the Claude login can have Anthropic fetch a URL or call an MCP server it
chose, and `claude --cloud` starts a cloud session, which runs code on Anthropic's side.
agy's are `search_web`, `read_url_content`, remote agents and remote control,
accepted for now with their reach stated. Each tier's table is in [`DESIGN.md` →
"Server-side execution: accepted governance blind
spots"](DESIGN.md#server-side-execution-accepted-governance-blind-spots).

**Verifying the boundary:** run `boundary-check.sh` inside the container (as the
agent, from the directory the session started in, which one of its checks reads)
for an on-demand pass/fail check of the invariants — arbitrary egress
blocked, IPv6 blocked, the control plane unreachable on any of its internal
networks, the operator's surfaces unreachable (the approval UI, the tasks UI and the
task registry's operator listener), agent holds no capabilities, `no_new_privs` set,
no Docker socket, plus a set of attempts to abuse the egress proxy (non-443 CONNECT,
SNI fronting, a non-HTTP request after a handshake that names no host, plain text in a
CONNECT tunnel, relaying to a control network by name, and to a control or operator
network by IP and by IPv4-mapped IPv6, relaying to the metadata IP, and plaintext HTTP
going through the proxy rather than around it). It prints a pass/fail line each and an
aggregate; run it rather than counting them here.
It is **tier-aware**: a cloud tier asserts Anthropic, the lifeline every cloud tier
reaches, and its own model hosts are reachable *via the proxy*, a model host still
held for approval failing until it is approved with a persisted rule, and, when
governed, that the inference service is unreachable; local mode asserts Anthropic, the
egress proxy, the tool gateway and the git service are unreachable and that the
inference service is the one destination that answers. A sandbox-net service that must
be refused but is not running is reported as not asserted, never as a pass. It exits
non-zero on any violation, so it doubles as a regression baseline
to run before and after changes — `make boundary` runs it in a live sandbox, and
`make boundary GIT_REPO=<owner/repo>` also fetches that repo through the git service,
which needs a repo rule allowing it, and, where its owner has a write token, pushes it
a tag, which the service must receive and refuse; the first time, that copies the
repo's branches into the service's mirror. When the service accepts a connection, it
also tries a push to a path that is no repo, which the service must refuse, and checks
the service is silent off `sandbox-net`; when it does not, those probes are skipped, or fail if the
launcher found the service. This is
separate from the boot-time checks in `sandbox-common/entrypoint.sh` and
`sandbox-common/init-firewall.sh`, which run as root before the privilege drop and
fail closed: a failed step that sets up the boundary stops the container before the
agent starts, and the explicit checks say why on a `FATAL` line in the boot output.
The exception is the few firewall probes that print `WARNING` or `NOTE` and let the
boot continue; which ones those are is in `init-firewall.sh`.

## Yolo mode

Bypass-permissions mode is available via the `claude-yolo` alias (`agy-yolo` in
agy's tier) but is **never forced** — starting in it is a conscious opt-in. Claude's
image pre-accepts the bypass-mode disclaimer (in the baked user settings) so the
acceptance survives restarts and volume wipes; it does not start Claude in yolo
automatically.

## Reference material

To give the agent something to read beyond its workspace — another checkout, a
library's source, a docs archive — list host directories in `SANDBOX_REFS`:

```bash
SANDBOX_REFS=~/src/dockade,~/src/platformer/ ./run-claude-sandbox.sh
#   -> /refs/dockade, /refs/platformer   (read-only)
SANDBOX_REFS=docs-a=~/a/docs,docs-b=~/b/docs ./run-opencode-sandbox.sh
#   -> name=path picks the name; two entries with one name are refused
```

Every launcher takes the same variable, separated by commas or newlines. The paths
`/marketplaces` refuses as too broad are refused here too: the filesystem root, your home or
anything holding it, a Windows profile, the dockade secrets directory and secrets store, `/tmp`,
`/run`, `/mnt/wslg` and `$XDG_RUNTIME_DIR`, and any directory with a unix socket or FIFO near
its top — read-only does not stop the agent using those — or one that cannot be
scanned for them. So is a credential
directory such as `~/.ssh`, a name with a leading dot, and an entry that is not
a directory: every entry was named on purpose, so a bad one stops the launch
rather than vanishing.

## Your own instructions

To tell every session of a tier on your machine something the image does not — how
you like answers written, a tool you prefer — put it in that tier's folder:

```bash
mkdir -p ~/.config/dockade/claude
printf -- '- Answer in British English.\n' > ~/.config/dockade/claude/CLAUDE.md
./run-claude-sandbox.sh       # Custom: .../claude/CLAUDE.md -> /operator/CLAUDE.md:ro
```

`opencode/AGENTS.md` does the same for opencode, where it costs part of the model's
small context window, and `agy/AGENTS.md` for agy. The file is mounted read-only and **appended** at each boot
after the image's own instructions, under a heading that marks it as yours; it cannot
replace them, since they describe what the container can do. The launch banner's
`Custom:` line shows it is in use. It must be a regular file of its own: a link is
followed, but a file your workspace could write, or reach through a link, is refused,
as is one in a credential directory, so copy it out of a dotfiles repo rather than
linking it there if you launch on that repo. An image built before this existed
mounts the file and appends nothing until `--rebuild`. Design: DESIGN.md, "Operator
customization".

## Your own settings

A model, a theme, an extra permission rule or a hook for every session of a tier on
your machine goes in that tier's settings file, beside its instructions:

```bash
mkdir -p ~/.config/dockade/claude
printf '{"model": "opus", "permissions": {"allow": ["Bash(npm test)"]}}\n' \
  > ~/.config/dockade/claude/settings.json
./run-claude-sandbox.sh       # at boot: Operator settings -> merged: model, permissions
```

`opencode/opencode.json` does the same for opencode, and `agy/settings.json` for agy.
The file is mounted read-only, as your instructions are, and **merged** at each boot
over the image's settings: objects key by key, your value winning, except that the
permission lists (and Claude's hook lists and `additionalDirectories`, and agy's
`trustedWorkspaces`) **add** your entries after the image's, so on Claude and agy your
file cannot drop the image's rules. agy's settings carry their `trustedWorkspaces`
into the next boot, so a workspace your file trusted stays trusted after you remove
it from the file: remove it from the config volume's `settings.json`. opencode's
settings hold no such list: its `/refs` grant and its `tools` switches are keys your
file can set like any other. And a
setting can still switch a rule off without removing it: Claude's
`"disableAllHooks": true` can turn off your hooks and status line, though they stay
in the merged file. A hook in Claude's `~/.config/dockade/claude/settings.json` may
be a gate, refusing a call before any rule sees it, and more than that setting can
skip it: `disableAllHooks` in a scope that wins (a repo's project settings, a
`--settings` file), an organization's `allowManagedHooksOnly`, or a session started
with `--safe-mode` or `--bare`; and `--restricted`, or `--setting-sources` without
`user`, ignores everything that file adds, rules included. These live outside that
file, so the boot line below can't see them and dockade gives no warning. Permission
rules are not hooks: where an ask or deny rule can express a gate's essential part,
put it in a rule too. The boot line `Operator settings -> merged:` names the keys it
took; with no such line, it took none. It must be **plain JSON** on every tier, with
no comments or trailing commas, even for opencode, which accepts them in its own
file. A file that is not, or that sets a list to something other than a list, is
refused with a warning and the image's settings are used as they are. The parser is
`jq`, which still takes some inputs JSON forbids, such as `NaN` or a repeated key
(the last one wins), so check the merged file rather than counting on a refusal.
Claude's `enabledPlugins` and `extraKnownMarketplaces` are not merged: plugins are set
by `~/.config/dockade/claude/plugins` and `~/.config/dockade/claude/marketplaces` (see *Plugins and
marketplaces*).

An `env` entry becomes an environment variable in every session, so a name that looks
like a credential (a word ending in `TOKEN`, `SECRET`, `KEY`, `PASSWORD`, ...) draws a
warning at boot: a write-capable credential must never be in the sandbox. It is a
warning, not a refusal, and the entry is merged. Claude's settings keys that run a
command to supply a credential, such as `apiKeyHelper` or `awsCredentialExport`, draw
the same kind of warning and are merged. Like everything in a settings file, none of
this is a security control. Design: DESIGN.md, "Operator customization".

## Java in the sandbox

Claude's tier has an opt-in variant with a JDK and the JUnit 5 console launcher, so
the agent can compile Java and run its tests in here while the build stays on the
host:

```bash
SANDBOX_JDK=21 ./run-claude-sandbox.sh               # builds claude-sandbox-jdk21 if missing
SANDBOX_JDK=21 ./run-claude-sandbox.sh --build-only  # build it and run its self-test, no launch
```

It adds Debian's `openjdk-21-jdk-headless` and the JUnit 5 line's
`junit-platform-console-standalone`, at
`/opt/junit/junit-platform-console-standalone.jar`, and nothing else: no Maven
and no Gradle, so no new egress. Dependencies come from the host. With Maven, copy
the test classpath into the workspace, leaving out what the launcher already
bundles (Jupiter, Platform and Vintage, JUnit 4.13.2 and Hamcrest core 1.3), so the
classpath holds one copy of it rather than two versions:

```bash
mvn dependency:copy-dependencies -DincludeScope=test -DoutputDirectory=target/deps \
    -DexcludeGroupIds=org.junit.jupiter,org.junit.platform,org.junit.vintage,org.opentest4j,org.apiguardian \
    -DexcludeArtifactIds=junit,hamcrest-core
```

The group filter also drops JUnit artifacts the launcher does not bundle, such as
`junit-platform-testkit`; a project that uses one copies it separately. Hamcrest 2
(`org.hamcrest:hamcrest`) is not bundled and stays in the copy.

Then, inside the sandbox, from the module's directory (the sequence assumes one
module with `src/main/java` and `src/test/java`, and a module without tests stops
after the first `javac`. In a multi-module build, run it per module, each with its
own `target/deps`. A module that depends on a sibling compiles against the
sibling's jar from the host build, so to use edits to the sibling made in here,
compile it first and put its `target/classes` ahead of `$deps`):

```bash
jar=/opt/junit/junit-platform-console-standalone.jar
deps="$(find target/deps -name '*.jar' | paste -sd: -)"
javac -d target/classes -cp "$deps" $(find src/main/java -name '*.java')
javac -d target/test-classes -cp "target/classes:$deps:$jar" $(find src/test/java -name '*.java')
java -jar /opt/junit/junit-platform-console-standalone.jar execute \
    --class-path "target/classes:target/test-classes:$deps" --scan-class-path
```

The limits of building outside:

- Annotation processors run only if they are on the processor path
  (`-processorpath`), and generated sources must come from the host build.
- Kotlin and Groovy are out of scope.
- JUnit 4 tests run on the bundled Vintage engine against the bundled JUnit 4.13.2,
  whatever 4.x the project declares.
- Java ignores `HTTPS_PROXY`, so a test that opens a network connection fails rather
  than being held for approval.

A test JVM's default heap is a quarter of the container's memory, about 1 GB of
the default `SANDBOX_MEMORY=4g`, so a suite that outgrows it fails with
`OutOfMemoryError` rather than getting the whole container killed. Give it more
with `java -Xmx2g -jar …`, and when the project needs more than the container
holds, raise `SANDBOX_MEMORY` for the Java launch rather than for every session.

`make rebuild` and `make verify-build` build only the default image, and CI never
builds the variant. After pulling, rebuild it yourself with
`SANDBOX_JDK=21 ./run-claude-sandbox.sh --build-only`, which rebuilds without
launching; until then it keeps the
firewall and boundary scripts it was built with. `SANDBOX_JDK=21 make
check-boundary` asserts containment from inside the variant (or its overlay if
`~/.config/dockade/claude/Dockerfile` exists, which may ask on a changed context).

## Your own tools in the image

To add packages or binaries to a tier's image without editing the repo, put a
`Dockerfile` starting `FROM ${BASE_IMAGE}` in that tier's folder (`claude/`,
`opencode/`, or `agy/`):

```bash
mkdir -p ~/.config/dockade/claude
printf 'ARG BASE_IMAGE=claude-sandbox\nFROM ${BASE_IMAGE}\nRUN apt-get update && apt-get install -y jq\n' \
  > ~/.config/dockade/claude/Dockerfile
./run-claude-sandbox.sh       # Custom: .../claude/Dockerfile -> claude-sandbox-operator (built)
```

The launcher builds it as `<base>-operator` (so `SANDBOX_JDK=21` builds
`claude-sandbox-jdk21-operator`, and `SANDBOX_IMAGE=custom` builds
`custom-operator`) and names it in the `Custom:` and `Image:` lines. `--build-only`
ignores the overlay, so `make verify-build` and `make rebuild` still build only the
default images. Removing `Dockerfile` switches back to the base image.

- **Build context and network.** The tier folder itself is the build context (so
  you can `COPY` helper files in), except the tier's instructions and settings
  files (`CLAUDE.md`, `AGENTS.md`, `settings.json`, `opencode.json`), plus Claude's
  `plugins` and `marketplaces`, which stay on
  their own boot-time routes and cannot be `COPY`'d. Credential directories
  (`.ssh`, `.aws`, etc.) anywhere in the folder are refused, and any `ENV` or `ARG`
  whose name looks like a credential draws a warning on every launch: nothing
  secret belongs in the image. `docker build` runs as root on the host's network;
  at runtime the container's egress still routes through the governed proxy.
- **Confirmation on a changed context (`sc_overlay_gate`).** When the build
  context has no matching `dockade.overlay.context` label on `<base>-operator` (on
  first build or after an edit), the launcher snapshots it, prints the snapshot
  hash, the escaped `Dockerfile`, and the names of any other added, changed, or
  removed paths — **without their contents**, so read those paths on the host
  before answering — and asks `[y/N]` on a terminal. Off a terminal (such as
  `make check-boundary` with a tier `Dockerfile` present), it refuses and prints the
  hash; set `SANDBOX_OVERLAY_ALLOW=<hash>` in the host environment to approve it.
  When the base image, guard version, `--rebuild`, or `--no-cache` requires a
  rebuild of an already-allowed context, it rebuilds silently.
- **Post-build guard (`sc_overlay_guard`).** Before tagging `<base>-operator`,
  the launcher checks that `RootFS.Layers` keeps the base as a prefix and that
  `Config.Entrypoint`, `Config.User`, `Config.Healthcheck`, `/usr/local/bin` and
  its four boundary scripts (`entrypoint.sh`, `init-firewall.sh`,
  `boundary-check.sh`, `tier-setup.sh`), and `Config.Env` entries read by those
  scripts or bash at startup still match the base image. Any difference refuses the
  launch and leaves the image untagged. The guard deliberately leaves out `PATH`,
  `LD_*`, the CLI wrapper, `/usr/local/lib/dockade`, baked settings and
  instructions (such as `/etc/claude-code/user-settings.json` and
  `CLAUDE.md.template`), `CMD`, and setuid/setgid bits — overwriting the baked
  settings or instructions bypasses merge and append-only rules, while the
  firewall, non-root drop, and dropped capabilities hold either way. Design:
  DESIGN.md, "Operator customization".

## Plugins and marketplaces

The sandbox does not clone a marketplace itself, Claude Code's official one apart
(below); in governed mode every clone would wait on a repo's approval. Instead **you**
clone marketplace repos on the host and the sandbox reads them:

```bash
mkdir -p ~/.config/dockade/claude/marketplaces
git clone https://github.com/some/marketplace ~/.config/dockade/claude/marketplaces/some-marketplace
printf 'a-plugin@some-marketplace\n' >> ~/.config/dockade/claude/plugins
./run-claude-sandbox.sh          # mounts and registers them; no flag needed
```

Claude Code takes a marketplace from a local **directory** and uses it in place —
no clone, no copy, no egress, no credential — so the mount is **read-only**, and
that is deliberate: a writable plugin tree is a channel for the agent to edit a
skill or hook that lands in its own context, or executes, on the next boot. For
the same reason a marketplaces directory that is your workspace, lies inside it
or holds it is refused: the workspace is mounted read-write. So is a workspace
that is, holds or lies inside `~/.config/dockade` itself, which every later launch
reads, unless `ALLOW_UNSAFE_WORKSPACE=1`.
Updating a marketplace is a `git pull` on the host. When `git` is installed on
the host, each launch prints one indented line under `Markets:` per marketplace
checkout (the mounted directory when it holds a top-level manifest, else each
child holding one): short HEAD commit, commit date, last successful fetch, and
commits behind its upstream tracking ref (no network). A non-git directory reads
`not a git checkout`; a failed git read reads `unreadable`. If `FETCH_HEAD` is
empty (last fetch looks failed), if the last successful fetch — or the earliest
`logs/HEAD` entry when never fetched, or unknown date — is older than
`SANDBOX_MARKETPLACE_STALE_DAYS` (default `14`; `0` turns off the age note while
failed and behind still fire), or if HEAD is behind upstream, the launcher prints
a `NOTE` on stderr suggesting a host `git pull`. A malformed
`SANDBOX_MARKETPLACE_STALE_DAYS` refuses the launch. The same summary travels
into the container in `SANDBOX_MARKETPLACE_STATUS` so the managed note tells the
agent when a checkout needs attention. (Uses GNU `date -d` and `stat -c`,
matching the repo's other shell scripts.)

Registration is **re-derived on every boot** from what is mounted, so deleting a
checkout removes it with no stale state. Each `plugin@marketplace` id names the
marketplace by its manifest's `name`, which can differ from the checkout directory's
name (the sandbox's note lists both); a checkout directory outside ASCII letters,
digits, `.`, `_` and `-` is skipped with a warning. Enabling is separate — a
marketplace only makes plugins *installable* — and must be declared host-side too. Both are
**this sandbox's own**: they go into a file in the container rather than the
config volume its siblings share, so two sandboxes launched with different
marketplaces each load their own. A `/plugin install` inside a session does not
survive a restart. The file outranks every other settings scope, and the volume
is still shared, so:

- A host-enabled plugin **cannot be turned off from inside**: neither
  `/plugin disable` nor `enabledPlugins: false` in
  `/workspace/<folder-name>/.claude/settings.json` or `settings.local.json` has any
  effect. Change the allowlist and relaunch.
- `claude --settings <yours>` inside the sandbox **replaces** the host's file,
  so that session loads none of the host's plugins; `claude` says so on stderr.
- `/plugin` and `claude plugin marketplace list` can still **show** a sibling's
  marketplaces and plugins (disabled), through Claude Code's cache in the
  shared config volume.
- A `/plugin install` in a sibling's session lands in the shared settings, so
  until the next boot of either it loads in this sandbox's new sessions too,
  beside the host's plugins.

**Claude Code's official marketplace**, `claude-plugins-official`, is not added to a
new config volume unprompted: the image turns that off (measured; NOTES.md). A volume
that already has it keeps it, and its plugins still load. To use it, list
`<plugin>@claude-plugins-official` in `~/.config/dockade/claude/plugins`. On a volume
without the marketplace, boot prints a `NOTE`, and an interactive session tries to
clone it from github.com, the next one again after a refusal: held for your approval in
governed mode, without holding up the prompt, and refused by the firewall in standalone.
An id enabled in
a project's settings or in the shared user settings does the same, with no `NOTE`. Until
the volume has the marketplace, `/plugin install <plugin>@claude-plugins-official` fails;
`/plugin marketplace add anthropics/claude-plugins-official` is a clone too. A host
checkout cannot stand in for it: `claude plugin marketplace add` refuses a directory
under that reserved name.

| Path | Holds |
|---|---|
| `~/.config/dockade/claude/marketplaces/` | marketplace checkouts (or one checkout directly) |
| `~/.config/dockade/claude/plugins` | `plugin@marketplace` ids to enable, one per line, `#` comments ok |
| `~/.config/dockade/secrets/` | MCP client credentials (`MCP_SECRETS`, plaintext default) |
| `~/.config/dockade/git-secrets/` | the git service's tokens (`GIT_SECRETS`, plaintext default) |
| `~/.config/dockade/secrets-store/` | opt-in age-encrypted MCP credentials and, in `git/`, git tokens (`make secrets-init`, unlocked to `$XDG_RUNTIME_DIR/dockade/secrets` and `$XDG_RUNTIME_DIR/dockade/git-secrets`) |
| `~/.config/dockade/mcp-local/` | a folder per MCP server outside the catalogue, each holding a copy of `mcp-local.example.yml` |
| `~/.config/dockade/claude/`, `opencode/`, `agy/` | your own additions to that tier: `CLAUDE.md` for claude, `AGENTS.md` for opencode and agy — see *Your own instructions*; `settings.json` for claude and agy, `opencode.json` for opencode — see *Your own settings*; `Dockerfile` — see *Your own tools in the image* |

If the legacy `~/.config/dockade/plugins` or `~/.config/dockade/marketplaces` path
is present, `./run-claude-sandbox.sh` refuses to launch and prints the command
to move it under `~/.config/dockade/claude/` (or asks you to merge and remove
the old path if both exist).

Durable per-machine config lives **outside this repo** on purpose: a sandbox
pointed at dockade as its workspace bind-mounts this tree read-write, so anything
configured from inside it is agent-writable — and what decides which code loads
into the agent must not be. `XDG_CONFIG_HOME` is honoured; `DOCKADE_CONFIG_HOME`
overrides the lot. Per-launch overrides: `SANDBOX_MARKETPLACES_DIR` (host path;
when set explicitly, a missing directory is a launch failure rather than a shrug),
`SANDBOX_MARKETPLACE_STALE_DAYS` (days before an unfetched or old-fetch NOTE fires;
default `14`, `0` turns off the age check; malformed refuses launch),
and `SANDBOX_PLUGINS` (the id list, comma- or space-separated).

## Encrypted MCP secrets and git tokens (opt-in)

By default, MCP server credentials rest as `0600` JSON files under
`~/.config/dockade/secrets/`, and the git service's tokens as `0600` files under
`~/.config/dockade/git-secrets/`. To keep both passphrase-encrypted at rest with `age`
and decrypted into a `tmpfs` (`$XDG_RUNTIME_DIR/dockade/secrets` and
`$XDG_RUNTIME_DIR/dockade/git-secrets`) only while the stack runs:

```bash
# 1. Initialize once (needs `age` and `age-keygen` on PATH).
#    Prompts for a passphrase for identity.age and imports any secrets/*.json and *.expiry,
#    and any git-secrets/*.read and *.write (refusing one that is not a single-line token):
make secrets-init
#    Verify the imported files, then delete plaintext ~/.config/dockade/secrets/*.json
#    and ~/.config/dockade/git-secrets/*.

# 2. Unlock once per boot or login session (requires a tmpfs XDG_RUNTIME_DIR):
make secrets-unlock
make up

# 3. Add or rotate a secret without re-entering the passphrase (updates the
#    unlocked tmpfs copy too; for server `tasks`, follow with `make tasks-down tasks-up`).
#    Pass optional EXPIRES= (ISO 8601 or epoch seconds) or IN= (e.g. 55m, 1h) to record
#    the credential's expiry in <server>.expiry in the same step:
printf '{"token":"..."}\n' | make secrets-set SERVER=mcp-github IN=55m

# 4. Record or clear a credential expiry without rewriting a secret (also works for
#    plaintext secrets and `type: none` servers that hold their own token):
make credential-expiry SERVER=mcp-github EXPIRES=2026-12-26T12:00:00Z
make credential-expiry SERVER=mcp-github CLEAR=1

# 5. Add or rotate a git token, also without the passphrase (OWNER in lowercase), then
#    delete the file, which holds it in clear:
make git-token-set OWNER=acme KIND=read < token-file
```

- **A store made before it held git tokens:** `make up` refuses until one more
  `make secrets-unlock`, and `make secrets-perm-check` then names each plaintext token
  to store with `make git-token-set` and remove. Until a token is stored, fetches of
  that owner's private repos fail.
- **Re-unlock:** running `make secrets-unlock` while the stack is already bound to
  the current tmpfs epoch leaves running containers untouched; after a reboot or logout
  (when `$XDG_RUNTIME_DIR` was wiped), the new epoch recreates `tool-gateway`,
  `tasks` and `git-service` cleanly (and copies any `<server>.expiry` files into tmpfs).
- **Remove a secret:** delete `~/.config/dockade/secrets-store/<server>.json.age`
  and `$XDG_RUNTIME_DIR/dockade/secrets/<server>.json`, and clear any recorded expiry
  with `make credential-expiry SERVER=<server> CLEAR=1` (unlock does not remove a
  tmpfs `.expiry` whose store copy was deleted by hand). A git token is
  `~/.config/dockade/secrets-store/git/<owner>.read.age` and
  `$XDG_RUNTIME_DIR/dockade/git-secrets/<owner>.read`.
- **Back up `identity.age` and `recipient`:** losing `identity.age` or forgetting
  its passphrase loses every encrypted secret.
- **Opt back out:** restore plaintext `<server>.json` files into
  `~/.config/dockade/secrets/` and `<owner>.read` and
  `<owner>.write` files into `~/.config/dockade/git-secrets/` (mode `0600`), and remove
  `~/.config/dockade/secrets-store/`.

## The git service

`make up` also starts `git-service`, a git server for github.com repos on `sandbox-net`
(`http://172.30.0.12:8120/github.com/<owner>/<repo>`). Each fetch asks the control
plane about the repo, which raises a card on the approval page unless a rule or lease
already decides it, and the service fetches from GitHub through the egress proxy as a
client class of its own, `git`. A push is held for you, unless a push rule covers it
(below). Every host but github.com is refused with a message git prints; Git LFS is
refused too, and git-lfs prints its own generic
authorization error instead of the reason. A governed sandbox launched while it runs
is pointed at it: its boot rewrites every `https://github.com/`, `git@github.com:` and
`ssh://git@github.com/` remote to the service in `/etc/gitconfig`, so `git fetch` on an
SSH-remote checkout works there. The rewrite is a convenience, not the boundary: a
fetch that steps around it is held by the proxy like any unknown host, unless a rule or
lease for class `sandbox` decides it (in `antigravity-sandbox`, `NO_PROXY` bypasses
`github.com` by default, so a rewrite-skipped or service-less fetch fails locally at
DNS instead unless overridden — still failing closed). A service started after the sandbox goes unused
until the sandbox is relaunched.

- **Allow your own repos ahead** with a repo rule. Claude Code fetches the default
  branch when it creates a worktree, giving up after a few seconds for the cached ref,
  so a repo with no rule is left with a card nobody asked for, and every allowed fetch
  into the workspace moves your host checkout's remote-tracking refs at once.

- **The first fetch waits on two cards in turn:** the repo card, then an egress card
  for `github.com` from client class `git`. Together they can outlast the agent's
  default shell timeout, so write the `github.com` rule for class `git` ahead in the
  approval page's rules view. Answered on its card, give it a lease or a standing
  rule, not allow-once: allow-once releases one connection, and every later request
  of the fetch raises another card. The repo card has no allow-once at all.
- **A `WebFetch` card is different:** it is an egress card for client class `sandbox`, and
  the `WebFetch` gives up after about 30 s without data, while the control plane keeps
  holding its request. An allow-once given after that is spent on the abandoned request,
  unless a retry is already waiting on the card. A lease or a standing rule covers the
  next retry (`NOTES.md`, "WebFetch on a held host fails after 30 s without data, and so
  does its retry").
- **Private repos** need a read token for their owner, one line in
  `~/.config/dockade/git-secrets/<owner>.read`, the owner in lowercase (`0600`; the directory `0700`, which
  `make up` makes). A fine-grained, read-only token limited to the repos you choose is
  the boundary. It is read on each request, so rotating it needs no restart, and it is
  mounted into the git service alone. With the encrypted store above, store it with
  `make git-token-set OWNER=<owner> KIND=read` instead. Public repos need none.
- **To let agents push,** store a write token for the repo's owner, one line in
  `~/.config/dockade/git-secrets/<owner>.write`, as for `.read` (`make git-token-set
  OWNER=<owner> KIND=write` with the encrypted store). A fine-grained token with
  Contents read and write, limited to the repos you choose, is what bounds where a push
  can reach. With no such file every push is refused. Fetches never use it; the two files
  may hold the same token.
- **The token's Workflows permission cuts both ways.** Without it GitHub rejects every
  push that changes `.github/workflows`, in every repo the token covers and even one you
  allowed on a card: those are yours to push. It can also reject a new branch that is
  only behind a workflow change on `main`: seen once, and a rebase onto `main` cleared
  it. With it, a pushed branch can edit a workflow file, so leave it off where a push
  rule stands.
- **Each push waits on its own card,** showing the branch, the old and new SHA, whether
  it is a force, the commits and the diffstat, and answered for that push alone, unless
  a push rule covers it. No repo rule and no lease allows one. `main`, the default
  branch, tags and deletions are refused with no card. So is any push to a SHA-256 repo,
  which is not supported (the push mirror is SHA-1), though fetches from one work. A
  push that changes a very large number of files (about 50,000 to 100,000, by path
  length), or any file in a directory of a similar size or larger, can be refused with
  no card. An allowed push lands even if the agent's command has ended meanwhile, and
  how it ended is in the record under the card's id. A push needs the repo's fetch
  allowed too, so a first one can wait on three cards, the two above and then its own:
  write the repo rule and the `github.com` rule ahead. An allow-once for `github.com`
  can raise another card after you allowed the push, and unanswered, the push fails.
- **A push rule lets new task branches through with no push card.** Add one on the
  approval page's Policy tab, for one exact repo and one client class. It covers a push
  from that class that creates a new `task-…` branch there, whichever sandbox of the
  class makes it. After `task-` only lowercase letters, digits and hyphens count, so
  `task-12_fix` gets a card. An update of a branch, forced or not, and a branch of any
  other name still wait on a card. The repo rule and the `github.com` rule above are
  still needed, or the push can wait on those cards. Before adding one, check what
  dockade cannot:
  - every credential a workflow holds while it runs a branch's or a PR's code is
    read-only, since that code can read it;
  - the owner's write token lacks the Workflows permission, so a pushed branch cannot
    edit a workflow file to choose its triggers, permissions or secrets.

  On a public repo a push publishes: anything a sandbox of the class can read may end up
  there with nobody asked. If PR creation is allowed at the gateway, the merge is the
  next time you are asked. Revoking the rule, on the same tab, brings the card back.
- **A repo's first push copies its branches** into the `dockade-git-mirror` volume,
  which is slow for a large one. The volume is a cache: once the `git-service` container is
  removed (Docker keeps a volume while even a stopped container uses it) it can be
  deleted, and the next push fills it again.
- **After a reboot, a locked store stops every fetch and push,** public repos included: the
  service's token directory is gone and it does not start until `make secrets-unlock`.
  The same holds if it is restarted while the store is locked. A logout that removes
  the directory leaves a running service up, but private fetches can fail until the
  next unlock.

## Layout

```
dockade/
  README.md                 # this file
  CONTRIBUTING.md           # how to build, test and submit a change
  AGENTS.md                 # invariants + conventions for working in the repo
  CLAUDE.md                 # @AGENTS.md + rules specific to Claude Code's harness
  DESIGN.md                 # architecture, topology, and rationale (read this)
  NOTES.md                  # lab notebook: measurements, hardware behaviour, dead ends
  SECURITY.md               # how to report a boundary bypass; the accepted-risk ceiling
  LICENSE, NOTICE           # Apache-2.0
  Makefile                  # task entry points (a launch target per tier, make check)
  ruff.toml, .yamllint, .hadolint.yaml, .shellcheckrc   # pinned linter configs (make check)
  .github/workflows/        # CI: lint + consistency + tests + image builds and refusals (make check)
  docker-compose.yml        # shared infra, and optional services behind profiles
  mcp-servers.yml           # MCP server catalogue (one container + profile per server)
  mcp-local.example.yml     # an MCP server outside the catalogue, as a project of its own
  run-claude-sandbox.sh     # tier 1: build + launch a Claude sandbox (one or many)
  run-antigravity-sandbox.sh  # tier 1: build + launch an agy (Antigravity CLI) sandbox
  run-opencode-sandbox.sh   # tier 2: build + launch an opencode/local-LLM sandbox
  sandbox-lib.sh            # launcher plumbing shared by every tier
  secrets-store.sh          # opt-in age store + tmpfs unlock for MCP secrets and git tokens
  control-plane/            # governance authority BACKEND (agent cannot reach it)
    Dockerfile              #   FastAPI over SQLite; internal nets only, fully internal
    app.py                  #   the process: the listeners, which surface each
                            #   serves, the bind guard, boot, entry point
    api_authorize.py        #   POST /authorize — the egress proxy's question (authorize-net)
    api_tool.py             #   /tool/* — the gateway's bridge (tool-authorize-net)
    api_git.py              #   POST /git/authorize and /git/push — the git service's bridge
                            #   (git-authorize-net)
    api_approvals.py        #   the queue and resolve — the endpoint that grants
    api_egress.py           #   standing egress rules, and leases
    api_repos.py            #   standing repo and push rules for the git surface, and leases
    api_mcp.py              #   MCP servers and tool rules
    api_export.py           #   whole-policy JSON export across every surface
    api_views.py            #   the audit record, the UI's settings, /status — grants nothing
    provenance.py           #   who performed a privileged act, for the record
    env_numbers.py          #   every numeric setting, checked against its range
    store.py                #   SQLite — schema, the audit write, the policy seed
    store_backup.py         #   the store copied out and put back, for make backup and
                            #   make restore
    audit_prune.py          #   old audit rows and call tokens deleted, for make
                            #   audit-prune
    audit.py                #   the read side: the folded glance, the paged record,
                            #   and the filters both share
    policy.py               #   what a rule pattern matches; peer address -> client
                            #   class; (host, class) -> allow/deny/hold, and the
                            #   same for a repo
    holds.py                #   the in-process registry a held request blocks on,
                            #   and the holds a git fetch and a git push wait in
    inventory.py            #   what each server exposes, as the gateway last reported it
    ingest.py               #   drains the proxy's, the gateway's and the git service's
                            #   streams into the store — rows and cursor advance in one transaction
    requirements.txt        #   pinned deps (fastapi, uvicorn, starlette) and their resolved closure
    CLAUDE.md, DESIGN.md    #   how to work here; the approval flow's design
  control-plane-ui/         # UI FRONTEND — serves the UI + reverse-proxies the API
    Dockerfile              #   FastAPI + httpx; control-ui-net (loopback) + control-net;
                            #   built from the root, for ui-common/
    app.py                  #   static UI at / + streaming reverse proxy to the backend,
                            #   and the address of the tasks UI for the header's link
    app.js                  #   the approval console's entry: mounts the surfaces, and holds
                            #   the tabs, the polls and the config read — a file so the CSP
                            #   can say script-src 'self'
    audit.js                #   the record as browsed: what a row says, how rows fold, the
                            #   filters and their query, the pager, coverage and outage summaries
                            #   — and the decisions view itself, which start() mounts
    dom.js                  #   the one way markup reaches the page: html, a template tag
                            #   that escapes every value, and setHtml, its only sink
    egress-rules.js         #   what creating, editing or revoking a standing rule is about
                            #   to do, said before the click — and the Policy view itself,
                            #   which start() mounts
    git.js                  #   standing repo and push rules, and live repo leases
                            #   — Policy tab section and Approvals strip, which start() mounts
    grants.js               #   live tool grants as shown: claimable grants and running calls
                            #   from every push — and the strip itself, which start() mounts
    holds.js                #   the pending queue's decisions: what a push changes, when a
                            #   card may go, how a countdown reads, how an arrival is announced
                            #   — and the desktop notifications and the cards themselves,
                            #   up to the resolve, which start() mounts
    leases.js               #   timed grants as shown: the button label, each lease's countdown,
                            #   sibling hosts folded into one line — and the live leases
                            #   table itself, which start() mounts
    mcp.js                  #   the MCP surface from the form: what a server registration
                            #   records, the tool picker, what a tool rule will do — and
                            #   the Tools tab itself, which start() mounts
    payload.js              #   a tool ask's payload and held result, and an egress card's long
                            #   URL, as the operator sees them — imported by holds.js
    policy-export.js        #   whole-policy JSON download across the Policy and Tools tabs
    provenance.js           #   who acted, cut to what a table cell can hold
    saturation.js           #   hold-cap pressure: when requests are being refused unheard,
                            #   and what dismissing it acknowledges — and the banner itself,
                            #   which start() mounts
    status.js               #   what each polled table says about itself: its sentences for
                            #   empty, stale, or not yet loaded
    stream.js               #   the SSE feed, bounded reconnect, silence watchdog, outage notice,
                            #   and the traffic-light lamp and favicon they drive
    index.html              #   static shell + styles for the SSE approval console
    CLAUDE.md, DESIGN.md    #   how to work here; the browser boundary and the page's mechanics
    requirements.txt        #   pinned deps (fastapi, uvicorn, httpx, starlette) and their resolved closure
  tasks-ui/                 # TASKS UI — the operator's page onto the task registry, its own origin
    Dockerfile              #   FastAPI + httpx; tasks-ui-net (loopback) + tasks-operator-net,
                            #   behind the registry's profile; built from the root, for ui-common/
    app.py                  #   static page at / + the relay to the registry's operator
                            #   listener, and whether the registry answers
    app.js                  #   the page's entry: mount, ask, poll while it answers
    tasks.js                #   the work list, its not-running state, agent prose with
                            #   hidden characters spelled out
    moves.js                #   the page's writes on tasks and notes: what each sends,
                            #   which a task or note offers, and what a lost answer came to
    repos.js                #   the Repos view: the repo list's writes, what each sends,
                            #   and what a lost answer came to
    claims.js               #   the Claims view: live claims, and lapsed ones with the
                            #   session to resume
    diff.js                 #   what changed between two plans, word by word
    markdown.js             #   agent markdown as tokens: the subset the page draws, the
                            #   rest kept as typed
    index.html              #   static shell + styles
    CLAUDE.md, DESIGN.md    #   how to work here; the relay's table, the not-running state,
                            #   how prose is spelled
    NOTES.md                #   the evidence behind the page's decisions
    requirements.txt        #   pinned deps and their resolved closure, held equal to the approval UI's
  ui-common/                # what every UI shares, copied in beside its own files
    guards.py               #   the browser guards, the security headers, the port, bind
                            #   and peer checks a UI starts with
    escape.js               #   non-ASCII spelled `\uXXXX`, as JSON writes it, and the
                            #   hidden-character set both pages spell
    list-status.js          #   empty, stale or not yet loaded: one decision, one renderer;
                            #   and which of a list's overlapping reads is used
    time.js                 #   timestamps as the page shows them
  tool-gateway/             # MCP GATEWAY — governed tool capability; Claude's `--mcp-config` points at it
    Dockerfile              #   FastAPI + uvicorn; triple-homed, no egress leg
    app.py                  #   the bind guard, liveness, and the agent's MCP endpoint
    gateway_settings.py     #   the numeric settings, each checked against its range at start
    protocol.py             #   the MCP wire: JSON-RPC in, JSON-RPC out, no I/O
    agent_modern.py         #   the same wire for a client on MCP revision 2026-07-28
    modern.py               #   that revision's names, and a request to a server that speaks it
    surface.py              #   which tools the agent is shown, and under what name
    execute.py              #   authorize, then run tool calls
    held.py                 #   results of calls run before their card, held until a human answers
    call_tasks.py           #   held calls a client follows as MCP tasks, and their results
    discovery.py            #   dials each server, reconciles against policy, pushes the inventory
    sessions.py             #   which servers need an MCP session, discovery's session with each,
                            #   and which speak revision 2026-07-28
    outcomes.py             #   how each call ended — the gateway's own audit stream
    CLAUDE.md, DESIGN.md    #   how to work here; what the agent is shown, and what runs
    requirements.txt        #   pinned deps and their resolved closure, held equal to the control plane's
  task-registry/            # TASK REGISTRY — the work list agent sessions and the operator share
    Dockerfile              #   FastAPI + uvicorn; mcp-net + tasks-operator-net, behind a profile
    serve.py                #   the port and bind checks, then both listeners in one process
    taskdb.py               #   SQLite — schema, the write transaction, the history every write leaves
    tasks.py                #   fields, states, parent and blockers; the plain writes
    claims.py               #   a claim's token, expiry and footprint; the plain claim writes;
                            #   the claims that lapsed with nothing after them
    notes.py                #   a note's bounds, the plain write, the shape a note is read in
    plans.py                #   a plan's parts and caps, its decisions and their answers,
                            #   the plain writes, the shape each is read in, overlaps
    reads.py                #   what any surface may read; nothing here writes
    agent_moves.py          #   what an agent may do: propose, edit a proposal, work a
                            #   claim, hand in a plan or the work, add a note
    agent_tools.py          #   the tools an agent sees: descriptions, schemas, the
                            #   argument check
    agent_api.py            #   the agent listener: MCP for the gateway, behind its secret
    operator_moves.py       #   what only the operator may do or see: any edit, any move,
                            #   approve a plan, answering its decisions, break a claim,
                            #   hide or handle a note, the repo list;
                            #   the history, the inbox, every claim
    operator_api.py         #   the operator API: those moves and the reads as JSON over
                            #   HTTP, for the UI to relay to
    backup.py               #   the store copied out and put back, for make backup and
                            #   make restore-tasks
    export.py               #   a backup as markdown, for reading without the server
    CLAUDE.md, DESIGN.md    #   how to work here; who writes what, and why
    requirements.txt        #   pinned deps and their resolved closure, every pin held equal to the control plane's
  policies/                 # seed policy config (loaded into the control plane)
    egress-allowlist.txt    #   default-deny seed for the control plane's egress policy store
  proxies/                  # governed data-plane services (one dir per proxy)
    egress/                 # CONNECT-level egress proxy: control-plane client
      Dockerfile            #   mitmproxy + the policy/audit addon
      addon.py              #   per-connection /authorize + local audit stream
      DESIGN.md             #   the relay guard and the proxy's side of /authorize
    git/                    # GIT SERVICE — git over smart HTTP for github.com, asked per repo and per push
      Dockerfile            #   stdlib Python and git; triple-homed, upstream through the proxy as class `git`
      app.py                #   routes, the question to /git/authorize, a fetch's pass-through upstream
      push.py               #   a push: the mirror, the pre-receive hook, the push upstream, its result line
      shared.py             #   what both do: ask the control plane, read a token
      DESIGN.md             #   refusal shapes, which refusals are audited, the push half, the normaliser's copy
  sandbox-common/           # shared by every tier: ONE boundary implementation, dotfiles, instructions
    entrypoint.sh           # root: firewall + config, then drops to non-root
    init-firewall.sh        # default-deny egress firewall (governed/local/standalone)
    boundary-check.sh       # on-demand smoke test of the containment boundary
    operator-instructions.sh # sourced at boot: appends the operator's own instructions to the baked ones
    operator-settings.sh    # sourced at boot: merges the operator's own settings over the baked ones
    credential-names.sh     # sourced: the names that look like a credential, warned on, never refused
    statusline.sh           # the Claude and agy tiers' sandbox-indicator status line
    git-hook.sh             # tier 1 only: every git hook; scans a commit for secrets, runs the repo's own
    gitconfig               # tier 1 only: /etc/gitconfig, pointing git at that hook
    dotfiles/               # shared .bashrc / .gitconfig / .inputrc / .vimrc, baked into every tier
    instructions/           # the agent instructions' shared fragments (every-tier/, cloud-tier/, bashrc-shell/, open-stdin-shell/, pipx-yamllint/), in no image
      render.py             #   make instructions: each <tier>/instructions.md to the file it names
  claude-sandbox/           # TIER 1 image — Claude, governed egress
    Dockerfile
    tier-setup.sh           # tier hook: materialize Claude user settings, the operator's merged over them
    claude-wrapper.sh       # the `claude` on PATH: adds --mcp-config and this launch's --settings
    user-settings.json      # baked template, materialized to /config each boot
    instructions.md         # source of user-CLAUDE.md: its header, includes, own text and vocabulary
    user-CLAUDE.md          # the agent's user-scope instructions, rendered; installed the same way
    dotfiles/               # .bashrc.tier — tier-1 shell hook (claude-yolo alias)
  antigravity-sandbox/      # TIER 1 image — agy (Google's Antigravity CLI), governed egress
    Dockerfile
    tier-setup.sh           # tier hook: agy's settings, the gateway entry, the instructions
    agy-wrapper.sh          # the `agy` on PATH: exports DOCKADE_SESSION_ID per launch
    settings.json           # baked agy settings, materialized to the config volume each boot
    instructions.md         # source of user-AGENTS.md
    user-AGENTS.md          # tier-1 capability facts for agy, rendered; installed as ~/.gemini/AGENTS.md
    dotfiles/               # .bashrc.tier — the agy-yolo alias
  opencode-sandbox/         # TIER 2 image — opencode + local LLM, no egress
    Dockerfile
    tier-setup.sh           # tier hook: materialize the opencode provider config
    opencode.json           # points opencode at the local `llm` service
    instructions.md         # source of user-AGENTS.md
    user-AGENTS.md          # tier-2 capability facts, rendered; materialized to the config dir
    DESIGN.md, NOTES.md     # tier 2 and the local LLM service: rationale, evidence
    dotfiles/               # .bashrc.tier — tier-2 shell hook (oc alias, distinct prompt)
  metrics/                  # make metrics: where size and complexity sit, ranked; a map, not a gate
    report.py               #   the report: per component, file and function (scc and lizard)
    tools.lock              #   lizard and its closure, pinned with hashes; scc is pinned in the Makefile
  tests/                    # dependency-free unit tests for the governance logic, and the images' refusal and tunnel cases (make check)
  .metrics-tools/           # make metrics's installed tools (gitignored)
  .test-deps/               # the services' Python packages, installed by make ui-test (gitignored)
  models/                   # GGUF weights for the local LLM (gitignored)
```

## Roadmap

The target architecture (see [`DESIGN.md`](DESIGN.md)) is a multi-container setup
with the agent on an isolated network and all meaningful capability exposed through
governed data-plane services. The governance half is built: the egress proxy, the
control plane with its approval UI, the MCP gateway, and the git service's fetch and
push.
Of the paved road's enablement half, the tier-1 images scan each commit for secrets
(mistake-prevention, which `--no-verify` skips). Still ahead are **skills and the other
quality-gate hooks** in the image and a **pull-through package cache**, beside the rest
of the governed git path. Which step is
which, and what each one landed, is one table:
[`DESIGN.md` → "Status"](DESIGN.md#status).

## Documentation

- [`DESIGN.md`](DESIGN.md) — architecture, topology, threat model, and the
  rationale behind every decision. Start here to understand *why*.
- [`NOTES.md`](NOTES.md) — the lab notebook: measurements, hardware behaviour,
  and dead ends. Evidence for what `DESIGN.md` decides.
- [`opencode-sandbox/DESIGN.md`](opencode-sandbox/DESIGN.md) and
  [`opencode-sandbox/NOTES.md`](opencode-sandbox/NOTES.md) — the same pair for tier 2
  and the local LLM service, the one consumer of each.
- [`control-plane/DESIGN.md`](control-plane/DESIGN.md) — the control plane's half of the
  approval flow: how a card grants, holds under load, the audit views, standing policy,
  and why the tool surface gets tables of its own but shares the queue.
- [`control-plane-ui/DESIGN.md`](control-plane-ui/DESIGN.md) — the approval page: its
  browser boundary, how it keeps a failing state visible, how it shows a tool payload,
  and its tests.
- [`proxies/egress/DESIGN.md`](proxies/egress/DESIGN.md) — the egress proxy: what its
  relay guard refuses whatever policy says, and how it asks the control plane.
- [`proxies/git/DESIGN.md`](proxies/git/DESIGN.md) — the git service: what it serves,
  the shape of each refusal so that git prints it, and which refusals are audited.
- [`tool-gateway/DESIGN.md`](tool-gateway/DESIGN.md) — the MCP gateway: which tools the
  agent is shown and under what name, what must hold before a call runs, and the rule
  for tools of its own.
- [`AGENTS.md`](AGENTS.md) — the invariants that must never be violated and the
  conventions for working in this repo.
- [`CLAUDE.md`](CLAUDE.md) — imports `@AGENTS.md` and adds rules specific to Claude
  Code's harness.
- [`SECURITY.md`](SECURITY.md) — how to report a boundary bypass, and — worth
  reading first — which weaknesses are already known, both the ones consciously
  accepted and the ones still open.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to run the gate, what the tests and
  commit messages are expected to look like, and the licensing position (no CLA).

## License

Licensed under the [Apache License 2.0](LICENSE) — use, modify and redistribute
freely, including commercially, keeping the copyright and license notices. Source
files carry `SPDX-License-Identifier: Apache-2.0` so automated license scanners can
read them without parsing this file.

**Read the warranty disclaimer as meaning it.** This is a security boundary with a
documented ceiling, not a guarantee: [`DESIGN.md`](DESIGN.md) is explicit about what
containment here does *not* cover — notably that the read-write workspace bind mount
is a delayed path to host execution, that `WebSearch` runs server-side and cannot be
seen by the proxy, and that no Claude Code settings file is an enforcement boundary.
Understand those before trusting it with anything that matters.
