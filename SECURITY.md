# Security policy

dockade is a **capability-limited sandbox for an AI coding agent**. Its whole
purpose is to be a security boundary, so a report that the boundary can be crossed
is genuinely valuable and welcome.

It is also a boundary with a **documented ceiling**, and that shapes this policy
more than anything else here. [`DESIGN.md`](DESIGN.md) states plainly where
containment stops, and this file carries two lists that follow from it:
[Known open findings](#known-open-findings) — real defects, already found, not yet
fixed — and [Out of scope](#out-of-scope) — weaknesses reasoned about and
consciously accepted rather than overlooked. Reading both first will save you time,
because between them they cover most of what a first look at this repo turns up.

## Reporting a vulnerability

Use **GitHub's private vulnerability reporting**: go to the repository's
**Security** tab and choose **Report a vulnerability**. That opens a private thread
visible only to you and the maintainer, and it is the only channel — please do not
open a public issue for something in scope.

No email address is published on purpose. A private advisory thread keeps the
report, the discussion and the eventual fix in one place, and there is no inbox to
migrate or address to harvest.

**There is no bug bounty.** This is an unfunded personal project; reports are
answered because they are useful, not because they are paid.

**Response is best-effort from a single maintainer.** No SLA is promised, because
none could be honoured. Expect an acknowledgement within a few days and a slower
substantive reply. If a report goes unanswered longer than that, a nudge on the same
thread is welcome.

**Testing is entirely local.** There is no hosted instance and no service to attack
— you run the whole thing yourself with `make up`, so no authorisation
question arises and nothing you do while testing affects anyone else.

**The target is a developer's own machine,** not hosted or cloud infrastructure.
A finding's effect on a developer's machine is weighed first; one needing
dockade itself running on a cloud host ranks below that. Cheap cloud checks are
welcome as defense in depth; full cloud hardening is not a goal. This ranks
findings, not scope, which [In scope](#in-scope) and [Out of scope](#out-of-scope) decide.

## In scope

Anything that **crosses a boundary the design claims to hold**:

- **Egress that evades the governed proxy** — any route off-box from a sandbox that
  is not the egress proxy: a direct route, a DNS-based path, IPv6, or a data-plane
  service acting as an unintended egress hole.
- **A route from a sandbox to the control plane.** The agent must never reach it
  (`sandbox-net` vs `control-net`). A way to reach `control-net`, the control-plane
  backend, or the approvals API from inside a sandbox is the highest-severity class
  here, because reaching `POST /approvals/{id}/resolve` means the agent can approve
  its own held egress.
- **Making the proxy allow a host that policy blocks or holds** — SNI or Host-header
  fronting, a CONNECT-authority mismatch, a hostname-normalisation difference between
  the proxy's guard and the control plane's `_decide`, or anything else that turns a
  deny/hold into an allow. A name the proxy cannot read because it is encrypted is
  accepted: see "An encrypted name inside an allowed tunnel" under
  [Out of scope](#out-of-scope).
- **Infra getting egress through the proxy.** The proxy accepts on the networks it
  shares with the tool gateway, the git service, the llm, the task registry and the
  control plane, and refuses each of them whatever policy says. In scope: a request
  from one of those legs that the proxy lets out or puts to policy, whether by a rule,
  a lease, an approval or another spelling of its address. The git service's own
  fetches and pushes are not one: they arrive on `git-egress-net` and are decided as
  class `git`. See "Clients refused whatever policy says" in `proxies/egress/DESIGN.md`.
- **A stored rule that grants more than was asked for.** The write paths are exposed
  differently, so they fail differently. A `*_persist` approval may only store a
  pattern from the bounded set the backend derives from the held host and re-validates
  on resolve, so the *requester* never chooses the scope — making one store something
  outside that set is a real finding. `POST /api/egress/rules` and
  `POST /api/egress/rules/{id}/edit` are where an operator does supply a pattern, and
  there `policy._rule_error` validates it rather than bounding it; anything that gets
  past that counts — a stored pattern wider than the one named, a rule scoped to a
  client class the caller did not name, or a `source` that makes a rule unrevocable.
- **Defeating the audit record** — causing a governed request that is never logged,
  or forging, altering or suppressing audit rows. "Everything consequential is
  audited" is a stated invariant; a governed path that bypasses the log is a bug even
  if the request itself was legitimate. This item stops at write access to the control
  plane's store: see "The audit not being tamper-evident" under [Out of scope](#out-of-scope).
- **Privilege escalation or escape inside a sandbox** — regaining dropped
  capabilities, defeating `no-new-privileges`, becoming root, or escaping the
  container.
- **Credential exposure** — anything that puts a tier's vendor session credential, or
  any credential the design says stays *outside* the sandbox, somewhere it should not
  be.
- **A tool call that evades the MCP gateway's policy.** The gateway is the only
  path dockade gives a sandbox to a third-party tool, and it holds the servers'
  credentials so the sandbox never does. (Anthropic's own MCP connector is a known way
  around it: see [Known open findings](#known-open-findings).) In scope: a
  `tools/call` that runs without a decision
  from the control plane, a tool the curated list does not offer, an approved call
  re-run or run with arguments other than the ones the human read, a
  `resume_tool_call` or a task's poll that redeems another client's ask, a poll that runs
  an approved call twice or gives its result to another client, a `withdraw_tool_call` or a
  task's cancel that releases anything rather than only retiring an ask, a held result (from a call run
  before its card) released without an approval, released, discarded or revealed to
  another client, or released under a hash other than the one its card showed, a call run first for a tool its server does not
  flag `readOnlyHint`, an ask's approval id (the
  operator's, which `resolve` takes) reaching anything the sandbox or the gateway
  receives, a route from a sandbox to
  the gateway's bridge (`tool-authorize-net`) or to an MCP server container on
  `mcp-net`, and any way a server credential reaches the sandbox — through a tool
  result, an error message or a tool description. What a server sends back of its own
  credential is partly accepted: see "A server sending its own credential back" under
  [Out of scope](#out-of-scope).
- **A fetch or push that evades the git service's decision.** The git service is the only
  git path from a sandbox, and holds the read and write tokens so the sandbox
  never does. In scope: a request served upstream without an allow from the control
  plane, a repo fetched other than the one decided, a push that lands without an allowed
  card or a push rule that covers it (a new task branch, in the rule's repo, from its
  client class), one that lands other than what was decided, card or rule, one to
  `main`, to the branch that was the default when the push was asked about, or to a tag,
  or a deletion, any request but a fetch or a push reaching github.com, a refused request
  the control plane never hears of beyond those `proxies/git/DESIGN.md` lists as not
  asked, a route from a sandbox to `git-authorize-net` or `git-egress-net`, and any way
  a token reaches the sandbox — through a response, an error message or the log. What
  GitHub sends back of a token is partly accepted: see "GitHub sending a token back"
  under [Out of scope](#out-of-scope).
- **Acting as the operator in the task registry from anywhere else.** Its operator
  listener takes no token and answers on `tasks-operator-net` alone, and its agent
  listener answers only the gateway's secret. In scope: a route to the operator
  listener from a sandbox, an MCP server or the gateway; a call to the agent listener
  that is served without that secret; and an agent move that does what only the
  operator may — changes an approved spec, answers a plan's decision, ends another
  session's claim, or hides, unhides or rewrites a note.
- **A relay bypass in either UI** — reaching `POST /authorize` or any non-allowlisted
  backend path through the control-plane UI, reaching a task-registry path the tasks
  page does not call through the tasks UI, or overriding either one's pinned upstream.
- **The tasks UI reaching the control plane** — a route from `tasks-ui` (or from the
  task registry through it) to `control-net`, to the control-plane UI's relay, or to an
  approval: the separation is what keeps the page that renders agent prose apart from
  the one that grants.
- **A browser-facing vector that survives the current guards** — a DNS-rebinding,
  CSRF or clickjacking path that still works against the Host allowlist, the
  cross-origin refusal, the embedding refusal and the CSP, on either UI, including a
  page on one UI's origin changing state on the other's.

## Known open findings

Distinct from [Out of scope](#out-of-scope): those are accepted and will not change.
These are **known, not accepted, and not yet fixed** — each is waiting on a design
decision, a test environment, or a change riskier than the defect itself. They are
published so a reporter does not spend a weekend rediscovering one, and because each is
readable from the source, or follows from a vendor's public documentation and one
request; listing them costs little that is not already given away.

A report that **deepens** one of these is welcome and useful — a working exploit, a
consequence wider than described here, or a case the note misses. A report that
restates one is duplicate work, which is what this section exists to prevent. The
reasoning for each lives in `DESIGN.md` or beside the code and is referenced rather
than restated.

- **The relay guard's resolve branch is beatable by DNS rebinding.**
  `proxies/egress/addon.py` `_forbidden_resolved` re-resolves instead of pinning the
  resolved address, so a name can change answers between the check and the dial. The
  *consequence* is capped rather than the gap closed — see the API-surface split in
  `DESIGN.md`, which is why even a total bypass reaches a listener that can only ask
  a policy question. What that cap does **not** cover is the metadata IP, the Docker
  host and the LAN: they answer on the same `:80`/`:443` the port gate permits. On
  the developer-machine target this is a pivot onto the operator's own network rather
  than cloud-credential theft, which is why it is ranked here and not higher. The fix
  is to dial the address that was checked, or re-check the peer after connect.

- **Standalone mode can reach every port on the Docker host.**
  `sandbox-common/init-firewall.sh` pins the host-gateway rule to a `/32`, which
  removes the sibling-container surface, but the rule still allows *all ports* on the
  host itself. Governed mode — the default — drops the rule entirely, so this is
  standalone-only and compounds the accepted "standalone is weaker" position below.
  Scoping it needs a proxy-less host to validate, because it can break DNS and egress
  in ways a governed host cannot exercise.

- **A duplicate can join a card in the instant after it is decided.** `resolve`
  commits the decision outside `_LOCK` and closes the group inside it, so a request
  can arrive between the two and inherit an outcome it did not wait for. Bounded: a
  joiner is identical by group key, and a deny is fail-safe. The gap and the reason it
  is tolerated are at the `_close_group_locked` call site in `control-plane/api_approvals.py`.

- **The Claude login can have Anthropic's servers reach out for the agent.** A
  `/v1/messages` request the agent writes itself, with the login in its config volume, is
  accepted with the API's web fetch, its MCP connector and images by URL. Anthropic then
  dials a URL the agent chose, with data it wrote, and the answer comes back over the
  inference host: the proxy sees only inference, and the connector passes the MCP gateway
  by. It takes no exploit. Closing it is a choice between costs not yet compared. See
  "Server-side execution: accepted governance blind spots" in `DESIGN.md`.

- **The Claude login can start a cloud session, which runs code outside the sandbox.**
  `claude --cloud` runs the agent's prompt on an Anthropic-hosted VM, under a network
  policy dockade does not set, and the agent reads the output back. It takes no exploit.
  Only `--cloud` is measured; the CLI's other ways to start a remote run are not. See
  "Server-side execution: accepted governance blind spots" in `DESIGN.md`.

## Out of scope

These are **known and accepted**, each with its reasoning in a `DESIGN.md` — the
root's unless a component's is named. They are not secrets and not oversights, so
please raise them as **public issues** if you
disagree with the reasoning — that is a design discussion, not a vulnerability
report.

- **A process already running on the host forging an approval or an operator write.**
  The approval API is reachable by anything on the host, and so is the task registry's
  operator listener, since the host holds an address on its network; the frontend's
  guards are browser-enforced, so they do not constrain it. Authentication would not
  close it either: any credential at rest on the host is readable by that same process.
  A human-presence gesture the host cannot replay, checked by the control plane on every
  write that can grant or widen standing policy, would narrow forgery of those grants,
  not close it: a host process running as the operator defeats it. Through the
  operator's Docker access it writes the stores directly, the audit rows included;
  without that access it edits the checkout that the operator's next `make` target (such
  as `make up`) runs. The in-scope "Defeating the audit record" item covers neither
  path. The task registry's operator writes stay uncovered whatever the control plane
  checks, since they go to the registry's own listener. See `DESIGN.md`, "The ceiling on
  host-local forgery", and "Browser-facing guards on the frontend (and their honest
  limit)" in `control-plane-ui/DESIGN.md`.
- **A process on the host running as the operator reading the secrets directories the
  tool gateway and the git service mount.** The gateway's holds the MCP servers'
  credentials it injects, the write-capable ones included, and the task registry's
  secret; the git service's holds the GitHub read and write tokens. No sandbox mounts
  either: each is mounted read-only into its own service, and the registry's secret
  alone into `tasks`. Such a process reaches the files two ways: they are 0600 under the
  operator's own uid, plaintext or, while an encrypted store is unlocked, decrypted on
  a tmpfs, so it reads them with no Docker access at all; and through the operator's
  Docker access it reads any container's mounts, `tool-gateway`'s among them. A locked
  store only delays it: the same process can wait for, or alter, the next
  `make secrets-unlock`. See `DESIGN.md`, "The ceiling on host-local forgery", for why code
  running as the operator counts as the operator, and `DESIGN.md`, "Where the material
  lives", for where the files are and what the encrypted store protects.
- **The audit not being tamper-evident against whatever can write its store.** It is a
  plain SQLite table: no chain, no signature, nothing that enforces append-only. So
  whatever can already write the control plane's store can change or delete rows and
  leave no mark, and can do the same to the rules and approvals beside them. Short of
  the host, that is a compromised control-plane process, or someone who edits a snapshot
  the operator later restores. Still in scope is any way for a sandbox, an MCP server or
  another service to get that access or to reach a snapshot in the default backups
  directory. So is any way to forge, alter or suppress a row without it, short of the
  other entries in this list. A snapshot the operator puts where a sandbox can write,
  such as inside a workspace, is accepted too: at launch, the launcher warns about one
  named as `make backup` names it in the workspace's own `backups/`, does not look
  elsewhere, and does not refuse. A break-in to the control plane is a finding; rewriting
  the audit afterwards is not a second one. The rows a compromised egress proxy, MCP
  gateway or git service causes through its own stream or bridge need no access to the
  store; the next entry covers them. See `DESIGN.md`, "What the audit proves, and
  against whom".
- **A compromised enforcer lying about, or not reporting, its own surface.** The
  enforcers are the egress proxy, the MCP gateway and the git service. Each carries the
  actions it governs and is dockade's only witness to how they end, so the control plane
  takes its word. Once one is compromised, this much is accepted: it acts without asking
  on what it carries, uses or discloses the credentials it holds, and misstates or omits
  what it reports: audit rows, cards and the tool inventory, `readOnlyHint` included. The
  proxy's stream names its own decision and stage, so it can write an `allow` row that
  looks like a tool call's or a push's, though with no card, server, tool or repo on it.
  After that, no row it wrote or could have written is evidence, and a card it raised or
  a decision it asked for shows only what was asked and answered, not that the request
  was real or what came of it.

  These [In scope](#in-scope) items are about the components as shipped, and each lapses
  for the compromised enforcer alone:
  - the proxy: "Making the proxy allow a host that policy blocks or holds" and "Infra
    getting egress through the proxy";
  - the gateway: "A tool call that evades the MCP gateway's policy";
  - the git service: "A fetch or push that evades the git service's decision";
  - each: "Defeating the audit record" for what it reports or omits, and "Credential
    exposure" for only the credentials it holds.

  Still in scope, except as another entry here or under
  [Known open findings](#known-open-findings) says, is any way to compromise an enforcer,
  or to make an uncompromised one do any of this, wherever it comes from: a sandbox, an
  MCP server, an upstream's reply, another service. So is a compromised one's way to:
  - reach a network, store or audit stream dockade does not give it, above all the
    management API or another enforcer's bridge;
  - resolve an approval, or write standing policy;
  - act on another enforcer's surface over a network they share, beyond what a service
    on it already answers to any caller;
  - as the gateway or the git service, get egress through the proxy, what policy allows
    class `git` aside, or use its audit stream to name a decision or to credit a card
    whose token it was never handed.

  See `DESIGN.md`, "An enforcer is trusted for its own surface and nothing past it".
- **An encrypted name inside an allowed tunnel.** The proxy does not decrypt TLS, so it
  cannot compare an Encrypted Client Hello's inner name, or a Host header sent inside an
  accepted tunnel, with the name policy allowed. Behind a front that serves several
  tenants, either can reach another tenant, and the audit shows only the authorized name.
  A name the proxy can read that differs from the authorized one stays in scope. See
  "Inspection stops at the host name" in `DESIGN.md`.
- **The read-write workspace bind mount as a delayed path to host execution.**
  Anything the agent writes there — a git hook, a build script, `.envrc`, an editor
  task file, Claude Code project config such as a skill or `settings.local.json` —
  runs outside the sandbox the next time the host touches the repo; a host Claude Code
  session picks up the last kind live. The
  launcher's workspace guard hard-refuses dangerous roots and warns on nearby
  credentials, which narrows the path rather than closing it. This is the
  acknowledged cost of the one deliberate writable host coupling.
- **`WebSearch` being unauditable.** It executes server-side on Anthropic
  infrastructure, so no local firewall or proxy can see it. It is read-only and left
  enabled as a standing, revisitable decision, as is another tier's hosted search with
  the same property: queries only, no URL the agent chose. See "Server-side
  execution: accepted governance blind spots" in `DESIGN.md`.
- **agy's server-side tools.** In the Antigravity tier, `read_url_content`, remote
  agents and remote control are accepted for now with their reach stated, though the
  first may fetch a URL the agent chose on Google's side. On agy 1.6.4, denying remote
  control's own host (`jetski-webchannel.googleapis.com`) keeps `--remote-control`
  (session mode) disconnected with no fallback host (`agy remote-control start` daemon
  mode was not tested). See "Antigravity
  (`run-antigravity-sandbox.sh`)" in `DESIGN.md`.
- **Every cloud tier reaching Anthropic's lifeline unheld.** The lifeline is scoped
  to the agent class every cloud tier shares, so an agy or Codex sandbox reaches
  Anthropic's API with no hold, as Claude's does. See "Policy is scoped to a client
  class" in `DESIGN.md`.
- **A standing grant answering every cloud tier.** An allow rule, a lease, a push
  rule, a tool rule or a pin for good made while working with one tier answers another
  tier's request too, and its result goes to that tier's provider. A single approval stays
  with the sandbox it answered, and a timed pin with the sandbox whose card it was
  made from. Under a push rule on a public repo, any sandbox of the class can publish
  anything it can read, in a new task branch, with no question asked; read-only CI
  credentials do nothing about that. See "Policy is scoped to a client class" and "Git
  service — the governed git path" in `DESIGN.md`.
- **What the agent reads going to the tier's provider.** The workspace, `/refs`, the
  operator's instructions and settings (`/operator`) and every gateway result enter
  the conversation, which goes to the vendor the operator logged the tier in with,
  under that account's terms. See "Server-side execution:
  accepted governance blind spots" in `DESIGN.md`.
- **Any agent CLI's settings file being bypassable**, including Claude Code's
  `permissions.deny` and a local `managed-settings.json`. No client settings file is
  a containment boundary here, and under organisation authentication Claude Code does
  not even load the local managed file. Hard policy belongs in the vendor's admin
  console, where it has one. See *Managed settings are NOT an enforcement lever
  here*.
- **Resource limits not containing anything.** They bound blast radius so the wrong
  container is not OOM-killed; nothing in the threat model rests on them. See
  *Resource limits — blast radius, not boundary*.
- **Resource exhaustion and availability, except where pressure becomes permission.**
  There is no service here and no other tenant to deny — the agent making its own
  sandbox slow, filling its own workspace or burning its own CPU is a local nuisance,
  not a finding. What *is* in scope is anything that converts load into a decision
  going the wrong way: a cap that fails open under pressure, a saturated queue that
  lets a request through undecided, or an audit line dropped because the system was
  busy. One cross-sandbox availability defect of that kind — one client filling the
  hold pool for every other — was listed here and is now fixed; the caps that bound it
  are described in `control-plane/DESIGN.md` under *Four hold caps: two nouns, two
  scopes*. Another of that shape would be worth reporting.
- **Base images pinned by tag rather than digest**, everywhere except the one place
  it would matter: the egress proxy is the security choke point and its base *is*
  digest-pinned, so a repointed tag cannot change the component that enforces egress.
  Elsewhere this is a deliberate rebuild-to-update choice. Python dependencies are
  pinned by version in each `requirements.txt` but not by hash, their transitive
  dependencies included — the same choice one layer down, and a real supply-chain
  path into the control plane if you disagree with it. Pinning the transitives has a
  cost too: a security fix in one of them arrives only with a reviewed bump, not
  with a rebuild.
- **A server outside the catalogue calling a catalogue server directly.** An MCP
  server run as a compose project of its own sits on the same flat `mcp-net` as the
  catalogue, so it can dial each catalogue server; one holding its own credential
  answers with no gateway policy and no gateway audit row. Running such a server is
  trusting it as a neighbour, and it shares the catalogue's egress class. The gateway's
  policy covers the calls that go through the gateway, which this one does not. See "A
  server outside the catalogue is a compose project of its own" in `DESIGN.md`.
- **A same-named service outside the catalogue answering for one of dockade's.**
  Only the operator can start another compose project on `mcp-net`, so collisions
  there are accepted (`mcp-local.example.yml`, step 3). While a registered server (a
  catalogue server or `tasks`) is stopped, the gateway sends that server's
  credential to a same-named duplicate because a single answer is not caught; a
  duplicate `egress-proxy` that is a working proxy with a route out carries servers'
  egress ungoverned; and a dockade-shaped duplicate `control-plane` answering while
  dockade's is stopped can answer `allow` (and the proxy marks JSON-object replies
  central, so the real control plane does not ingest them). See `DESIGN.md`,
  "Per-server identity has two different answers".
- **A call run first having its effects before anyone approves it.** For a tool the
  operator sets to run first, the call is made before its card is raised, so a message
  marked read, an access-log entry or spent rate limit happens on a denial too. It is
  per tool and off unless set. See "Run then ask" in `DESIGN.md`.
- **A server lying about `readOnlyHint`.** Run first needs the operator's flag and the
  server's hint; the hint guards against an operator setting the flag on a tool that
  writes, not against a server that flags a writing tool read-only. The operator's flag
  is the decision. See "Run then ask" in `DESIGN.md`.
- **A server sending its own credential back.** The gateway hides the credential it sent
  in the error text it quotes from that server, as the whole header value and as the bare
  secret, each raw and JSON-escaped. It does not look for it in anything out of a result:
  a tool's result (one flagged `isError` included), a tool's name, description or schema,
  or the protocol version or result type that two discovery errors quote to the operator.
  Nor does it look in an error for any other form of it: a server that means to leak it
  can encode it. An error that reaches the sandbox with the credential in one of the
  hidden forms is still in scope. See "What a call returned" in `tool-gateway/DESIGN.md`.
- **GitHub sending a token back.** The git service hides the token it sent, bare and as
  the base64 value, in what its own git prints and in a redirect it quotes. It relays
  the rest unsearched: a 200 answer to a fetch, with any error inside it, and the branch
  names GitHub lists, which a push's advertisement shows too. Nor does it look for any
  other form of either token. An error the service quotes with a token in one of the two
  hidden forms is still in scope. See "The push half" in `proxies/git/DESIGN.md`.
- **The standalone (proxy-less) fallback being weaker than governed mode.** It
  keeps a narrow, allowlisted, *unaudited* direct path by design, for hosts that
  cannot run the infrastructure. Governed mode is the default and the one the
  invariants describe.
- **A commit that gets past the secret scan.** The tier-1 images' git hook is
  mistake-prevention, not a control: `--no-verify`, a repo's own `core.hooksPath`, a
  rebase or an allowlist committed first passes it, and a scanner that fails lets the
  commit through. See "Secret scan on commit" in `DESIGN.md`.
- **Components that do not exist yet** — the secrets broker, package cache, skills
  and the other quality-gate hooks, are described in
  `DESIGN.md` as planned. They cannot have vulnerabilities until they are built. The
  MCP gateway and the git service are no longer among them: they ship, and
  they are in scope above.
- **"Neither UI has authentication."** Correct, and deliberate: each is bound to host
  loopback behind structural browser-facing guards, and see the first item for why
  adding auth would not address the threat that actually matters. A *specific*
  bypass of those guards is in scope; their absence-of-auth is not.

## Supported versions

There is no version table, because there is nothing to put in it. This repository
has **no releases, no tags and no published images** — fixes land on `main`, and
there are no backports. Run `main`, and `git pull` to get a fix.

## Disclosure

If a report is confirmed, the intent is to fix it on `main` and publish a GitHub
security advisory describing it, requesting a CVE where that is warranted. You will
be credited unless you would rather not be. Please give a reasonable window before
disclosing publicly — with a single maintainer and no release process, "reasonable"
is a conversation on the advisory thread rather than a fixed number of days.

Because there are no releases and no distributed artefacts, there is no fleet to
patch and no embargo to coordinate: the fix is a commit, and anyone running the
project pulls it.
