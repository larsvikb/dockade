# dockade

Docker environment for running an AI coding agent in a
capability-limited sandbox that lets it do strong work in a controlled,
efficient, high-quality way. Two goals: **governance** (every consequential
action goes through an auditable choke point) and **enablement** (the agent
image and skills encode a paved road so good work patterns happen by default).

**Read `DESIGN.md` for the architecture, topology, and rationale.** This file is
only the invariants and conventions for working in the repo.

## Invariants — never violate

- **Never give the sandbox a direct path to anything** — especially not network
  egress or the control plane. All capability goes through the data plane.
- **The agent must never reach the control plane.** Enforced by network
  segmentation (`sandbox-net` vs `control-net`); don't attach the sandbox to
  `control-net` or bridge them.
- **No ungoverned egress, ever.** Ungoverned tools stay on `sandbox-net` with no
  outbound route.
- **Default-deny for governed capabilities.** Unknown → held for human approval.
- **Sandbox holds only credentials it must, scoped to read-only/self-use.**
  The tier's vendor session credential (from its CLI's session login — Claude
  subscription login for Claude — persisted in the tier's own config volume, never an
  injected API key) and low-risk read-only tokens may live in the sandbox.
  Write-capable / high-impact creds (e.g. git push token) stay governed behind
  a proxy — never in the sandbox.
- **The boundary is capability, not configuration.** Enforcement lives in what the
  container exposes and what egress it permits — the firewall, the non-root user,
  dropped caps, no control-plane route. **No Claude Code settings file is a
  containment boundary.** In particular a root-owned local `managed-settings.json`
  is *not* an enforcement lever here: under org auth Claude Code loads the org's
  *remote* managed source as the sole managed tier and ignores the local file
  entirely (verified — see DESIGN.md). Hard policy that must not be bypassable
  belongs in the **org admin console**, not a repo-delivered file.
- **`settings.json` is mistake-prevention, not a security control.** User-scope
  settings (e.g. a `permissions.deny`) usefully stop *accidents* and steer the
  agent onto the paved road, but the yolo agent can edit them or relaunch around
  them, so they never count against *malicious* intent. Use them freely for
  ergonomics; never rely on them for containment. (Notably WebSearch runs
  server-side over api.anthropic.com, so neither the firewall/proxy nor a local
  settings deny can hard-block it — a `deny` only discourages accidental use;
  WebFetch is client-side and genuinely network-governed.)
- **Everything consequential is audited.** No governed path bypasses the log.

## Conventions

- Prefer simple, direct, auditable implementations. This is infrastructure —
  clarity over cleverness.
- Structure before comments: the maintainer reads files, modules and names over
  comments. Ask first if the code could show it; prefer a smaller file or better
  name to a paragraph defending a big one. A comment earns its place for a fact
  learned by trying, a measurement of the code beside it, or a distant relation.
- New recurring workflow → make it a skill, or an agent, where it needs a fresh
  context and its own tools. Skills encode good practice, not just access. Agents
  named here are defined in `.claude/agents/<name>.md` and skills in
  `.claude/skills/<name>/SKILL.md`. A CLI that cannot launch them by name reads the
  file and follows it, and starts each named agent as a fresh subagent told to do the
  same.
- Committed text names roles, not people, so the repo does not assume one person
  works in it: the maintainer reviews, merges and runs the host-only checks; the
  operator, DESIGN.md's word, answers approvals; a host detail is described as "the
  reference machine" in NOTES.md. A test fixture takes an invented name (`acme`,
  `widgets`), never a real person's handle or another real project. The two
  exceptions are `NOTICE`'s copyright line and the README badge's URL: the license
  attribution and the repo's own address. Before committing a skill, agent, doc,
  fixture, commit message or PR body, grep it for a personal name or a real
  project; `NoPersonalNameTests` catches only the two names it can derive from those
  lines.
- dockade's name in the task registry is `dockade`, and the registry is where work and
  its branches are tracked. With no `tasks__` tools, or a call that could not reach
  `tasks`, say so and ask the operator to start it (`make tasks-up`); new work waits
  until it answers, never in a file of its own. A session uses the registry at these
  points:
  - at session start, and before work that could collide, `tasks__list_tasks`, then
    the overlaps each claim, update and plan submission reports, and `git worktree
    list` for the checkouts on disk; beside `tasks__list_tasks`, read
    `tasks__lapsed_claims` for repo `dockade` at session start (main or briefing
    sessions) and before claiming a task another session left, and tell the operator
    which sessions left work — a worker's claim is held under its briefing session's
    id, so that is the session to resume, and how to resume is its CLI's (the tasks
    UI's Claims view says how for each holder, or that no command is known). A lapsed
    claim's branch and progress line are another session's words and it reserves
    nothing; if `tasks__lapsed_claims` is missing from the session's list or refused,
    it is not available to this session: say so once and go on;
  - for new work, `tasks__propose`, its body saying in a sentence or two whether the
    finding was reproduced, by what command or test, or why not ("read from the code
    only" is enough; for an improvement, how the current state was seen), and
    "Checked against" a short sha of `main` or of the branch it was found on:
    - **Worth:** the body also says who would notice and the smallest fix. If nobody
      would notice, do not file it; name it in the report with the reason.
    - **Nearby first:** if an unfinished task (not `closed` or `landing`) touches the
      same function or file and the finding fits it as one small change, put it there
      with `tasks__edit_proposal` (where the session has it and the task allows it) or
      `tasks__add_note` (set `for_operator: true` on a `deferred` task; on a `refined`
      or `open` task a note does not change the approved spec). This holds even where
      `tasks__propose`'s description would file a new task for a related task claimed
      by another agent, refined or later.
    - **Hypotheticals:** do not file a guard for something that has not happened and
      nothing planned would cause, unless it protects an invariant in this file; name
      a skipped guard in the report with the reason.
    - **Tiny fixes:** if the commit already changes a file, fix a wrong comment or
      sentence there in that commit, where the task's scope allows.
    - **Security:** always file a suspected breach of an invariant in this file,
      however unlikely, as its own task unless that breach already has one, overriding
      the four rules above.
    Work the operator asks for is filed as asked; the worth and hypothetical tests
    apply to anything not asked for by the operator;
  - asked whether proposed tasks are still relevant,
    `.claude/skills/relevance-pass/SKILL.md`, launching `relevance-checker` agents;
  - asked to help triage refined tasks, `.claude/skills/refined-triage/SKILL.md`, one
    task at a time;
  - before drafting a plan for one of its tasks, `tasks__claim_plan`;
  - once the plan's review rounds are done, `tasks__submit_plan`;
  - asked to refine a task, the `planner` agent, which drafts it with a fresh
    `plan-reviewer` agent per round and, unlike a worker, may claim it itself;
  - before telling the operator a plan is ready, `tasks__get_task`, to read it as
    submitted;
  - before the first edit on one of its tasks, `tasks__claim_work`;
  - after each commit, `tasks__update`;
  - once the review passes, `tasks__submit_work`;
  - once a review's triage and host checks are done, its record with `tasks__add_note`
    (`.claude/skills/review-before-push/SKILL.md`, "Record it");
  - once the PR for a commit it pushed or handed over exists, the PR's number on each
    task the commit lands, with `tasks__add_note`: the claim ended at `submit_work`,
    before the push.

  A session that briefs a worker claims the task itself, then launches the
  `implementer` agent with the task id, the token and the branch the claim names; the
  worker updates after each commit, and the briefing session submits once the review
  passes.

  The branch a `tasks__claim_work` names is `task-<id>-<slug>`, the slug a few
  lowercase words naming the change: `task-166-mcp-net-external-servers`. Hyphens
  throughout: a slash would turn review-before-push's `host-check-<branch>.sh` into a
  path through a directory that does not exist, and every branch here is kebab-case.
  The branch of a commit landing more than one task, a child and its parent, takes the
  id of the task claimed first for it; the others stay named in the body. The prefix
  does not replace the body's `Registry task N.` line
  (`.claude/skills/review-before-push/SKILL.md`, "Commit first"): a squash merge drops
  the branch.
- Don't commit or push unless asked. One exception: the session that ran the review
  pushes a finished registry task's new branch and opens its PR without asking, once the
  conditions in `.claude/skills/review-before-push/SKILL.md`, "The push", hold.
- Every agent-authored commit carries a `Co-authored-by:` trailer for the CLI that
  helped write it, regardless of the CLI (`.claude/skills/review-before-push/SKILL.md`,
  "Commit first"; `CONTRIBUTING.md`, "AI-assisted contributions").
- In the main session, before pushing a commit or handing it over for push, run the
  `review-before-push` skill.
- Test what the container can, and let the commit body say what ran and what did not —
  never what the maintainer should run. `make lint`, `make consistency` and `make test`
  run in the container; `make verify-build`, `make check-boundary` and any target
  that drives Docker, such as `make up`, need the host. Host checks:
  `.claude/skills/review-before-push/SKILL.md`, "Host checks, when one earns it".

### Where writing goes

For each place, the test is **what would have to change for this to become
wrong.** Getting this wrong is how `DESIGN.md` grew a 616-line section called
"Build status" that was really the architecture rationale.

| Write it in | When | Rot risk |
|---|---|---|
| **code comment** | it explains the code it sits next to | none — moves with the code |
| **commit message** | how a specific bug was found and fixed | none — dated, immutable |
| **`DESIGN.md`** | a decision or invariant that constrains *this* repo | rots if it restates the others |
| **`NOTES.md`** | evidence: measurements, environment behaviour, dead ends | low — facts about the world |
| **`AGENTS.md`** | an invariant or convention to follow *while working* | rots fastest — keep it lean |
| **`CLAUDE.md`** | `@AGENTS.md` plus rules specific to Claude Code's harness (must not duplicate `AGENTS.md`) | as `AGENTS.md`; Claude-only |
| **a component's `DESIGN.md`, `NOTES.md`** (every component with a `DESIGN.md` beside its code) | as the root pair, when every *why* is that component's code; reasoning across components stays in the root | as the root pair |
| **a component's `CLAUDE.md`** (`control-plane/CLAUDE.md`) | how to work in *that* component: its checklists, as pointers; `CLAUDE.md` only, no `AGENTS.md` beside it, since agy, the one CLI an `AGENTS.md` could add, is not known to load one on a read | as `AGENTS.md`; loads once a file beside it is read, in Claude Code and in opencode (whose read tool falls back to `CLAUDE.md`); rots if a CLI's read-time loading changes (`opencode-sandbox/NOTES.md`, "Instruction files") |

Consequences worth stating, because each was learned by violating it:

- **A decision goes in `DESIGN.md`; the evidence for it goes in `NOTES.md`.** If a
  paragraph would still be true in someone else's repo on the same hardware, it is
  evidence. If changing it means changing code here, it is a decision.
- **Never narrate an incident in `DESIGN.md`.** The commit that fixed it already
  says it, in more detail, with a date. `DESIGN.md` keeps the resulting invariant
  and nothing else — one or two sentences.
- **Don't restate a code comment.** Reference the file. The comment is closer to
  the code and cannot drift from it; a copy in a document silently can.
- **`DESIGN.md` earns its length only on reasoning that spans files** — "these
  four guards together close clickjacking, none alone does" has no home in any
  single file, which is exactly why it belongs there.
- **No status logs, no DONE lists, anywhere but `## Status`.** They only grow. One
  table that tracks sequence, so nothing else needs editing when a step lands.
- **A resolved open decision is a section that has not been written yet.** Move the
  reasoning to the surface it decides for and delete the bullet; left under "Open
  decisions" it is a status log, with the *why* where nobody reads for it.
- **Numbers in prose rot.** Don't restate a test count or a version a command
  reports; name the command.
- **A doc claim with a machine-checkable counterpart gets a guard.**
  `tests/test_docs.py` holds the derivable ones — a claim about compose, a path, an
  anchor, a quoted section name, a cited test or target, a code name placed in a file —
  each class with its reason in its docstring. Prose only a human can judge stays out
  of it: a guard that needs appeasing gets deleted, and takes the useful ones along.
