# Task registry — who writes what

A work list that agent sessions and the operator share: an agent proposes a task and
refines it into a plan, the operator approves the two together, and each write is
recorded with its author. The
store is the Python in this directory (`README.md` → Layout says which module holds
what), tested by the `tests/test_task_registry_*.py` files.

## Two writers, two modules

**The registry carries one agent's text to the next.** A task's body is written by one
session and acted on by another, so a session that read something hostile could steer
every later one through it. The operator stands on that path: an agent proposes, and a
task reaches the agents who implement it only once the operator has approved it.

**The split is in what a surface calls, not in a check.** `agent_moves.py` holds what
an agent may do; `operator_moves.py` holds what only the operator may do, and every
write there is authored by `taskdb.OPERATOR`. A surface for agents must call only
`agent_moves` and `reads`. Not importing `operator_moves` is not enough on its own:
the plain writes in `tasks` check nothing but one invariant of state (see
"Decisions"), so a surface that called them directly could make any other move, however
its arguments are shaped.

## Who an agent is

**An agent names itself: its kind, a hyphen and its own session id**
(`claude-<uuid>`). The kind keeps the registry agent-agnostic; the tool descriptions
give the rule with Claude Code as their one example, and each tier's instructions,
rendered from `<tier>/instructions.md`, give its own kind and variable. For Claude Code
it is the session id, which also names the session's transcript, so a write leads back
to what the session said (`NOTES.md` → "Claude Code puts its session id in every Bash
call's environment"), and the status line shows its first eight characters
(`sandbox-common/statusline.sh`).

**Every CLI takes its id by one rule.** The kind is the CLI's command name: `claude`,
`codex`, `agy`. The id is the CLI's own session variable, exported to the commands it
runs, when that is unique per session, the same in the session's subagents, and in
`check_agent`'s shape; kept across a resume is wanted too, since a resumed session then
keeps its claims. The CLI's own variable is preferred because it also names the CLI's
record of the session, as Claude's names its transcript, so one that fails only on
resume is still taken over the fallback, which keeps nothing across a new process
either.

The fallback: the tier's image starts the CLI through a wrapper that exports a fresh
UUID as `DOCKADE_SESSION_ID` each time the CLI process starts, one name for every tier
that needs it, so the second reuses the first's wrapper. That id is per launch, not per
session: every command the launch runs has it, subagents' included; a new chat started
in place shares it; a resume inside the same process keeps it and one in a new process
does not. Sharing within a launch is accepted as subagents' sharing is: the id keeps
cooperating sessions apart, and moving a claim also takes its token, which a new chat
does not have. The tier's instructions say how far its id reaches.

A claim is held by the id (`claims.check_holder`), so a session that comes back under a
new id, as a Claude Code session does after `/clear` (`NOTES.md` → "Claude Code puts its
session id in every Bash call's environment"), cannot move its old claims: they lapse
as every claim does (see "Claims"), or the operator breaks them.

Each tier with the registry records its answer in its instruction source's front
matter, `agent_kind` and `session_id_var`, and the evidence in a `NOTES.md` entry of
its own.

The alternatives each fail at uniqueness or at lasting as long as the work: a branch
(one session works several tasks), the container (its name comes back after `--rm`,
and several sessions share one), an id the registry issues (the model would have to
carry it through compaction).

**Self-declared, so it authenticates nothing.** It keeps cooperating sessions apart.
`taskdb.check_agent` refuses anything without the shape, and any id whose kind is
`operator` or `registry`, the two names the store writes under itself, so an agent
cannot record a write as the operator's or the registry's by accident.

## Repos are a list the operator keeps

Every task belongs to one repo, named from a list the operator maintains. Not a git
remote: a repo needs none, and inside the sandbox a workspace's path is
`/workspace/<folder-name>`, which two clones of one repo need not share and two
unrelated repos may, so the path says nothing either. A repo's agents learn its name
from the repo's instructions file, a committed one because a worktree carries only
tracked files. An unknown name is refused with the known ones, so a typo cannot start a
repo. A retired repo keeps its tasks and takes no new one. A repo may record its remote
(`host/owner/repo`, never an owner alone), so anything later scoped to a repo is scoped
by the operator's data rather than an agent's.

**A filter, not a wall.** Reads cross repos. An agent's write names the repo it works
in and is refused on a task of another, which stops a session in one repo from shaping
another's work. Separation that must hold is a second registry with its own store.

## States

| State | Meaning |
|---|---|
| `proposed` | Being specified: agents shape the body, and one that claims the task refines it into a plan |
| `refined` | A plan, reviewed, waits for the operator; frozen to agents |
| `open` | Approved by the operator; the spec is frozen to agents |
| `landing` | The work is done and waits for the operator to land it; who pushes may change, the merge is the operator's |
| `deferred` | Parked: needs a decision, an environment, or the operator |
| `closed` | Landed or dropped |

**The spec is settled in `proposed` and frozen at `refined`.** The spec is the body and
the plan (see "Plans"). Any agent may edit a proposed task's title, body, severity,
kind, parent and blockers, but only the holder while it is claimed. From `refined` on, only the
operator may, so what an implementer reads is what the operator approved. The operator
moves any task to any state, but to `refined` only with a current plan, and to `open`
never while that plan has a decision unanswered: a trivial proposal can go straight to
`open`, while a task is refined only by a plan, and its decisions answered only by the
operator's `approve`.

**One revision covers content, state, and who holds the task.** Every change to them
bumps it, and every write to a task's spec, state or holder names the revision it read,
with two exceptions: a holder's own claim moves carry the claim's token instead, and
taking a claim names neither, since it is refused while anyone holds the task; a stale
one is refused with the task as it is now. For the operator this is what makes triage
mean something: approving a task approves the spec as the operator read it, not
as an agent edited it a moment later. Same idea as the control plane's rule writes,
which name the rule as the page showed it. Taking a claim and ending one bump it too, so
a page that showed a task unclaimed cannot defer it once an agent holds it; an expired
claim bumps it when it is swept, not the moment it expires. A holder's update does not:
its checkpoints would otherwise make the operator's page stale all day.

## Plans

**The body says what and why; a plan says how.** A proposal is cheap to file and stays
out of the operator's way; an agent claims it with `claim_plan`, works out the plan, and
hands it in with `submit_plan`, which makes the task `refined`. The operator reads the
two together and approves them with `approve`, which answers the plan's decisions
(see "Decisions").

**A plan's parts are fields, each required and capped** (`plans.TEXTS`): the approach,
a footprint, the tests, what is out of scope, the risks, and the review it had. Those
caps are defaults for review, not fixed store limits: a plan past them is over-detailed,
or more than one task, and a repo's instructions may change the default per part as they
may its rounds. The store refuses only past `plans.TEXTS_MAX` (twice each default), which
`submit_plan`'s schema publishes, because a repo may change the defaults and the store
has no per-repo setting. The footprint is a claim's, but `.` is refused, since saying
where is the point of a plan; when the work is claimed it is the claim's footprint
unless the claim names one. The review fields are the agent's word that a fresh-context
reviewer read the plan, not proof; the operator's approval is the check. Overlaps with
other plans are reported, as a claim's are, and never refused.

**A review round is one reviewer with a fresh context reading the whole plan,** and the
task as written rather than the drafter's account of it; a narrowed re-check between
rounds is not one. So the count on the operator's page is how many times the plan was
read whole, on every repo. A refiner runs at least one round, the review judges the
decisions, and the plan goes in as the last round read it, passed or not, its open
findings in the note. How much review a plan gets beyond that is each repo's, as how
work is reviewed already is (`submit_work` prescribes none): its instructions set the
rounds, the checks beyond the task and the decisions, and whether depth varies with the
change. Where they say nothing, `claim_plan`'s description states a default: revise
between rounds, at most `plans.REVIEW_ROUNDS_CAP` of them, handed in at the first that
passes or after the last. So a plan has the same kind of review behind it unless its repo says otherwise,
in instructions the operator can read. The cap is the default's, not applied by the
store (`plans.REVIEW_ROUNDS_CAP` says why).

**Every plan is kept; one is current.** `submit_plan` adds a row and nothing changes
one, so the operator can compare a plan with the one before. A task that enters
`proposed`, by whoever's move, has its current plan superseded (`tasks.update`, the one
place a state is written): a claim on a `refined` task, a `send_back`, or the operator
moving it back. So a plan reaches `open` only as handed in, and an agent changes a
refined plan only by claiming the task back and handing in another.

**The revision pins the plan.** `submit_plan` bumps it, so an `approve` naming the
revision the operator read approves the plan the operator read, and answers the
decisions the operator read; there is no plan id to name besides.

## Decisions

**A decision is what the body, the repo and its design do not settle, and only the
operator can.** A refiner hands it in with the plan, in `submit_plan`'s `decisions`: a
question, why it could not be settled, its options, each a label and what it means, and
the option the plan as written assumes, the refiner's recommendation; several where the
decision is multi-select, its options genuinely combining. It is part of its plan:
kept, read and superseded with it, and never changed. Its caps (`plans.DECISIONS_MAX`
and the ones beside it) stay enforced by the store and are not defaults a repo's
instructions change: a decision is the operator's question, and many decisions is
judgement handed back. Most plans have none.

**An answer is the operator's, and only the operator writes one.** It is given with the
approve, never as a step of its own (`operator_moves.approve`): one per decision, its
options by position, or an "other" text in the operator's own words, and for a
multi-select both (`plans.check_answers`). The store refuses an answer from any agent
the way it refuses every operator write to one, by having no agent path to it ("Two
writers, two modules"): `plans.answer` is called from `operator_moves` alone, and no
tool's schema has a field for one. An answer is written once, the operator its author,
and the approve's history row keeps each question with the chosen options' text as the
plan the revision pinned showed it.

**The answers decide where the task goes** (`plans.outcome`, pure, so the tasks page
can hold its own prediction to it). Every answer exactly the options the plan assumed,
with no "other" text: the task opens, its plan approved. Anything else: the task goes
back to `proposed`, its plan superseded, and the next refiner plans from the answers.
So that no plan becomes `open` contradicting an answer, `tasks.update`, where every
state is written, refuses `open` to a task whose current plan has a decision
unanswered, whoever moves it, an agent's `claim_work` from `landing` too. A plan
without decisions is approved with no answers, and still opens by a move. An approve
that opens its task leaves its plan approved, whatever its decisions, which every read
shows as `approved_at`, derived from that approve's history row (`plans.approved_at`).
A plan approved already, answered or not, is refused by `approve`: a move to `open`
reopens it.

**Answers are part of the spec.** A read of a task carries every answer it has had, the
latest plan's first, past the plan each answered, since a sent-back plan's answers are
what the next is written from; once the task is open they outrank notes as the body and
plan do. An answer stands over the body, which any agent may edit while the task is
proposed, and only a later answer changes it: between two that differ, the later
stands. That a new plan follows the earlier answers no store check can
compare, so `claim_plan`'s description says it, and the plan's review checks it with
the other three things it judges of the decisions.

## Parent and blockers

The work arrives as an objective, a design, a breakdown and a spec per task, and two
optional fields carry that shape. **`parent`**: an objective is a task whose body is the
design while it is proposed; the breakdown is its children. **`blocked_by`**: ordering
between tasks; a task is blocked until every blocker is `closed`, since `landing` is
not landed.

Both stay inside one repo, and neither may loop: a re-parent that would make a task its
own ancestor is refused, and so is a blocker that already waits on the task. An agent's
`parent` must be `proposed` in both `propose` and `edit_proposal`, since a task past
`proposed` may have a plan under review or approved, or is parked or closed; `edit_proposal` also needs both the new
and any current parent unclaimed, so regrouping does not shift children under a claimed
objective's refiner (including the editing agent's own claim). `propose` keeps no claim
check because a refiner splits its claimed task with `propose`. Removing a parent and
any other regrouping stay the operator's `reparent`. Blockers
freeze for agents at `refined` with the rest of the spec, since the order is part of the
plan the operator approves. A planner may add blockers at hand-in (`submit_plan`),
add-only and in the same write, so the order the operator approves arrives with the
plan. Strict for now; loosening a rule later is cheaper than
tightening one under data that broke it.

## Claims

**A claim is not a state; it sits on a `proposed` task, to refine it, or an `open`
one, to do it.** One agent at a time holds a task, with a footprint and a free-text
progress line: how the work goes changes too fast for states. Each kind has its own
move, as each has its own hand-in: `claim_plan` and `submit_plan`, `claim_work` and
`submit_work`. So each tool's schema states its rule, each description arrives when
its phase starts, and the gateway's policy gates starting work apart from starting a
plan. Each move refuses a task in the other's states, and each hand-in the other kind
of claim, naming the right one. A state change ends a claim, so the task's state says
which kind a claim is, and nothing else records it.

**Only a claim to do the work has a branch:** the one the work will land on. The store
takes any name git would, so telling a placeholder from it is the agent's to know. A
plan lands nothing, so a claim to refine has no branch, stored as none rather than as a
value every reader would have to know is not one, and `update` refuses it one. Every
reader shows none: a read gives `null`, a history row leaves the key out, the page and
the export leave the branch out of the line.

Claiming a task past either state takes it back for rework (`claims.CLAIMED_INTO`):
`refined` to `proposed`, `landing` to `open`; releasing it then leaves it there. A
claim ends when its holder hands in (`submit_plan` to `refined`, `submit_work` to
`landing`), sends an open task back (`proposed`, with a note on what is unclear) or
releases it; when the operator breaks it or moves the task to another state; or when
it expires. No agent can end another's. The history row of every ending keeps a work
claim's branch, so what to land outlives the claim.

**The token makes a claim one deliberate act away from anyone else.** Only the claim
move's reply carries it, and the store keeps its hash. The holder's id is shown wherever
claims are listed, so without a token releasing another's claim would take one
argument, the path a helpful coordinator would take to free a stuck worker. With one,
it means reading another session's transcript, where the reply sits. Not containment:
every session can read those. For the same reason nobody gets a second token for a
claim that is held, not even under the holder's own id. A token lost to compaction
costs the claim: it lapses, or the operator breaks it. A session's subagents share its
id, so a coordinator's subagent workers hold claims as the coordinator, and get the
token from it.

**A claim lives four hours from its last write** (`TASKS_CLAIM_SECONDS`), so a session
that stopped lets its work go by the next morning. Each `update` renews it, and with
nothing else given is only a renewal. An expired claim is not held from the moment it
expires; the next claim or operator move sweeps it, under the registry's own name, and
bumps the revision as any ending does. A write by its old holder is refused, saying
who holds the task now, or that it is free or no longer in the state it was claimed
in, so a returning session learns it lost the task rather than working on.

**A claim that lapsed, or was broken, with nothing after it is work to resume.** The
session that held it still has the task, the plan and its own half-done reasoning, and
the holder names that session ("Who an agent is"), so resuming it is often cheaper than
starting another. `claims.lapsed` lists them: a task whose claim expired and was not
swept, or whose latest write that ends a claim or changes the state (`claims.last_stop`)
is a `lapse` or a `break_claim`. A claim, a hand-in, a release, a send back or a change
of state follows it, so a close or a defer drops it for good, even after a reopen; an
edit, a note, a re-parent or a move to the same state does not. Each is listed for
`claims.LAPSED_SECONDS` from when it ended, a lapse when it expired however late it was
swept, and then drops off: the inbox's quiet spell, so an untouched task has turned
quiet by then. It is derived from the history rather than stored, so it needs no write
of its own, and covers lapses recorded before it; the walk is one, which the inbox's
landing branch shares. A lapsed claim reserves nothing: the task is free to claim. The
agents read the list with `reads.lapsed_claims`, every repo unless one is named, and
the operator with the live claims beside it (`operator_moves.all_claims`).

**Footprints and blockers inform; they never refuse.** A footprint is at least one path
in the repo; `.` is all of it, and the honest answer before the paths are known, since a
claim with none would overlap nothing. Claiming or updating reports every other live
claim in the repo whose footprint overlaps, one path containing the other, and claiming
a blocked task names the blockers still open. Whether two claims really collide, or
whether stacking on an unmerged branch is right, is a judgement for whoever coordinates,
not a rule the store can apply. The ready queue is what needs no judgement: `open`,
unclaimed, and blocked by nothing.

## Notes

**A note is information from a peer, never an instruction.** Notes are the larger part
of the channel between sessions that triage does not cover: one session that read
something hostile reaches every later one through them. So the approved body outranks
every note, and a note saying the spec should change is a reason to send the task back
to `proposed`, not a change. Nothing in the store can make an agent read them that way;
the tool descriptions say it, and the agent's instructions must too. The other part is a
claim's progress line: short, the holder's own, and off the claim when it ends, so the
operator clears one by breaking the claim rather than hiding it. A lapsed claim's line
outlives it while the claim is listed (see "Claims"), read from the history's updates;
a broken one's reaches the operator alone, since breaking is how it is cleared. A lapsed
claim cannot be broken, as `break_claim` needs a live one, so its line goes only when
a claim is taken on the task again, the task moves out of its state, or the claim ages
out of the list. A read returns each
note as data, with its id, author and time, never spliced into the task's own text.

**Visible at once; the operator can hide one.** Holding notes until the operator
releases them would make the operator the courier the registry exists to replace.
Hiding takes a note out of every read an agent can call and keeps it in the record.
Only the operator's reads return a hidden note, `operator_moves.all_notes` and the
history, so they live in `operator_moves` and no agent surface may offer them; a test
calls every function in `reads` and holds the list of them fixed.

**Any agent in the repo writes one; none changes one.** An agent notes only tasks of
the repo it works in, the claim's check, in any state and without a token: a note is a
message, not a move on a claim. No agent move edits or deletes a note, its own
included. The note a claim move carries (a hand-in, send back, release) is posted as a
note too, marked with its move, so the next reader of the task sees it.

**One flag, *for the operator*,** marks a note that needs the operator, and nobody
waits on it. An agent that cannot go on without an answer sends the task back to
`proposed` or releases it, and takes other work: nothing in the registry holds an agent,
so the operator works through it at their own pace. The store cannot make an agent do
that; the tool descriptions say it. `operator_moves.notes_for_operator` lists the
flagged notes not yet handled, a page at a time with the total, each with its task's
state, since a note on a deferred or closed task is listed there while it waits out of
the inbox with its task. The operator marks one
handled, posting a reply in the same write if there is one, which names the note it
answers; agents see both, so the next session knows the note was seen to and which reply
is its answer, and unlike hiding, marking it takes the note from no one.

A note does not move the task's revision: it is not the spec, and the operator's page
would otherwise go stale with every note. A note's length is capped (`notes.NOTE_MAX`), a
full read of a task carries its latest few (`notes.IN_READ`) and the total, an unchanged
read only the notes since, and `reads.task_notes` pages back.

**A conditional read is exact, or it is a full one.** An agent re-reading a task passes
back the revision and notes mark of its last read, and `reads.get_task` leaves out the
body, plan, answers and notes only when both still hold. The revision covers the spec,
the state and the holder; the mark covers the notes, and is worked out from their state
(`notes.mark`) because hiding, showing and the handled mark move no revision, so no
writer has to remember to bump it. Everything else in the reply is read afresh. A part
added to a read must be one of the three: moved by the revision, covered by the mark, or
live; one the caller keeps a copy of that neither moves would make "unchanged" a lie.

**Search carries a note past its task.** `reads.search_tasks` matches titles, bodies and
visible notes in every state unless given one, and in every repo unless given one, so an
agent finds an existing task before proposing one, and what earlier sessions said about
the same problem. That brings a note to sessions on unrelated work, which is why a note
being information, never an instruction, matters more here. A hidden note does not even
match. The agents' tool searches every state, always (`reads.search_every_state`), so it
finds a closed duplicate; the operator's page may filter a search by state, before the
cap.

## The operator API

**`operator_api` serves `operator_moves` and `reads` as JSON, and its one caller must be
the tasks UI (`tasks-ui/`),** which renders agent text behind the browser guards both
UIs share; the API serves no HTML, and nothing an agent calls. It takes no token: as
with the approval UI's relay to the control plane, being on its network is the
permission, so `serve.py` binds it on a network of its own, refuses to start anywhere
else, and answers that network's peers only (the root `DESIGN.md`, "Task registry").

**A body is checked for shape before the store's checks run** (`operator_api.Body`), as
the agent listener's calls are: an unknown field is refused, and ids, revisions and
flags are taken strictly, so `true` is no id here either. Every bound stays the store's.

**A refusal says what kind it is** (`taskdb.Missing`, `taskdb.Stale`; the statuses are
in `task-registry/operator_api.py`), so a page tells "changed since you read it" from
any other refusal without parsing a reason, and redraws from the task the answer
carries rather than reading again.

**The operator's reads come a page at a time with the total** (the flagged notes, a
task's notes, its history), and a bulk hide or handle names its notes rather than
matching a filter: a flood is cleared by what a page showed, so a note that arrives
meanwhile is not swept up unseen. All of a bulk lands, or none of it. The inbox
(`operator_moves.inbox`) is the exception: what waits on the operator and what is to
triage come whole, since a task a page left out would be the operator's turn and shown
nowhere, and their size is what the operator has not yet done. The claims
(`operator_moves.all_claims`) come whole beside it, bounded by the sessions running and
the window a lapsed claim is listed for.

## Every write leaves a history row

`taskdb.record` writes the author, the action and the values written, in the write's own
transaction, so a write and its record land together or not at all. An operator write's
values carry `actor` too, who made it as the operator API saw and the tasks UI asserted
(`operator_api.actor`; why, `tasks-ui/DESIGN.md`, "Where an operator write came from"),
or null for a move called with no request; an agent's author is already its id. For a
spec it is also the revision log: every body an agent proposed, under its author. That
makes the history the operator's read (`operator_moves.history`): it keeps every text a
task ever had, a hidden note's and a body triage replaced, so an implementer reading it
could act on a version the operator never approved. What an agent's read derives from
history is `approved_at`, a time, and a lapsed claim's own fields (`reads.lapsed_claims`):
its holder, branch, ending and last progress line, the holder's own words while it held
the claim. Never a body, a plan or a note.

**Every note has the one row that posted it,** which names its id: a note is posted
only beside its record (a test holds every `notes.post` to it). So the history read
carries each note on that row, as it is now, hidden or handled since, and a task's notes
and its other writes come as one order, paged by one cursor, which is the tasks UI's
timeline.

## Backups

**`make backup` takes the registry's store beside the control plane's,** under the same
stamp, when there is one: the registry is optional, and a host that never started it is
told so in a line. It goes outside this tree for the reason the `Makefile` gives
`BACKUP_DIR`: a copy in the tree is one the agent edits, and restoring it would put
agent text back into approved bodies.

**Restoring is a target of its own, `make restore-tasks FILE=…`,** since a destructive
step names its store rather than guessing it from the file. It refuses a file the
registry would not open before it replaces anything, and starts the registry again only
if it was running, and never over a sidecar of the replaced store it could not remove
(`backup.SIDECAR_LEFT`). A backup from an older schema the registry takes forward
(`taskdb.OPENS`) is restored as it is, and migrated at the next start. The step is
one-way: an image from before it refuses the migrated store, so going back takes that
image and a restore of a backup from before the step. Ids carry on from
the store it replaces wherever that one had gone further, so an id a session or the
gateway's audit holds never comes to name another task or plan
(`backup._keep_ids_moving`). A restored task the replaced store had taken
further, or to the same revision by another write, comes back one revision past it, so
neither a write nor a conditional read naming a revision from before the restore can
match other content (`backup._keep_revisions_moving`). That covers a task the replaced
store still holds with a readable revision; any other keeps the backup's.

**Every backup writes a markdown export beside the `.db`,** per repo and state: each
task's fields, body, claim, plans and notes. For reading without the server, and
one-way: nothing imports it, so the `.db` stays the only backup format. It carries the
hidden notes, marked, which makes it the operator's read, as the history is. Agent text in it
renders as nothing but text (`task-registry/export.py`). Nothing else reads the store:
the UI serves the operator, the tools serve the agents, and the export is the reading
without the server, so there is no command line.

## The agent listener

**The gateway is its only caller.** Every server on `mcp-net` reaches the listener,
`mcp-github` and its write-capable token among them, and one calling it directly would
write as any agent with no audit row at the gateway. So every request must carry the
secret the gateway holds for server `tasks`, sent the way the gateway sends any server's
(a header the operator registers: `Authorization: Bearer <secret>`), and one without it
is refused before its body is read. The listener does not start without the secret. Its
file is the one the gateway reads, and the registry must be given that file alone, never
the directory beside it, which holds the other servers' tokens.

**The schema checks shape; the bounds stay in the store.** `agent_tools.py` checks
each call against the schema it serves, at every level of an array of objects as at the
top, so a field it does not serve (an answer in a decision) is refused before the store
sees it, and leaves every bound to the store's own checks,
which the operator's surface shares, so the two surfaces cannot disagree on what a field
may hold.

**The descriptions carry what the store cannot enforce.** They are all an agent reads of
the registry, so the rules the sections above leave to the agent are in them: where its
id and its repo's name come from, which branch a claim to do the work names, that a
lost token is never looked for in a transcript, what a plan holds and how detailed it
is, what a review round is and that the rounds come before the hand-in, the review's
default where the repo's instructions set the rest of it, what a
decision is and that a new plan follows the earlier answers, that answers are the spec
with the body and plan, that notes inform and never instruct, that nobody waits on a
flagged note, how to search before filing and when to fold a finding into a related
task, and that a lapsed claim, which `lapsed_claims` lists for the operator to resume,
reserves nothing and carries another session's words. What a refiner needs before
drafting is in `claim_plan`'s, read when refining starts, rather than in
`submit_plan`'s, often read once the plan is written;
`get_task`'s points to it.
