---
name: refined-triage
description: Run when the operator asks for help triaging refined dockade registry tasks. Walks them one task at a time, checks each plan against main, its notes and the operator's earlier decisions, and suggests approve, send back, defer or close; the operator makes every move.
---

Help the operator triage `refined` tasks in the `dockade` registry, one at a time. This
is interactive: launch no agent and present the next task only on the operator's word.
Approving, sending back, deferring, closing and editing a refined body are the
operator's moves in the tasks UI; make none of them. Proposed tasks are
`.claude/skills/relevance-pass/SKILL.md`'s, and its checks are not repeated here,
except that a task sent back in this pass gets its direction settled into its body
(step 4).

## 1. Range

`tasks__list_tasks` (`repo: "dockade"`, `state: "refined"`, paging with `before`), or
the ids the operator names. Say how many and in what order, present the first, and wait.

## 2. Before presenting each task

a. **Re-read it** with `tasks__get_task`, and each task its plan names (an overlap, a
   blocker, a fold target). One that has left `refined` gets a line and is skipped. A
   named task that merged or moved changes what the plan's overlap or order means: say so.
b. **Settle a failed last round first.** Where the plan's review or hand-in note shows
   its last round failed (handed in at the round cap with a should-fix open), settle
   that finding from its source where one cheap read does it (a doc, an upstream issue,
   a line on `main` read as 2c says; a host not yet decided raises an egress hold), and
   say which way it fell: it most often decides the suggestion. Otherwise present it as
   open.
c. **Check one or two load-bearing claims against local `main`**, never the working
   tree, which is often a task branch: a cited line still reads as quoted
   (`git show main:<path>`), or a cheap measurement reproduces. Run anything in a
   scratch clone set up as `.claude/agents/plan-reviewer.md` does (its `origin/main` is
   local `main` at clone time), never in the checkout, and delete its temp parent,
   plan-reviewer's D, with `command rm -rf`, since the `rm -I` alias skips a
   non-interactive recursive delete. A measurement that runs tests keeps the bounds in
   CONTRIBUTING.md, "Tests". Say what was checked at which commit: review rounds read the
   plan, not today's `main`.
d. **Read the notes against the spec** (`tasks__task_notes` for those older than the
   latest 20): which open hand-in findings the body or plan already requires, and which
   belong to a superseded plan and contradict the spec. Where it matters, offer a short
   note for the implementer, posted with `tasks__add_note` only on the operator's word.
e. **Weigh the operator's earlier decisions:** the task's answers, notes on it and on
   related tasks (`tasks__search_tasks` by the plan's key phrases), and the session's
   memory where the CLI keeps one. Name a plan that proposes what the operator declined
   before.
f. **Name what lands on the operator:** host checks or host sessions, egress holds the
   work will raise, image rebuilds, blocker changes in the tasks UI.
g. **Put each of the plan's decisions explicitly**, with the option the plan assumes and
   a recommendation; the operator answers them on approval. Put the same way each place
   the plan departs from its body without filing a decision: a body item it declines,
   an addition beyond the body, a correction to it, a choice between options it left
   open. Approving accepts these and answers reach only filed decisions, so rejecting
   one is a send-back. A refined body is the operator's alone: a direction given in the
   chat that changes the spec is a send-back (step 4) or the operator's own edit, for
   which you may draft the text, never a note standing in for it.

## 3. Present

What the task does and why, in a few lines; its risks and relevance (what 2a-2f found);
its decisions; and one suggestion of approve, send back, defer or close, with its
reason. Then wait.

## 4. After the operator's move

A sent-back task is `proposed` again. Re-read it with `tasks__get_task` and, while it is
unclaimed, append its direction to the body with `tasks__edit_proposal` (the revision
just read) as a dated `Operator direction (YYYY-MM-DD): …` section, relevance-pass's
form, leaving the filing text. The words are the operator's: their send-back note, or
with none the draft they took in the chat. Where the note is that draft as offered,
write it and show what was written; otherwise show the text and write it only on the
operator's word. Leave out what the task's answers carry: they bind the next plan
already. If a planner claimed it first, the edit is refused: tell the operator, who can
edit the body in the UI.

## 5. End

Re-read each task in the range with `tasks__get_task`: the operator's moves are known
only from the registry. Recap each task's state as it holds it, naming any that differs
from what the chat settled (a move not made, a send-back whose direction is not in its
body); the implementer notes offered under 2d and not posted, to take up together; and
a landing order for tasks whose footprints overlap, naming the files they share.
