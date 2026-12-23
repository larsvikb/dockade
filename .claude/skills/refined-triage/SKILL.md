---
name: refined-triage
description: Run when the operator asks for help triaging refined dockade registry tasks. Walks them one task at a time, checks each plan against main, its notes and the operator's earlier decisions, and suggests approve, send back, defer or close; the operator makes every move.
---

Help the operator triage `refined` tasks in the `dockade` registry, one at a time. This
is interactive: launch no agent and present the next task only on the operator's word.
Approving, sending back, deferring, closing and editing a refined body are the
operator's moves in the tasks UI; make none of them. Proposed tasks are
`.claude/skills/relevance-pass/SKILL.md`'s, and its checks are not repeated here.

## 1. Range

`tasks__list_tasks` (`repo: "dockade"`, `state: "refined"`, paging with `before`), or
the ids the operator names. Say how many and in what order, present the first, and wait.

## 2. Before presenting each task

a. **Re-read it** with `tasks__get_task`, and each task its plan names (an overlap, a
   blocker, a fold target). One that has left `refined` gets a line and is skipped. A
   named task that merged or moved changes what the plan's overlap or order means: say so.
b. **Check one or two load-bearing claims against local `main`**, never the working
   tree, which is often a task branch: a cited line still reads as quoted
   (`git show main:<path>`), or a cheap measurement reproduces. Run anything in a
   scratch clone set up as `.claude/agents/plan-reviewer.md` does (its `origin/main` is
   local `main` at clone time), never in the checkout, and delete it with
   `command rm -rf`, since the `rm -I` alias skips a non-interactive recursive delete. A
   measurement that runs tests keeps the bounds in CONTRIBUTING.md, "Tests". Say what was
   checked at which commit: review rounds read the plan, not today's `main`.
c. **Read the notes against the spec** (`tasks__task_notes` for those older than the
   latest 20): which open hand-in findings the body or plan already requires, and which
   belong to a superseded plan and contradict the spec. Where it matters, offer a short
   note for the implementer, posted with `tasks__add_note` only on the operator's word.
d. **Weigh the operator's earlier decisions:** the task's answers, notes on it and on
   related tasks (`tasks__search_tasks` by the plan's key phrases), and the session's
   memory where the CLI keeps one. Name a plan that proposes what the operator declined
   before.
e. **Name what lands on the operator:** host checks or host sessions, egress holds the
   work will raise, image rebuilds, blocker changes in the tasks UI.
f. **Put each of the plan's decisions explicitly**, with the option the plan assumes and
   a recommendation; the operator answers them on approval. A refined body is the
   operator's alone: a direction given in the chat that changes the spec is a send-back
   or the operator's own edit, for which you may draft the text, never a note standing
   in for it.

## 3. Present

What the task does and why, in a few lines; its risks and relevance (what 2a-2e found);
its decisions; and one suggestion of approve, send back, defer or close, with its
reason. Then wait.

## 4. End

A recap of each task's suggestion, and a landing order for tasks whose footprints
overlap, naming the files they share.
