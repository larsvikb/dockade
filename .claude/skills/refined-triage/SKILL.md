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
   blocker, a fold target). One that has left `refined` gets a line saying it was
   skipped. Say where a merged or moved named task changes the plan's overlap or order.
b. **Settle a failed last round first.** Where the plan was handed in at the round cap
   with a should-fix open, settle that finding from its source where one cheap read does
   it (a doc, an upstream issue, a line on `main` read as 2c says; a host not yet
   decided raises an egress hold), and say which way it fell. Otherwise present it as
   open. The plan's text decides how a needed fix is bound:
   - it allows the fix: approve; the hand-in note is enough;
   - it excludes the fix and files a decision, any decision: approve with an "other"
     answer stating the fix, which sends the task back with it bound. On a single-choice
     decision that text replaces the option, so it also says which option is wanted;
   - it excludes the fix and files none: send back; a note cannot win over the plan.
c. **Check the plan against local `main`**, never the working tree, often a task branch,
   and say what was checked at which commit. Where `git log main..origin/main` in the
   checkout lists commits, `origin/main` takes `main`'s place in all of this skill's
   checks and their commands. A scratch clone, whose own `origin/main` is local `main`,
   then also needs `git -C D/repo fetch -q origin refs/remotes/origin/main`: check out
   `FETCH_HEAD` and use `HEAD` for git reads there. First, what landed since:
   `git log <base>..main -- <footprint>`, read against the plan. The base is the commit
   the plan or its hand-in note names, else always local `main` as of the plan's `at`.
   For a send-back over drift, offer a note naming the commit, the lines and what of the
   plan still fits: information, not step 4's direction. Then one or two load-bearing
   claims (a cited line still reads as quoted, `git show main:<path>`, or a cheap
   measurement reproduces) and, for a defect, that its trigger can happen on `main`.
   Where a task about how sessions work rests on counts from reviews or transcripts some
   weeks old, sample recent review records (`Review record: YYYY-MM`, searched as
   `.claude/skills/review-before-push/SKILL.md`, "Record it", says) and say whether the
   problem still occurs and the plan would catch the recent cases. Run anything in a
   scratch clone set up as `.claude/agents/plan-reviewer.md` does, never in the
   checkout, deleted with `command rm -rf` (the `rm -I` alias skips a non-interactive
   recursive delete). Test runs keep the bounds in CONTRIBUTING.md, "Tests".
d. **Read the notes against the spec** (`tasks__task_notes` for those before the latest
   20): which open hand-in findings the body or plan already requires, and which belong
   to a superseded plan and contradict the spec. If useful, offer an implementer note.
   Post any note this skill offers with `tasks__add_note`, only on the operator's word.
e. **Weigh the operator's earlier decisions:** the task's answers, notes on it and on
   related tasks (`tasks__search_tasks` by the plan's key phrases), and the session's
   memory where the CLI keeps one. Name a plan proposing what they declined before.
f. **Name what lands on the operator:** host checks or host sessions, egress holds the
   work will raise, image rebuilds, blocker changes in the tasks UI.
g. **Put each of the plan's decisions explicitly**, with the option the plan assumes and
   a recommendation; the operator answers them on approval. Put the same way each place
   the plan departs from its body without filing a decision: a body item it declines, an
   addition beyond the body, a correction to it, a choice between options it left open.
   Approving accepts these; rejecting one is a send-back, or 2b's "other" answer where
   the plan files a decision. A refined body is the operator's alone: a direction given
   in the chat that changes the spec is a send-back (step 4) or the operator's own edit,
   for which you may draft the text, never a note standing in for it.

## 3. Present

What the task does and why, in a few lines; its risks and relevance (what 2a-2f found);
its decisions; and one suggestion of approve, send back, defer or close, with its
reason. Weigh whether the failure's trigger is reachable on `main`, and the size of the
fix against how often the defect occurs and how much it hurts; name a smaller version
where one gives most of the benefit. End with one line, then wait:
`Approve N? Say "next" for M (task k of T).` It names two reasonable moves both, the one
leaned towards first (`Defer or approve N?`). k counts in step 1's announced order, and
T stays as announced even if tasks drop out. The last task's line says there is no next.

## 4. After the operator's move

A move is known only from the registry. Before the next task or the final recap, re-read
the one just decided with `tasks__get_task` (where its plan files a decision, without
`known_revision` and `known_notes_mark`, since a reply marked `unchanged` leaves the
answers out), say its state, and name any answer that differs from your suggestion. For
any deferral, offer a note giving its reason.

A sent-back task is `proposed` again. While it is unclaimed, append its direction to the
body with `tasks__edit_proposal` (the revision just read) as a dated
`Operator direction (YYYY-MM-DD): …` section, relevance-pass's form, leaving the filing
text. The words are the operator's: their send-back note, or with none the draft they
took in the chat. Where the note is that draft as offered, write it and show what was
written; otherwise show the text and write it only on the operator's word. Leave out
what the task's answers carry: they bind the next plan already. If a planner claimed it
first, the edit is refused: tell the operator, who can edit the body in the UI.

## 5. End

If the range was the whole list, list `refined` again and name tasks that entered since.
Read states from `tasks__list_tasks`, and with `tasks__get_task` only what they do not
show: a send-back's direction in its body, and answers not confirmed in step 4. Recap
the states, naming any that differs from what the chat settled; offered notes not
posted; and a landing order where footprints overlap, with the shared files.
