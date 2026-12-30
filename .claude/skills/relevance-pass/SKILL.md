---
name: relevance-pass
description: Run when asked to check whether proposed dockade registry tasks are still relevant. Splits unheld tasks across read-only relevance-checker agents, merges their reports, applies (directly or via a fork) agreed edits and folds with the operator, and cleans up.
---

Run a structured relevance pass over `proposed` tasks in the `dockade` task registry.
You coordinate, merge, verify, talk to the operator, and apply agreed registry edits
(or hand the edits to the `fork` subagent and verify them afterwards); the
`relevance-checker` agents do the read-only checking against `main` in fresh
contexts.

## Before launching: baseline snapshot

Record a baseline of the checkout and shared repository before starting any agent:

    git status --porcelain
    git stash list
    git show-ref
    git worktree list
    git rev-parse main

This before-and-after comparison is a **detect-only backstop** — `isolation: worktree`
(or a fallback `/tmp` clone) is what guards against accidental edits. The snapshot check
does **not** catch:

- a further write to a file that was already dirty before the pass;
- writes to `.git/config` or `.git/hooks/` (which sit in the shared repository, where
  a hook is `SECURITY.md`'s delayed host-execution path);
- new files inside an untracked directory (which `git status --porcelain` shows only as
  `?? dir/`);
- a ref or worktree left under a name no report gives.

## 1. Pick the range

List proposed tasks with `tasks__list_tasks` (`repo: "dockade"`, `state: "proposed"`,
paging with `before` if needed), or take the operator's range. A pass after about 30 to
40 new proposals is suggested as easier on the operator (a judgement, not measured).

Check each task's `claim` field: any task currently held by another session is
**listed as skipped** (naming its holder and expiry) and excluded from the pass.

**Skipping tasks already checked since a commit:** search with `tasks__search_tasks`
(`repo: "dockade"`) for the heading prefix `Relevance check (YYYY-MM-DD`, one search per
day from the commit's date onward (never bare `Relevance check (`, since a note or body
quoting the template matches it, and `search_tasks` returns at most 50 hits). If a day's
`total` exceeds 50, fall back to reading the range with `tasks__list_tasks` and
`tasks__get_task`. For each hit, read its body and inspect its latest
`Relevance check (YYYY-MM-DD, <sha>)` heading: skip the task only if `<sha>` descends
from the commit (`git merge-base --is-ancestor <commit> <sha>`). A
`still stands (light)` marker counts as already checked **only** for a light check,
since a light check does not verify lines, design applicability, or reproduction. Tasks
with no marker (including drift-only tasks from an earlier pass) are never skipped. List
every skipped task with the heading SHA it matched.

## 2. Launch `relevance-checker` agents in groups

Split the unheld task ids into groups of **about 8** tasks each, grouped **by
component** — pulling close relatives from outside the id range into the same group
where useful so folds are spotted inside one checker's view — and launch **up to 4**
`relevance-checker` agents in parallel in the background.

Brief each `relevance-checker` agent with **its task ids**, plus `light` for a group
the operator wants kept short (the agent file already applies the light block to every
`kind: question` task, and tells it how to read the tasks, the repo, and `main` in a
fresh context). Wait for the agents to finish.

## 3. Merge the reports

Combine all agent blocks into one list grouped by verdict. Each block stays whole in
the merge, its Ignored web text sub-bullet included, so step 5's merged list puts
that item before the operator as the checker gave it; it is neither an outside finding
nor a correction, and gets no registry write in step 5.

1. `already fixed` (close)
2. `not applicable or not worth doing` (close)
3. `fold into <N>` (and nearby batches below)
4. `out of date` (correction)
5. `true, but scope or done line changes`
6. `ready (blockers closed)` / missing blockers
7. `still valid`

Map light verdicts onto the same list: `answered`, `moot`, and `overtaken by <commit>`
are close candidates (items 1–2); `fold into <N>` is a fold (item 3); `still stands` is
`still valid` (item 7, marked `still stands (light)` so step 1 skips it only for a
light check).

**Nearby batches:** group the files and symbols cited across **all** reports (not only
within one checker's group), merge overlapping `Batch` lines into one batch per shared
site or fix pattern, and list batches alongside `fold into <N>` (item 3) with the
member ids, what they share, each member's own verdict, and the recommendation
(`fold into <N>` where together they stay one small, independently verifiable change,
else a shared existing or new parent).

Check the commit SHA each report checked (`HEAD`) against every other report and against
local `main`. After every round, if `main` moved during the pass or differs from a
report's commit, run `git log --name-only <checked>..main` (or `<sha1>..<sha2>` when
reports differ) and re-check any task whose files or claims those commits touched. Carry
skipped (claimed or already-checked) tasks and outside findings into separate sections
at the end.

## 4. Verify each proposed action

Before presenting the list to the operator, verify each proposed correction, fold,
batch, and close yourself against the repo and `tasks__get_task`:

- confirm cited symbols (and any line number where nothing else names the place) and
  commit SHAs;
- confirm each fold target `<N>`'s current state (`proposed`, `refined`, or `open`);
- for each batch, confirm the shared file, symbol, or fix pattern, each member's state,
  and each member's current `parent` (and that any existing parent to replace is
  `proposed` and unclaimed);
- confirm every task to edit is still `proposed` and unclaimed;
- record the `revision` and `notes_mark` of **every** task in the pass (including
  `still valid` and drift-only tasks) and every fold or parent target, so stage (b) can
  detect unexpected or wrong writes after stage (a). If discussion with the operator
  runs long, re-record them right before handing stage (a) to the fork — otherwise
  another session's concurrent note or claim appears as a mismatch in stage (b), which
  is reported.

## 5. Put it to the operator, then apply

Present the merged list to the operator and wait for agreement before writing anything
to the registry. Once the operator agrees, apply in three stages so every write lands
and is verified before any close is handed over:

- **Stage (a) — apply all agreed writes:** the main session may write directly, or hand
  stage (a) to the `fork` subagent with the merged list, its Ignored web text items
  left out, and the operator's answers (it makes no UI moves, and stage (b) stays in
  the main session). Apply every agreed write here, including records on tasks the
  operator will close:
  - **Body, title, severity, and blocker updates** (on unclaimed `proposed` tasks, using
    `tasks__edit_proposal` with the `revision` from `tasks__get_task`):
    - **Drift-only tasks (`still valid`, "lines moved"):** append no
      `Relevance check` marker or section. They gain no heading for this commit, so step
      1 never skips them for it and they are re-checked next pass (a separate agreed
      `parent`, `severity`, `blocked_by`, or operator-direction update may still land).
    - **Unchanged `still valid` tasks (nothing moved):** append the one-line marker
      `Relevance check (YYYY-MM-DD, <main-SHA>): still valid` (no citations).
    - **Light `still stands` tasks:** append the distinct one-line marker
      `Relevance check (YYYY-MM-DD, <main-SHA>): still stands (light)` (no citations;
      lines were not verified, so step 1 skips it only for a light check).
    - **All other agreed body updates (including records on close candidates):** append
      corrections or the close rationale as a dated
      **`Relevance check (YYYY-MM-DD, <main-SHA>)`** section at the end of the body —
      do **not** rewrite the original filing text, so the original proposal remains
      readable and each check traces to a commit.
    - Change `title` only where its figures or scope are wrong.
    - Update `severity` and `blocked_by` on `proposed` tasks where agreed.
    - Settle any operator answer into the body as a dated **operator direction**
      (e.g. `Operator direction (YYYY-MM-DD): …`), never only in a note. On every
      non-fold close, put `Operator direction (YYYY-MM-DD): close` with its reason
      after the dated `Relevance check` section, stating the reason once.
  - **Folds:** add no blocker. In both cases, open the folded task's body
    (`tasks__edit_proposal`) with the fold header `**Folded (YYYY-MM-DD) into N.**`:
    - **`<N>` `proposed` (unclaimed):** edit `<N>`'s body (`tasks__edit_proposal`) to
      incorporate it under a dated operator direction (updating title, severity, or
      blockers if warranted).
    - **`<N>` `refined` or `open`:** `<N>`'s body cannot be edited by an agent; follow
      the fold header with a dated operator direction to land on `<N>`'s branch as a
      further commit, and note `<N>` (`tasks__add_note`, `for_operator: false`) for its
      worker.
  - **Batch parents (where not folded):** if the shared parent is new, propose the
    objective first with `tasks__propose` (it starts `proposed`). Set `parent` with
    `tasks__edit_proposal` on each member only when the member, the new parent, and any
    current parent are all `proposed` and unclaimed. Put any `refined`, `open`, or
    claimed member — and any `proposed` member whose existing or new parent is past
    `proposed` or claimed — on stage (c)'s UI list instead.
- **Stage (b) — read-back verification (always in the main session):** re-read **every**
  task in the pass and every fold or parent target with `tasks__get_task`, passing the
  `known_revision` and `known_notes_mark` recorded in step 4:
  - A note moves no revision, so on an `unchanged: true` reply confirm no body or field
    edit was agreed for that task and compare `new_notes` against the agreed notes.
  - On any full read — and on any newly proposed objective — compare the written body
    tail (or body), changed fields, and notes against the agreed write; a moved
    `revision` proves only that something was written, not that the agreed text landed.
  - Confirm that each `proposed` fold target's body holds the folded content and the
    folded task carries the fold header; for each `refined` or `open` fold target,
    confirm both the note on the target and the fold header on the folded task; confirm
    each agent-set batch member's `parent` field; and confirm drift-only tasks
    received no appended `Relevance check` marker or section (and no write at all where
    no field, `parent`, or operator-direction update was agreed).
  - Report any mismatch (including concurrent activity by another session) before
    moving on.
- **Stage (c) — operator UI actions:** after stage (b) confirms the writes (or settles
  mismatches), give one checklist per move, headed by its count (omit empty ones,
  except keep **close folded** with `0` to close if any fold stays open):
  **close folded** (naming, with count, any staying open on a `refined`/`open` `<N>`'s
  branch); **close others** (`already fixed`, `not applicable or not worth doing`,
  `answered`, `moot`, `overtaken by <commit>`); **defer**; **reparent** (`refined`/
  `open` members, or `proposed` ones whose old or new parent is past `proposed` or
  claimed); **blockers** (changes on `refined`/`open` tasks). End with the expected
  `proposed` total: `tasks__list_tasks`'s total then, less `proposed` closes/defers.

## 6. Afterwards: backstop check, cleanup, and outside findings

Run these steps cleanly and self-contained at the end of the pass:

1. **Backstop check (before cleanup):** re-run `git status --porcelain`,
   `git stash list`, `git show-ref`, and `git worktree list`, and compare against the
   baseline from before the pass. Look first for the worktree paths and branch names
   named in the `relevance-checker` reports. Treat other ref or worktree differences
   as other sessions' concurrent work unless they touch `git status --porcelain` or
   `git stash list` — inspect any difference there before blaming an agent. Remember
   that this check misses a further write to an already-dirty file, `.git/config` or
   `.git/hooks/` writes, new files inside an untracked directory, and a ref or worktree
   left under a name no report gives.
2. **Worktree and clone cleanup:** touch **only** the worktrees, fallback clones, and
   branches named in the `relevance-checker` reports — never another session's:
   - Claude Code removes an unchanged worktree on agent exit. If a worktree named in a
     report is still in `git worktree list`, inspect it first; if unlocked, remove it
     with `git worktree remove <path>` (`--force` if dirty after saving anything
     needed); if locked, list it for the operator and **never** force-remove it.
   - For every branch named in a report — including branches whose worktree is already
     gone (for example, removed by Claude Code or a host `git worktree prune`) — delete
     it with `git branch -D <branch>` if it still points at the report's checked commit,
     and inspect it first if it has moved. Use `-D`, not `-d`: the harness bases
     worktrees on `origin/main`, which can be ahead of local `main`, so `-d` refuses a
     placeholder branch that holds nothing.
   - If a report used a `/tmp` fallback clone (`D`), delete `D`.
3. **File outside findings:** for each finding outside the checked tasks, search with
   `tasks__search_tasks`, then add a note to an existing task with `tasks__add_note` or
   file a new one with `tasks__propose`, its body saying whether the finding was
   reproduced and on which commit, as AGENTS.md's `tasks__propose` bullet asks. A
   finding not worth filing by the Worth line's test is named in the pass's report with
   the reason instead; a suspected breach of an `AGENTS.md` invariant is always filed.
4. **Closing read-back:** after step 5 stage (c)'s moves, run `tasks__search_tasks`
   (`repo: "dockade"`) for `**Folded (YYYY-MM-DD)` and
   `Operator direction (YYYY-MM-DD): close` once per date the pass wrote on, plus
   `tasks__list_tasks` for `proposed` and `deferred`, paged to the end. Compare hit ids
   and states with the checklists, and each search's `total` with the expected count
   (for folds, closed plus those staying open as `proposed`). Above a search's 50-hit
   cap, those two lists show only that remaining ids are neither `proposed` nor
   `deferred`, not their exact state. The `proposed` total is a cross-check only, since
   step 6's filings and other sessions move it. Call `tasks__get_task` for any
   unexpected state, any checklist id absent from both search hits and the two lists,
   any search hit not on the checklists, any fold target outside the lists read, and
   each reparent or blocker change. Report what is still waiting.
