---
name: relevance-pass
description: Run when asked to check whether proposed dockade registry tasks are still relevant. Splits unheld tasks across read-only relevance-checker agents, merges their reports, applies agreed edits and folds with the operator, and cleans up.
---

Run a structured relevance pass over `proposed` tasks in the `dockade` task registry.
You coordinate, merge, verify, talk to the operator, and apply agreed registry edits;
the `relevance-checker` agents do the read-only checking against `main` in fresh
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
  `?? dir/`).

## 1. Pick the range

List proposed tasks with `tasks__list_tasks` (`repo: "dockade"`, `state: "proposed"`,
paging with `before` if needed), or take the explicit range the operator named.

Check each task's `claim` field: any task currently held by another session is
**listed as skipped** (naming its holder and expiry) and excluded from the pass.

## 2. Launch `relevance-checker` agents in groups

Split the unheld task ids into groups of **about 8** tasks each and launch **up to 4**
`relevance-checker` agents in parallel in the background.

Brief each `relevance-checker` agent with **its task ids alone** (the agent file already
tells it how to read the tasks, the repo, and `main` in a fresh context). Wait for the
agents to finish.

## 3. Merge the reports

Combine all agent blocks into one list grouped by verdict:

1. `already fixed` (close)
2. `not applicable or not worth doing` (close)
3. `fold into <N>`
4. `out of date` (correction)
5. `true, but scope or done line changes`
6. `ready (blockers closed)` / missing blockers
7. `still valid`

Check the commit SHA each report checked (`HEAD`) against every other report and against
local `main`. If `main` moved during the pass or differs from a report's commit, inspect
the intervening commits (`git log --name-only <sha1>..<sha2>`) and re-check any task
whose files or claims those commits touched. Carry skipped (claimed) tasks and outside
findings into separate sections at the end.

## 4. Verify each proposed action

Before presenting the list to the operator, verify each proposed correction, fold, and
close yourself against the repo and `tasks__get_task`: confirm cited `file:line` and
commit SHAs, confirm each fold target `<N>`'s current state (`proposed`, `refined`, or
`open`), and confirm every task to edit is still `proposed` and unclaimed.

## 5. Put it to the operator, then apply

Present the merged list to the operator and wait for agreement before writing anything
to the registry. Once the operator agrees:

- **Body, title, severity, and blocker updates** (on unclaimed `proposed` tasks, using
  `tasks__edit_proposal` with the `revision` from `tasks__get_task`):
  - Append corrections as a dated **`Relevance check (YYYY-MM-DD, <main-SHA>)`**
    section at the end of the body — do **not** rewrite the original filing text, so
    the original proposal remains readable and each check traces to a commit.
  - Change `title` only where its figures or scope are wrong.
  - Update `severity` and `blocked_by` on `proposed` tasks where agreed.
  - Settle any operator answer from the pass into the task's body as a dated
    **operator direction** (e.g. `Operator direction (YYYY-MM-DD): …`), never only in
    a note.
- **Folds:** follow both cases of the existing convention, with **no blocker** added:
  - **When `<N>` is `proposed` (and unclaimed):** edit `<N>`'s body with
    `tasks__edit_proposal` to incorporate the folded task under a dated operator
    direction (updating `<N>`'s title, severity, or blockers if warranted). Mark the
    folded task with a `"Folded into N"` header if edited before closing, and list it
    for the operator to close in the tasks UI.
  - **When `<N>` is `refined` or `open`:** `<N>`'s body cannot be edited by an agent,
    so edit the folded task's body (`tasks__edit_proposal`) to open with a
    `"Folded into N"` header and a dated operator direction that it lands as a further
    commit on `<N>`'s branch (with no blocker added), and add a note on `<N>` with
    `tasks__add_note` (`for_operator: false`) telling `<N>`'s worker.
- **Operator UI actions:** list all closes (`already fixed`, `not applicable or not
  worth doing`, and folded tasks ready to close) and all blocker changes on `refined` or
  `open` tasks for the operator to apply in the tasks UI.

## 6. Afterwards: backstop check, cleanup, and outside findings

Run these steps cleanly and self-contained at the end of the pass:

1. **Backstop check (before cleanup):** re-run `git status --porcelain`,
   `git stash list`, `git show-ref`, and `git worktree list`, and compare against the
   baseline from before the pass. A difference matching a report's own worktree path or
   branch is the pass's own (or another session's concurrent work); inspect any other
   difference before blaming an agent. Remember that this check misses a further write
   to an already-dirty file, `.git/config` or `.git/hooks/` writes, and new files inside
   an untracked directory.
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
   file a new one with `tasks__propose`.
