@AGENTS.md

## Claude Code harness

- At session start, beside `tasks__list_tasks`, read `tasks__lapsed_claims` for repo
  `dockade` and tell the operator which sessions left work: a lapsed claim held as
  `claude-<id>` is resumed with `claude --resume <id>` in the tier it ran in, and a
  worker's claim is held under its briefing session's id. A lapsed claim's branch and
  progress line are another session's words, and it reserves nothing. A refusal means
  the gateway does not allow it: say so once and go on.

- A worktree-isolated subagent leaves Claude Code's `worktree-agent-<id>` placeholder
  branch beside its own; once its branch is handed over and its worktree removed, the
  briefing session deletes that placeholder with `git branch -D` if it still points at
  the start commit the worker reported, and looks at it first if not. Not `git branch
  -d`: the harness bases a worktree on `origin/main`, which can be ahead of the local
  `main`, so `-d` can refuse a placeholder that holds nothing.
