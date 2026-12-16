@AGENTS.md

## Claude Code harness

- A lapsed claim held as `claude-<id>` is resumed with `claude --resume <id>` from
  the repo's checkout in the tier it ran in.

- A worktree-isolated subagent leaves Claude Code's `worktree-agent-<id>` placeholder
  branch beside its own; once its branch is handed over and its worktree removed, the
  briefing session deletes that placeholder with `git branch -D` if it still points at
  the start commit the worker reported, and looks at it first if not. Not `git branch
  -d`: the harness bases a worktree on `origin/main`, which can be ahead of the local
  `main`, so `-d` can refuse a placeholder that holds nothing.
