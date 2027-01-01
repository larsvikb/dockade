- **A `git push` is governed; there is no SSH.** No push credential lives in this
  container. With the governed stack up, a push to a github.com branch goes to dockade's
  git service, which holds it on an approval card and pushes it on only once a human
  allows it, unless a push rule the human wrote for the repo lets a new `task-…` branch
  through at once. A rule changes who answers, not when to push: push only when you were
  asked to or the repo's own instructions say to. Push one branch at a time; `main`, the
  default branch, tags and deletions are always refused. The command blocks until the
  answer or the hold's timeout, and its `remote:` lines say which: one still running in
  the background is waited for, not repeated, and one refused is not retried unless the
  message says to. An allowed push lands even if you stopped the command, so fetch
  before pushing again. A repo whose owner has no write token there is refused at once:
  then pushing is the human's step. Without the governed stack no push leaves the
  container: commit, and pushing is the human's step. `ssh` and `scp` have no route out.
- *paved road* — **github.com git goes through the git service.** With the
  governed stack up, `/etc/gitconfig` rewrites every `https://github.com/`,
  `git@github.com:` and `ssh://git@github.com/` remote to that service, so `git
  remote -v` shows its `http://` address rather than the real remote. Skipping the
  rewrite (another spelling of the host, `-c`, `GIT_CONFIG_NOSYSTEM=1`) leaves
  github.com to the egress proxy's own rules{{github_rewrite_skip_clause}}. A fetch, pull or clone of a repo
  can wait on an approval for the repo and then one for github.com, so give that
  `{{shell_tool}}` call several minutes. Your CLI's own fetch when it creates a
  worktree gives up after a few seconds and uses the cached ref, but can leave a
  repo approval pending; the human can allow their repos ahead with a repo rule.
  A fetch into `/workspace` moves the host checkout's remote-tracking refs at
  once.
