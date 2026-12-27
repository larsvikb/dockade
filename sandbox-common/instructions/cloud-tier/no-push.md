- **No `git push`, no SSH.** No push credential lives in this container: with
  the governed stack up, dockade's git service refuses a push with a message git
  prints, and `ssh` and `scp` have no route out. Branch and commit here; pushing
  is the human's step.
- *paved road* — **github.com git goes through the git service.** With the
  governed stack up, `/etc/gitconfig` rewrites every `https://github.com/`,
  `git@github.com:` and `ssh://git@github.com/` remote to that service, so `git
  remote -v` shows its `http://` address rather than the real remote. Skipping the
  rewrite (another spelling of the host, `-c`, `GIT_CONFIG_NOSYSTEM=1`) leaves
  github.com to the egress proxy's own rules. A fetch, pull or clone of a repo
  can wait on an approval for the repo and then one for github.com, so give that
  `{{shell_tool}}` call several minutes. Your CLI's own fetch when it creates a
  worktree gives up after a few seconds and uses the cached ref, but can leave a
  repo approval pending; the human can allow their repos ahead with a repo rule.
  A fetch into `/workspace` moves the host checkout's remote-tracking refs at
  once.
