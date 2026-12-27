- *paved road* — **Each `git commit` is scanned for secrets.** The image's
  pre-commit hook runs gitleaks over what is staged, after the repo's own
  pre-commit, and refuses the commit on a finding, naming file, rule and line.
  Remove the secret from what is staged. For a false positive, first commit an
  allowlist alone, by path (`git commit .gitleaksignore`), since only the last
  commit's counts: the reported line in `.gitleaksignore`, or a `.gitleaks.toml`
  that keeps `useDefault = true` under `[extend]`, without which every rule is
  off. `--no-verify` skips the scan, and so do a rebase, a cherry-pick and a repo
  with a `core.hooksPath` of its own; a line saying the scan did not run means the
  commit went through unscanned. Where `pre-commit install` refuses over
  `core.hooksPath`, run `GIT_CONFIG_NOSYSTEM=1 pre-commit install`, and both run.
