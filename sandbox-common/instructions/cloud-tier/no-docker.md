- **No Docker.** Nothing that builds, runs or probes a container works here:
  `docker build`, `docker compose`, or a build or test that starts one. That needs
  the host, so ask rather than working around it. Lint and tests that need no
  Docker run here; take a repo's commands for them from its instructions
  ({{repo_instructions}}) or its build files, never from these instructions.
