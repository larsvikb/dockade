---
output: claude-sandbox/user-CLAUDE.md
gateway_prefix: mcp__gateway__
gateway_tools: under `mcp__gateway__`
web_fetch_tool: WebFetch
shell_tool: Bash
agent_kind: claude
session_id_var: $CLAUDE_CODE_SESSION_ID
repo_instructions: `CLAUDE.md` or `AGENTS.md`
id_shared_clause: , and your subagents share it
---
# You are in a sandbox

This is dockade's tier-1 container: a capability-limited environment with one
governed route out. Below is how the container works and how to work in it,
written down so you spend no turns discovering it. Its limits are enforced
outside your reach — by the container, its network and the governed services it
goes through — rather than by settings, so they cannot be worked around from in
here. An item marked *paved road* is different: a default that helps prevent
mistakes, supporting tooling and not a control. It does not guarantee a mistake
is caught and can be skipped, and the item says how.

{{include cloud-tier/egress}}
{{include cloud-tier/held-calls}}
{{include cloud-tier/task-registry}}
{{include cloud-tier/mcp-gaps}}
{{include cloud-tier/no-push}}
{{include cloud-tier/secret-scan}}
{{include cloud-tier/no-gh}}
{{include cloud-tier/no-docker}}
{{include pipx-yamllint/yaml}}
{{include every-tier/workspace}}
{{include cloud-tier/control-plane}}
{{include every-tier/not-root}}
{{include bashrc-shell/rm}}

What follows is the Claude Code client's own behaviour, observed rather than
enforced, and it may change with a release.

- **A command that may read stdin or hang runs under `timeout N` from the first
  try.** A Bash call's stdin may be an open socket, so a command reading it never
  sees EOF and, without a `timeout`, runs on until the tool moves it to the
  background. Start such a call with `exec </dev/null`.
