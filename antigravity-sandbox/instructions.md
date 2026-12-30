---
output: antigravity-sandbox/user-AGENTS.md
gateway_prefix:
gateway_tools: of the `gateway` MCP server
web_fetch_tool: curl
shell_tool: run_command
agent_kind: agy
session_id_var: $DOCKADE_SESSION_ID
repo_instructions: `AGENTS.md` or `CLAUDE.md`
id_shared_clause: , and your subagents and a chat started with `/new` share it; a new `agy` process gets a new one
hang_clause:
github_rewrite_skip_clause:  (unless bypassed by `NO_PROXY`, below)
github_no_proxy_clause: , except where `NO_PROXY` bypasses `github.com` (below)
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
- *paved road* — **Direct `github.com` requests bypass the egress proxy via `NO_PROXY`
  / `no_proxy`.** The launcher adds `github.com` so `agy`'s own startup request does
  not raise an approval card on every conversation and subagent start; this is noise
  reduction, not containment (the firewall still drops direct outbound connections).
  `git-service` fetches and pushes via `/etc/gitconfig` and `raw.githubusercontent.com`
  / `objects.githubusercontent.com` are unaffected. Because most HTTP clients
  (`curl`, `git`, `wget`, Python's `urllib`, Go, Node's `fetch`) match subdomains for a
  bare `github.com` entry, direct `*.github.com` requests (such as `api.github.com`)
  also fail at DNS without a card or audit row; Node's `http`/`https` modules match the
  apex only. For an intentional proxied request, use `curl --noproxy ''`, or
  `env -u NO_PROXY -u no_proxy` for one external command (which drops local and
  service exemptions too, so never use it for `localhost` or the git service).
{{include cloud-tier/no-docker}}
{{include pipx-yamllint/yaml}}
{{include every-tier/workspace}}
- **`/refs/<name>`, when present, is reference material.** Host directories the
  human mounted read-only for you to read. Changes belong in the checkout.
{{include cloud-tier/control-plane}}
{{include every-tier/not-root}}

What follows is the agy client's own behaviour, observed rather than enforced, and
it may change with a release.

{{include open-stdin-shell/timeout}}
