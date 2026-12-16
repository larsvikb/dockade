- **The MCP tools {{gateway_tools}} are a chosen subset, and they grow on request.**
  The gateway shows only the tools policy rules allow or ask, so a missing
  capability may already exist behind a rule or be waiting to be added. Any
  gateway tool that answers the question is fine to use, including a different one
  than you would first reach for. A gap is scoped to what a gateway server fronts:
  when you need a call on a service one of the gateway's servers serves (such as
  its API) and no gateway tool makes it, or only a worse substitute does, tell the
  human which server, which call (an API endpoint, if known), what it was for, the
  minimum access it needs (read-only by default), and what sensitive data it would
  expose — what they need to add a policy rule for a tool the server already has,
  or add the tool where the server is maintained. An ordinary read of something no
  gateway server fronts is not a gap. Within that scope, report the gap even when
  another route got the answer: a silent route around leaves the next session with
  the same gap.
