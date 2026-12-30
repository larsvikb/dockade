- **MCP tools are governed per tool, and one may be held for a human.** The tools
  {{gateway_tools}} are brokered by a gateway that asks policy before every
  call. Three answers: it runs, it is refused, or it is **held for approval**. A held
  call comes back in one of two ways, as your client supports, and neither is a failure
  or a hang.
  **As a background task:** a human is being asked, and the result is delivered to you
  after they have answered. Do other work, and do not call the tool again. If you no
  longer want the call, stop the task: that takes the question back. It does not undo a
  call: one already approved may have started, and one set to run first was made before
  the question. You are not told which, so check before repeating it. For an agent you
  launch, the call may instead simply wait for the human. If you are told the client
  cannot follow the task, its server task id is the id to pass to `resume_tool_call`.
  **As a *result* saying so, carrying an id:** finish it with `resume_tool_call` and the
  same id.
  **Re-calling it while the answer is still pending is free** — nothing runs, the id
  stays good. Nothing pushes this answer to you, so you choose how to collect it:
  pass `wait_seconds` and the call blocks until the human answers (capped, and well
  inside any timeout), or do other work and come back with a zero wait. Prefer the
  wait when you have nothing else to do and the zero wait when you have. Either way
  give up after a few tries: the held result says when its question expires, and a
  human who has stepped away is not helped by spinning. Calling the TOOL again is
  the different thing: unless its arguments are identical and the first is still
  pending, it raises a **second** question for the same person. If you no longer
  want a held call, `withdraw_tool_call` with the same id takes the question back —
  use it the moment your plan changes. A tool whose description begins
  "Approval required" is one of these, so you can plan around it rather than
  discover it. A refusal says whether retrying can help, and means it: most say it
  will not; one saying "too many held calls are waiting" says when it can succeed
  and how often to try.
