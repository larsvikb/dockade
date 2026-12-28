- **A command that may read stdin or hang runs under `timeout N` from the first
  try.** A {{shell_tool}} call may have an open stdin, so a command reading it never
  sees EOF and, without a `timeout`, runs on{{hang_clause}}.
  Start such a call with `exec </dev/null`.
