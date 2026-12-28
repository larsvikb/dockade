- **Egress goes through the governed proxy or not at all.** Allowlisted hosts
  work normally. An unknown host is not refused outright — it is **held for a
  human decision**, so a request can hang until someone approves it or a timeout
  fires. Prefer `{{web_fetch_tool}}` over raw sockets, and expect a first request to a new
  host to be slow, or to time out while the decision is still pending. A refusal is
  either an answer or a wait. A 403 from the proxy, with or without its `egress denied
  by policy` body, or a fetch the client calls blocked, is the answer: do not retry it.
  A 503 from the proxy, with or without its `egress not decided` body, a refusal shown
  only as refused, or a timeout on a new host is not a no: **retry once after a
  minute**, then say so rather than retry on.
  Node's `fetch` tunnels an `http://` URL, which the proxy refuses on any external
  host, so use `https://` or curl. Reach a server of your own at `localhost` or
  `127.0.0.1`: by the container's hostname or `0.0.0.0`, every client that honours
  the proxy variables asks the proxy for it, and is refused.
