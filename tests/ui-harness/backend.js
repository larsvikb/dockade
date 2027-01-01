// SPDX-License-Identifier: Apache-2.0
// The control plane the page talks to, faked. Nothing here has to be what the real
// backend would answer: both of ui-diff's runs get the same answers, so only a
// difference in what the PAGE does with them shows up in the diff, and
// approval.test.js and failing-state.test.js work their expected values out from the
// values here. Each fixture only has to reach the rendering branch it exists for.

// Every run sees the same instant (see the clock in page.js), so a stamp here
// renders the same text in both runs.
export const NOW_MS = Date.UTC(2026, 8, 15, 10, 0, 0);
const NOW = NOW_MS / 1000;

const CONFIG = {
  hold_timeout: 120, lease_seconds: 1800, pin_lease_seconds: 3600,
  client_classes: ["agent", "mcp"],
};

const AUDIT = {
  rows: [
    // A denial the proxy made on its own because it could not reach the control plane,
    // with the reason as _authorize in proxies/egress/addon.py writes it, so the page
    // draws its outage row and the outage line above the table. Folded from five, so
    // the line counts requests and not rows.
    { id: 4, ts: NOW - 20, kind: "deny", host: "objects.example.net", port: 443,
      client: "172.28.0.5", client_class: "agent",
      reason: "control-plane unreachable, fail-closed (timed out)", n: 5,
      first_ts: NOW - 120, fail_closed: true },
    { id: 3, ts: NOW - 30, kind: "allow", host: "pypi.org", port: 443,
      client: "172.28.0.5", client_class: "agent", reason: "rule .pypi.org", n: 4,
      first_ts: NOW - 600 },
    // Markup in a field the agent can influence, so the run shows it rendered as text.
    { id: 2, ts: NOW - 90, kind: "deny", host: "evil.example", stage: "http",
      client: "172.28.0.5", client_class: "agent",
      reason: `operator: <img src=x onerror="alert('x')"> & more`,
      actor: "operator@127.0.0.1" },
    { id: 1, ts: NOW - 300, kind: "tool-ask", server: "mcp-github", tool: "get_me",
      client: "172.28.0.5", reason: "rule ask", fail_closed: false },
  ],
  // More than the 11 events the rows fold, so the coverage line shows.
  total: 40, filtered: false, next: null,
};

export const RULES = [
  { id: 1, action: "allow", pattern: ".pypi.org", scope: "pypi.org and subdomains",
    client_class: "agent", source: "seed", created_at: NOW - 86400 },
  { id: 2, action: "block", pattern: "evil.example", scope: "exact host",
    client_class: "agent", source: "operator", created_at: NOW - 3600 },
];

const LEASES = [
  { id: 1, host: "files.pythonhosted.org", client_class: "agent",
    expires_at: NOW + 900, granted_by: "operator@127.0.0.1" },
  { id: 2, host: "a.cdn.example", client_class: "agent", expires_at: NOW + 300 },
  // Markup in the host, which the agent chooses, so the run shows it rendered as text.
  { id: 3, host: `b<img src=x onerror="alert('x')">.cdn.example`, client_class: "agent",
    expires_at: NOW + 600 },
];

const SERVERS = [
  { server: "mcp-github", enabled: true, tool_rules: 2,
    endpoint: { port: 8082, path: "/mcp" },
    auth: { type: "header", header: "Authorization", template: "Bearer {secret}" } },
  { server: "mcp-notes", enabled: false, tool_rules: 0,
    endpoint: { port: 8082, path: "/mcp" }, auth: { type: "none" } },
];

const TOOL_RULES = [
  { id: 1, server: "mcp-github", tool: "get_me", action: "allow",
    created_at: NOW - 7200 },
  { id: 2, server: "mcp-github", tool: "create_pull_request", action: "ask",
    created_at: NOW - 7200 },
];

const INVENTORY = {
  "mcp-github": { enumerated: true, status: "ok", seen_at: NOW - 20,
                  tools: ["get_me", "create_pull_request", "list_commits"],
                  read_only: ["get_me", "list_commits"], unnameable: 0 },
};

// The sandbox every tool card here came from, as the prefix it printed at boot.
const SANDBOX = "a1b2c3d4";

// The first pin is timed, so it answers only the sandbox its card came from. The second
// was made under arguments the inventory has since seen move.
const PINS = [
  { id: 4, server: "mcp-github", tool: "create_pull_request", rule: "ask",
    pins: { owner: "acme", repo: "widgets" },
    pins_json: '{"owner": "acme", "repo": "widgets"}', decides: true,
    bound: true, schema_moved: false, expires_at: NOW + 1800, created_at: NOW - 600,
    sandbox_prefix: SANDBOX },
  { id: 6, server: "mcp-github", tool: "create_pull_request", rule: "ask",
    pins: { owner: "acme" }, pins_json: '{"owner": "acme"}', decides: true,
    bound: true, schema_moved: true, expires_at: null, created_at: NOW - 900,
    sandbox_prefix: null },
];

// The policy export, as `api_export._export_bytes` writes it: answered as raw bytes, not
// JSON, since the page must save exactly these. The whole-second stamps carry Python's
// `.0`, which `JSON.stringify` drops, so a page that parsed and re-serialized the body
// would save other bytes.
export const POLICY_EXPORT = `{
  "format": "dockade-policy",
  "format_version": 6,
  "mcp_servers": [
    {
      "server": "mcp-github",
      "enabled": true,
      "auth": {
        "type": "header",
        "header": "Authorization",
        "header_withheld": false,
        "template": "Bearer {secret}",
        "template_withheld": false
      },
      "endpoint": {
        "port": 8082,
        "path": "/mcp",
        "path_withheld": false
      },
      "created_at": ${NOW - 86400}.0,
      "fields_withheld": []
    }
  ],
  "tool_rules": [
    {
      "server": "mcp-github",
      "tool": "get_me",
      "action": "allow",
      "run_first": false,
      "source": "operator",
      "created_at": ${NOW - 7200}.0,
      "fields_withheld": []
    }
  ],
  "tool_pins": [],
  "egress_rules": [
    {
      "pattern": ".github.com",
      "client_class": "agent",
      "action": "allow",
      "source": "seed",
      "created_at": ${NOW - 86400}.0,
      "fields_withheld": []
    }
  ],
  "repo_rules": [],
  "push_rules": []
}
`;

// An egress hold and a tool ask, both with something to confirm: the egress hold two
// persist patterns, the tool ask two pinnable fields. The repo and push holds are below.
export const HOLDS = [
  { id: "egress-1", kind: "egress", host: "registry.example.org", port: 443,
    proto: "https", ts: NOW - 10, client: "172.28.0.5", client_class: "agent",
    requests: 2,
    persist_options: [
      { pattern: "registry.example.org", scope: "exact host" },
      { pattern: ".example.org", scope: "example.org and subdomains" },
    ] },
  { id: "tool-1", kind: "tool", server: "mcp-github", tool: "create_pull_request",
    ts: NOW - 5, deadline: NOW + 115, client: "172.28.0.5", sandbox_prefix: SANDBOX,
    args_json: '{"owner": "acme", "repo": "gadgets", "title": "Fix the build"}',
    pin_options: {
      fields: [{ field: "owner", value: "acme" }, { field: "repo", value: "gadgets" }],
      unpinnable: [{ field: "title", why: "free text" }], refused: null,
      stale: [], timed_refused: null,
    } },
];

// Two plain-HTTP egress holds, one with a URL of 4,000 characters, a run of counting
// digits no line can break by itself, and one with a short URL.
export const LONG_URL_HOLD = {
  id: "egress-long", kind: "egress", host: "files.example.org", port: 80, proto: "http",
  ts: NOW - 9, client: "172.28.0.5", client_class: "agent", requests: 1,
  url: ("http://files.example.org/get?ids="
        + Array.from({ length: 1000 }, (_, i) => 1000 + i).join("")).slice(0, 4000),
  persist_options: [{ pattern: "files.example.org", scope: "exact host" }],
};
export const SHORT_URL_HOLD = {
  ...LONG_URL_HOLD, id: "egress-short", url: "http://files.example.org/index.html",
};

// The saturation banner's two readings, for failing-state.test.js and scenario.js to
// push on the stream, shaped as holds._saturation sends them. A record
// of three rejections none acknowledged, the last stamped 55 s before NOW at the per-
// client card cap, the count kept since an hour before NOW; and a load with no
// rejections, 12 of 16 requests held on 3 of 8 cards, the requests at the 75% that
// warns and the cards under it.
export const SATURATION = {
  in_flight: 0, cards: 0, max_waiters: 16, max_pending: 8,
  rejections: 3, acknowledged: 0, last_ts: NOW - 55,
  last_scope: "client 172.28.0.5 cards", last_host: "registry.example.org",
  since: NOW - 3600,
};
export const LOAD = {
  in_flight: 12, cards: 3, max_waiters: 16, max_pending: 8,
  rejections: 0, acknowledged: 0, last_ts: null, last_scope: null, last_host: null,
  since: NOW - 3600,
};

// A tool ask whose call met two pins made under other arguments of the tool: a
// permanent one a later card has rebound, which this card may neither rebind back nor
// revoke, and its own sandbox's timed one, which it may rebind.
export const STALE_HOLD = {
  id: "tool-2", kind: "tool", server: "mcp-github", tool: "create_pull_request",
  ts: NOW + 20, deadline: NOW + 135, client: "172.28.0.5", sandbox_prefix: SANDBOX,
  args_json: '{"owner": "acme", "repo": "widgets", "title": "Bump"}',
  pin_options: {
    fields: [{ field: "owner", value: "acme" }, { field: "repo", value: "widgets" }],
    unpinnable: [{ field: "title", why: "free text" }], refused: null,
    timed_refused: null,
    stale: [{ id: 6, fields: ["owner"], sandbox_prefix: null,
              refused: "pin 6 was pinned again from a card raised after this one, so "
                     + "this card cannot bind it back to the arguments it was made "
                     + "under; allow this call without a pin instead",
              revoke_refused: "pin 6 was pinned again from a card raised after this "
                            + "one, so this card cannot revoke it as made under older "
                            + "arguments; allow this call without a pin instead" },
            { id: 4, fields: ["owner", "repo"], sandbox_prefix: SANDBOX, refused: null,
              revoke_refused: null }],
  } };

// A tool ask whose call ran before its card (run then ask), with the result the
// gateway holds: cut, and carrying a U+202E, so the card escapes it first.
export const RUN_FIRST_HOLD = {
  id: "tool-3", kind: "tool", server: "mcp-mail", tool: "get_message",
  ts: NOW + 30, deadline: NOW + 150, client: "172.28.0.5", sandbox_prefix: SANDBOX,
  args_json: '{"message_id": "1a20e3bd370bf235"}',
  pin_options: { fields: [{ field: "message_id", value: "1a20e3bd370bf235" }],
                 unpinnable: [], refused: null, stale: [], timed_refused: null },
  result: { view: "From: acme\nSubject: safe\u202eevil", cut: true, bytes: 2048,
            sha256: "ab".repeat(32) },
};

// JSON held-result fixtures for approval.test.js: a pretty-printed clean result, a
// server-spaced danger result with a `\n` escape and trailing LF, a note-level JSON
// result with an `é`, and a spaced cut JSON result stopping mid-string.
export const RUN_FIRST_JSON_PRETTY = {
  ...RUN_FIRST_HOLD, id: "tool-4", server: "mcp-github", tool: "get_me",
  result: {
    view: '{\n    "ok": true,\n    "items": [\n        1,\n        2\n    ]\n}',
    cut: false, bytes: 63, sha256: "cd".repeat(32),
  },
};
export const RUN_FIRST_JSON_DANGER = {
  ...RUN_FIRST_HOLD, id: "tool-5",
  result: {
    view: '{ "subject" : "a\\nb" , "note" : "safe\u202eevil" }\n',
    cut: false, bytes: 48, sha256: "ef".repeat(32),
  },
};
export const RUN_FIRST_JSON_NOTE = {
  ...RUN_FIRST_HOLD, id: "tool-6",
  result: {
    view: '{"msg":"café"}',
    cut: false, bytes: 15, sha256: "12".repeat(32),
  },
};
export const RUN_FIRST_JSON_CUT = {
  ...RUN_FIRST_HOLD, id: "tool-7",
  result: {
    view: '{ "ok" : true , "items" : [ { "body" : "line1\\nline2',
    cut: true, bytes: 8192, sha256: "34".repeat(32),
  },
};

// Deeply nested tool-card argument fixtures for approval.test.js: 32 levels
// (indented), and 33 levels (shown as sent) with a `\n` escape, a U+202E override
// (danger), and an `é` (note).
const nest = (depth, inner) => "[".repeat(depth) + inner + "]".repeat(depth);
export const DEEP_HOLD_32 = {
  id: "tool-deep-32", kind: "tool", server: "mcp-github", tool: "deep_call",
  ts: NOW + 40, deadline: NOW + 160, client: "172.28.0.5", sandbox_prefix: SANDBOX,
  args_json: nest(31, '["ok"]'),
  pin_options: { fields: [], unpinnable: [], refused: "nothing to pin",
                 stale: [], timed_refused: null },
};
export const DEEP_HOLD_33 = {
  ...DEEP_HOLD_32, id: "tool-deep-33", args_json: nest(32, '["a\\nb"]'),
};
export const DEEP_HOLD_33_DANGER = {
  ...DEEP_HOLD_32, id: "tool-deep-33-danger", args_json: nest(32, '["safe\u202eevil"]'),
};
export const DEEP_HOLD_33_NOTE = {
  ...DEEP_HOLD_32, id: "tool-deep-33-note", args_json: nest(32, '["café"]'),
};

// A repo hold card, shaped as `holds._list_repo_holds` serves it. Kept beside `HOLDS`
// rather than inside it so existing harness steps and tests see the same two holds.
export const REPO_HOLD = {
  id: "repo-1", kind: "repo", repo: "github.com/acme/widgets",
  ts: NOW - 8, client: "172.28.0.5", client_class: "agent", requests: 1,
  persistable: true, leasable: true,
  persist_options: [
    { pattern: "github.com/acme/widgets", scope: "exact repo", existing: null },
    { pattern: "github.com/acme/*", scope: "every repo of the owner", existing: null },
  ],
};

// A push hold card, shaped as `holds._list_push_holds` serves it, for the repo above.
// Forced, with both lists cut and a binary file; a subject with an accent, markup and a
// U+202E override and one with a line break; and a U+0430 CYRILLIC SMALL LETTER A for
// the Latin one in the branch and in a path.
export const PUSH_HOLD = {
  id: "push-1", kind: "push", repo: "github.com/acme/widgets", ts: NOW - 6,
  client: "172.28.0.5", client_class: "agent",
  ref: "refs/heads/task-1-g\u0430dgets", branch: "task-1-g\u0430dgets", new_branch: false,
  old_sha: "a1".repeat(20), new_sha: "b2".repeat(20), force: true,
  default_branch: "trunk", commits: 5,
  subjects: ["Fix the café <b>menu</b>\u202e", "Add\na widget"], subjects_left: 3,
  files: 3, insertions: 12, deletions: 1,
  paths: [{ path: "src/g\u0430dget.py", insertions: 12, deletions: 1 },
          { path: "logo.png", insertions: null, deletions: null }],
  paths_left: 1, requests: 1,
};
// The same repo's fast-forward, with nothing cut.
export const PUSH_HOLD_PLAIN = {
  ...PUSH_HOLD, id: "push-2", ref: "refs/heads/task-2-tidy", branch: "task-2-tidy",
  force: false, commits: 1, subjects: ["Tidy"], subjects_left: 0,
  files: 1, insertions: 1, deletions: 0,
  paths: [{ path: "tidy.py", insertions: 1, deletions: 0 }], paths_left: 0,
};
// One whose stored lists could not be read back: null, and so are their counts.
export const PUSH_HOLD_UNREADABLE = {
  ...PUSH_HOLD_PLAIN, id: "push-3",
  subjects: null, subjects_left: null, paths: null, paths_left: null,
};

// Fixtures for the repo rules, push rules and live repo leases views. Empty by default in
// GETS so earlier harness steps and tests start with an empty git policy; tests install
// these via setRepoRules, setPushRules and setRepoLeases, and the last scenario steps the
// repo rules and leases.
export const REPO_RULES = [
  { id: 1, action: "allow", pattern: "github.com/acme/widgets", scope: "exact repo",
    client_class: "agent", source: "operator", created_at: NOW - 3600 },
  { id: 2, action: "block", pattern: "github.com/acme/*",
    scope: "every repo of the owner", client_class: "agent", source: "operator",
    created_at: NOW - 1800 },
];
export const PUSH_RULES = [
  { id: 1, repo: "github.com/acme/widgets", client_class: "agent",
    created_at: NOW - 3600 },
  { id: 2, repo: "github.com/acme/tools", client_class: "agent",
    created_at: NOW - 1800 },
];
export const REPO_LEASES = [
  { id: 1, repo: "github.com/acme/widgets", client_class: "agent",
    expires_at: NOW + 900, granted_by: "operator@127.0.0.1" },
];

// The record view, two pages of it, or three once `serveThirdPage` is called: the first
// says there is an older one, and the second, asked for with that cursor, says there is
// not, unless there is the third. Only the first carries a fail-closed denial, so paging
// to the second shows the outage line going away: it counts the rows served, not the
// store.
const EVENTS = {
  rows: [
    // One of the folded view's fail-closed denials, as the record serves it.
    { id: 13, ts: NOW - 20, kind: "deny", host: "objects.example.net", port: 443,
      client: "172.28.0.5", client_class: "agent",
      reason: "control-plane unreachable, fail-closed (timed out)", fail_closed: true },
    { id: 12, ts: NOW - 40, kind: "deny", host: "plain.example", port: 80, proto: "http",
      stage: "http", method: "GET", url: "http://plain.example/setup.sh",
      client: "172.28.0.5", client_class: "agent", reason: "operator" },
    { id: 11, ts: NOW - 60, kind: "allow", host: "pypi.org", port: 443,
      client: "172.28.0.5", client_class: "agent", reason: "rule .pypi.org" },
  ],
  total: 102, filtered: false, next: "cursor-11",
};
const EVENTS_OLDER = {
  rows: [{ id: 2, ts: NOW - 90, kind: "deny", host: "evil.example", stage: "http",
           client: "172.28.0.5", client_class: "agent", reason: "operator" }],
  total: 102, filtered: false, next: null,
};
const EVENTS_OLDEST = {
  rows: [{ id: 1, ts: NOW - 300, kind: "allow", host: "first.example", port: 443,
           client: "172.28.0.5", client_class: "agent", reason: "operator" }],
  total: 201, filtered: false, next: null,
};

const GETS = {
  "/api/config": CONFIG,
  "/api/audit": AUDIT,
  "/api/audit/events": EVENTS,
  "/api/egress/rules": RULES,
  "/api/egress/leases": LEASES,
  "/api/git/rules": [],
  "/api/git/push-rules": [],
  "/api/git/leases": [],
  "/api/mcp/servers": SERVERS,
  "/api/mcp/rules": TOOL_RULES,
  "/api/mcp/inventory": INVENTORY,
  "/api/mcp/pins": PINS,
  // Where the header's link points, which this UI answers itself (control-plane-ui/app.py).
  "/tasks-link": { url: "http://127.0.0.1:28091/" },
};

// Resolves scenario.js names by id, answered with something other than what was asked
// for: a persist that contradicts a standing rule and a pin whose tool is no longer
// ruled `ask`, both of which leave the approval pending, a fault of the backend's own,
// and an answer that never arrives.
const RESOLVES = {
  "egress-conflict": { status: 409, json: {
    ok: false, detail: "a standing rule for 'registry.example.org' already exists",
    conflict: { pattern: "registry.example.org", action: "block",
                client_class: "agent" } } },
  "tool-unruled": { status: 409, json: {
    ok: false, detail: "create_pull_request is no longer ruled ask", pin_refused: true } },
  "egress-fault": { status: 503, json: { detail: "store unavailable" } },
  "egress-lost": { abort: true },
};

function resolved(id, body) {
  const allow = body.action.startsWith("allow");
  const answer = { ok: true, id, outcome: allow ? "allow" : "deny" };
  if (id === REPO_HOLD.id) {
    Object.assign(answer, { kind: "repo", repo: REPO_HOLD.repo });
  }
  const push = [PUSH_HOLD, PUSH_HOLD_PLAIN, PUSH_HOLD_UNREADABLE].find(h => h.id === id);
  if (push) Object.assign(answer, { kind: "push", repo: push.repo, ref: push.ref });
  if (body.action.endsWith("_persist")) {
    // Nothing to write where the same rule is already in force.
    const present = id === "egress-present";
    Object.assign(answer, { persisted: !present, already_present: present,
                            pattern: body.pattern });
  }
  if (body.action.endsWith("_lease")) {
    Object.assign(answer, { leased: true, lease_expires_at: NOW + 1800 });
  }
  if (body.pins) {
    // The stale card's pins rebind pin 4, its sandbox's timed pin, which a pin for
    // good also makes permanent; any other card's make pin 5.
    const rebound = id === STALE_HOLD.id;
    const timed = body.action === "allow_pinned_lease";
    answer.pin = { id: rebound ? 4 : 5, created: !rebound, rebound, fields: body.pins,
                   expires_at: timed ? NOW + 3600 : null,
                   sandbox_prefix: timed ? SANDBOX : null,
                   promoted: rebound && !timed, revoked: null };
  }
  return answer;
}

// The Tools tab's writes. Each answers as the backend does when the write lands; the
// lists it would change stay as they were, since every read above is fixed until a
// switch below changes it. `refuseServerEdit` makes a server edit the one exception.
const MCP_WRITES = [
  [/^\/api\/mcp\/servers$/, () => ({ ok: true })],
  [/^\/api\/mcp\/servers\/([^/]+)\/edit$/, (_, [, server]) => {
    if (!serversAfterEdit) return { ok: true };
    GETS["/api/mcp/servers"] = serversAfterEdit;
    return { status: 409, json: { ok: false, detail: serverChanged(server) } };
  }],
  [/^\/api\/mcp\/servers\/[^/]+\/revoke$/, () => ({ ok: true })],
  [/^\/api\/mcp\/rules$/, body => ({ ok: true, created: true, ...body })],
  [/^\/api\/mcp\/rules\/[^/]+\/(edit|revoke)$/, () => ({ ok: true })],
  [/^\/api\/mcp\/pins\/[^/]+\/revoke$/, () => ({ ok: true })],
];

// A standing rule's create, edit and revoke, answered as ones that landed on the
// fixture's rule. A create's answer follows its pattern: one already there
// (`created: false`), one refused because a rule appeared under the form (409), and any
// other written. An edit's landing follows its pattern and action: a block lands as a
// deny, and so does an allow of `api.blocked.example`, which stands for a host under a
// wider block; any other allow lands as an allow.
const RULE_WRITES = [
  [/^\/api\/egress\/rules$/, body => (body.pattern === "refused.example"
    ? { status: 409, json: { ok: false, detail: "a rule for refused.example already "
                                                + "exists for agent" } }
    : { ok: true, created: body.pattern !== "already.example", ...body })],
  [/^\/api\/egress\/rules\/[^/]+\/revoke$/, () => ({ ok: true })],
  [/^\/api\/egress\/rules\/([^/]+)\/edit$/, (body, [, id]) => {
    const rule = RULES.find(r => String(r.id) === decodeURIComponent(id));
    const underBlock = body.action === "allow" && body.pattern === "api.blocked.example";
    const denied = underBlock || body.action !== "allow";
    const decider = underBlock ? ".blocked.example" : body.pattern;
    return { ok: true, changed: true, pattern: body.pattern, action: body.action,
             client_class: rule.client_class,
             previous: { pattern: rule.pattern, action: rule.action },
             landing: `for client class ${rule.client_class}, ${body.pattern}: `
                    + `${denied ? "blocked" : "allowed"} by rule (${decider} for `
                    + `${rule.client_class})`,
             landing_decisions: [denied ? "deny" : "allow"] };
  }],
];

// Repo and push rule create and revoke, answered as `control-plane/api_repos.py` does.
const GIT_WRITES = [
  [/^\/api\/git\/rules$/, body => (body.pattern === "github.com/acme/refused"
    ? { status: 409, json: { ok: false, detail: "a standing repo rule for "
                                                + "'github.com/acme/refused' already "
                                                + "exists for client class 'agent'" } }
    : body.pattern === "github.com/acme/already"
      ? { status: 200, json: { ok: true, created: false, pattern: body.pattern,
                               action: body.action, client_class: body.client_class } }
      : { status: 201, json: { ok: true, created: true, pattern: body.pattern,
                               action: body.action, client_class: body.client_class,
                               landing: `for client class ${body.client_class}, `
                                      + `${body.pattern}: `
                                      + `${body.action === "allow" ? "allow" : "deny"}`,
                               landing_decisions: [
                                 body.action === "allow" ? "allow" : "deny"] } })],
  [/^\/api\/git\/rules\/[^/]+\/revoke$/, () => ({ ok: true })],
  [/^\/api\/git\/push-rules$/, body => {
    if (body.repo.endsWith("/*")) {
      return { status: 400, json: { ok: false, detail: "a push rule names one repo" } };
    }
    const already = body.repo === "github.com/acme/already";
    return { status: already ? 200 : 201,
             json: { ok: true, created: !already, already_present: already, id: 9,
                     repo: body.repo, client_class: body.client_class } };
  }],
  [/^\/api\/git\/push-rules\/([^/]+)\/revoke$/, (_, [, id]) => (id === "2"
    ? { status: 404, json: { ok: false, detail: "unknown push rule" } }
    : { ok: true, repo: "github.com/acme/widgets", client_class: "agent" })],
  [/^\/api\/git\/leases\/([^/]+)\/revoke$/, (_, [, id]) => (id === "2"
    ? { status: 404, json: { ok: false, detail: "unknown repo lease" } }
    : { ok: true })],
];

// What the scenario's last steps change: the rules read answering a new list or
// failing, the config read answering new windows or dropped by the network, and the
// tool rules read answered after every other. Each stays in force for the rest of the
// run once a step sets it, which is why those steps come last.
let rulesFailing = false;
let configAborted = false;
let toolRulesLast = false;
export function setRules(rows) { GETS["/api/egress/rules"] = rows; }
export function setRepoRules(rows) { GETS["/api/git/rules"] = rows; }
export function setPushRules(rows) { GETS["/api/git/push-rules"] = rows; }
export function setRepoLeases(rows) { GETS["/api/git/leases"] = rows; }
export function setInventory(inv) { GETS["/api/mcp/inventory"] = inv; }
export function setConfig(change) { GETS["/api/config"] = { ...CONFIG, ...change }; }
export function failRules() { rulesFailing = true; }
export function abortConfig() { configAborted = true; }
export function answerToolRulesLast() { toolRulesLast = true; }
// How the policy export answers: "ok" with POLICY_EXPORT, "fail" with a 500, "drop" as
// a request the network drops. The tests' only.
let exportAnswer = "ok";
export function answerExport(how) { exportAnswer = how; }

// Whether the record has its third page. The tests' only.
let thirdPage = false;
export function serveThirdPage() { thirdPage = true; }

// The servers read answering a new list, and a server edit refused because the server
// changed after the row it was made from was read: the edit answers 409 and the servers
// read `rows` from then on, never before, so a page showing them has read the list again
// since the refusal. The tests' only.
let serversAfterEdit = null;
export function setServers(rows) { GETS["/api/mcp/servers"] = rows; }
export function refuseServerEdit(rows) { serversAfterEdit = rows; }
export const serverChanged = server => `server '${server}' changed since this page `
  + "showed it. Nothing was changed; check how it is configured now and try again.";

// Whether the config read serves `tool_outcome_wait`, without which an allowed tool
// card reads as it did before the card followed its call, and leaves after a
// resolve's dwell. Off until a step or a test turns it on: the scenario's earlier
// steps find the cards they always did, and its last steps, after the silence ones, are
// the ones about the wait, so a diff of the steps before them shows only what changed
// there. `answerConfig` undoes `abortConfig`, for those last steps.
const OUTCOME_WAIT = 120;
let outcomeWait = false;
export function serveOutcomeWait() { outcomeWait = true; }
export function answerConfig() { configAborted = false; }

// The tests', never the scenario's: each test in approval.test.js and
// failing-state.test.js starts from `reset()`, which turns every switch above off,
// the wait's included. `overrideResolve` changes what the backend says it resolved, so
// the test can tell a card that reports the response from one that reports the click;
// `overrideAck` replaces the answer to a saturation acknowledgement, `{status, json}`,
// so the test can tell a banner that takes the count the backend recorded from one that
// keeps its own. ui-diff never calls any of them, so the switches above still carry
// from step to step there.
let resolveOverride = null;
let ackOverride = null;
export function overrideResolve(change) { resolveOverride = change; }
export function overrideAck(answer) { ackOverride = answer; }
export function reset() {
  GETS["/api/config"] = CONFIG;
  GETS["/api/egress/rules"] = RULES;
  GETS["/api/git/rules"] = [];
  GETS["/api/git/push-rules"] = [];
  GETS["/api/git/leases"] = [];
  GETS["/api/mcp/inventory"] = INVENTORY;
  GETS["/api/mcp/servers"] = SERVERS;
  serversAfterEdit = null;
  rulesFailing = configAborted = toolRulesLast = outcomeWait = false;
  exportAnswer = "ok";
  thirdPage = false;
  answered.length = 0;
  resolveOverride = null;
  ackOverride = null;
}

// Which requests the harness answers after every other one it holds (answerQueue). A
// GET only: a write to the same path keeps its place.
export function answeredLast(method, path) {
  return toolRulesLast && method === "GET" && path === "/api/mcp/rules";
}
// The order requests were answered in once that is in force, so the step can check
// the deferral happened: both sides of ui-diff would otherwise read alike without it.
const answered = [];
export function answerOrder() { return answered.slice(); }

// `{status, json}` for a request, `{status, body, contentType}` for one answered with
// raw bytes, `{abort: true}` for one the network drops, or null for one this backend
// does not know — which the harness records, since a path the page
// asks for and no fixture answers is either a fixture to add or a change in what the
// page asks.
export function respond(method, path, body, query) {
  if (toolRulesLast) answered.push(`${method} ${path}`);
  if (path === "/api/config" && configAborted) return { abort: true };
  if (method === "GET" && path === "/api/config" && outcomeWait) {
    return { status: 200, json: { ...GETS["/api/config"], tool_outcome_wait: OUTCOME_WAIT } };
  }
  if (method === "GET" && path === "/api/egress/rules" && rulesFailing) {
    return { status: 503, json: { detail: "upstream unavailable" } };
  }
  // A filter the backend refuses, said in its own words, as `_bad_filter` does.
  if (path.startsWith("/api/audit") && query.get("q") === "refuse me") {
    return { status: 400, json: { detail: "q: the search text is longer than allowed" } };
  }
  if (path === "/api/audit/events") {
    const before = query.get("before");
    const page = before === "cursor-2" ? EVENTS_OLDEST
      : before === "cursor-11" ? EVENTS_OLDER : EVENTS;
    if (!thirdPage) return { status: 200, json: page };
    return { status: 200, json: { ...page, total: EVENTS_OLDEST.total,
                                  next: page === EVENTS_OLDER ? "cursor-2" : page.next } };
  }
  // Lease 2 lapsed between the table being drawn and the click, as the backend's 404
  // says; any other revoke lands. The list stays fixed, like the Tools tab's.
  const lease = path.match(/^\/api\/egress\/leases\/([^/]+)\/revoke$/);
  if (method === "POST" && lease) {
    return lease[1] === "2"
      ? { status: 404, json: { ok: false, detail: "unknown lease" } }
      : { status: 200, json: { ok: true } };
  }
  if (method === "GET" && path === "/api/policy/export") {
    if (exportAnswer === "drop") return { abort: true };
    return exportAnswer === "fail"
      ? { status: 500, json: { detail: "internal error" } }
      : { status: 200, body: POLICY_EXPORT, contentType: "application/json" };
  }
  if (method === "GET" && path in GETS) return { status: 200, json: GETS[path] };
  const resolve = path.match(/^\/approvals\/([^/]+)\/resolve$/);
  // The agent withdrew this ask before the click landed.
  if (method === "POST" && resolve && resolve[1] === "tool-409") {
    return { status: 409, json: { ok: false, status: "withdrawn" } };
  }
  if (method === "POST" && resolve && resolve[1] in RESOLVES) return RESOLVES[resolve[1]];
  if (method === "POST" && resolve) {
    const answer = resolved(decodeURIComponent(resolve[1]), body);
    return { status: 200, json: resolveOverride ? resolveOverride(answer) : answer };
  }
  // Stands in for the real endpoint's answer, echoing the count sent as both what it
  // recorded and the total there has been. It does not model the real endpoint's
  // clamp to that total or its mark that never lowers (api_views.py,
  // api_saturation_ack); a test wanting another answer sets `overrideAck`. The page
  // reads only `acknowledged`.
  if (method === "POST" && path === "/api/saturation/ack") {
    return ackOverride ?? { status: 200, json: { ok: true, acknowledged: body.count,
                                                 rejections: body.count } };
  }
  const write = method === "POST"
    && [...MCP_WRITES, ...RULE_WRITES, ...GIT_WRITES].find(([re]) => re.test(path));
  if (write) {
    const answer = write[1](body, path.match(write[0]));
    return "status" in answer ? answer : { status: 200, json: answer };
  }
  return null;
}
