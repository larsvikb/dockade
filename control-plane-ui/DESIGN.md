# Control-plane UI — the approval page and its browser boundary

The frontend that puts the control plane in front of a human: the guards between the
published loopback port and a browser, how the page keeps a failing state visible, and
how it shows a tool ask's payload. Every block here is about code in this directory and
its tests. What the page presents is decided in the backend, and designed in
`control-plane/DESIGN.md`. What stays in the root is the frontend's place in the system,
and the threat no guard in a browser can close: `DESIGN.md` → "Approval UI — the one
surface that can grant egress".

## The browser boundary

**Browser-facing guards on the frontend (and their honest limit).** The frontend
publishes the API that GRANTS — `POST /approvals/{id}/resolve` is self-approval if
reached, and so are the policy writes it relays (writing an egress, repo, push or MCP
tool rule, revoking an egress or repo block, enabling an MCP server that has allow
rules) — on host loopback, with no auth. Loopback binding is not a
defense against **DNS rebinding**: a page the operator visits can point its own name
at `127.0.0.1`, at which point it is *same-origin* with the frontend, so there is no
preflight and responses are readable — it can list the pending approvals (obtaining
the `uuid4` ids a blind attacker cannot guess) and resolve them. That is the vector
that matters most here, but plain CSRF is not self-blocking either, as this once
claimed: a JSON body does not force a preflight (a typeless `Blob` is sent with no
`Content-Type`, which is CORS-safelisted). FastAPI's `strict_content_type` default
declines to read that untyped body as JSON, so a route with a body model (`resolve`
among them, and every route that grants) answers 422 to it. The guard does not rest on
that: it is a framework default nothing here sets or tests, and some relayed
state-changing routes take no body at all, so there is nothing to type. Those are
`api_egress.revoke_lease`, `api_repos`'s `revoke_repo_rule`, `revoke_push_rule` and
`revoke_repo_lease`, and `api_mcp`'s `revoke_mcp_rule` and `revoke_mcp_pin`, keyed by
a sequential id, and
`revoke_mcp_server`, keyed by the server's name: none has a `uuid4` to guess, and a
cross-site form POST reaches each without a preflight. Today they only revoke — though
revoking a repo block rule loosens policy with no body, where revoking an egress rule
(api_egress.revoke_rule) takes a body model that FastAPI rejects with a 422 when the
body is untyped or form-encoded, so only the `Sec-Fetch-Site`/`Origin` guard stands in
front of `revoke_repo_rule`. The `resolve` id is blind for a tool ask too: the agent is handed a
resume token, never the id (DESIGN.md, "Resumption is a tool, keyed on a resume token").
Four structural guards sit in front: three that every UI installs from
`ui-common/guards.py`, and the relay's own table in
`control-plane-ui/app.py`:

- **Host allowlist** (`CONTROL_UI_ALLOWED_HOSTS`, default `127.0.0.1,localhost,::1`)
  — closes rebinding. Rebinding *requires* the attacker's own name in `Host`, and
  `Host` is a forbidden header JS cannot set, so this removes the attack class
  rather than raising its cost. Compared without the port, and fails closed at
  import on an empty list, both for the reasons at `allowed_hostnames` in
  `ui-common/guards.py`.
- **Cross-origin state changes refused** — `Sec-Fetch-Site` when present, else
  `Origin` compared as a full authority (host *and* port) against the request's own
  `Host`: a page on another localhost port is another origin, and a page the agent
  wrote into the workspace is one dev server away from being served on one. Both
  headers absent means no browser is calling, so there is no CSRF to stop and
  refusing would only break scripting. Load-bearing, per the paragraph above.
  One read is refused the same way, `GET /approvals/stream`: it never ends, so another
  page, one on another localhost port included, could hold enough of them open to use
  up the browser's connections to this host and starve the operator's feed. For a read,
  both headers absent does not mean no browser: a `no-cors` GET or a navigation carries
  no `Origin`, so without `Sec-Fetch-Site` (an older browser, or this UI on plain HTTP
  under a name that is not localhost) another page's read looks like curl and passes.
- **Relay path allowlist** — only the paths the UI actually uses are proxied. The
  backend surface is not uniformly browser-appropriate: reaching `POST /authorize`
  from a page means forged audit rows and consumed hold slots on the governance
  authority. The old catch-all `/{path:path}` relayed it. The task registry's operator
  API is no upstream of this UI: its page is `tasks-ui/`, with a table of its own.
  The table is held with `fullmatch`, so it does not lean on what the router does with
  a trailing newline, which a starlette release changed (NOTES.md, "Starlette's router
  and a trailing newline").
- **Refusal to be embedded** — closes **clickjacking**, which is the gap the first
  three guards structurally cannot see, and it was open until now. An attacker page
  that frames the UI's loopback origin produces a request with a perfectly legitimate
  `Host: 127.0.0.1` (guard 1 satisfied) by GET, which is deliberately allowed
  cross-origin (guard 2 does not apply) — and the framed document's own `resolve`
  POST then reads as `Sec-Fetch-Site: same-origin`, because from inside the frame it
  genuinely is. Cross-origin *reads* stay blocked throughout, but a UI-redress attack
  needs no read: overlay a decoy on the invisible frame and the operator's click
  lands on the real "Allow + persist rule" button, granting standing egress. The
  unguessable `uuid4` id that defeats a blind CSRF is no help either — a click does
  not need to know it. Closed by `frame-ancestors 'none'` in the CSP below, plus a
  `Sec-Fetch-Dest: iframe|frame|embed|object` refusal in `request_guard`; the second
  is not redundant, it makes the attempt a 403 in *this app's* log rather than a
  message in the operator's browser console, which is the visibility this repo falls
  back on wherever prevention is browser-dependent.

Beneath the four, the network: the page is served on the UI's `control-ui-net` address
alone (`check_bind`) and only to peers on that network (`OnlyFrom`), where the loopback
publish and the healthcheck arrive. Its other leg is `control-net`; why the bind alone
does not keep a leg's neighbours out is the root `DESIGN.md`'s "Task registry", and why
the task registry's page is a container of its own rather than a tab here.

The four guards are `tasks-ui`'s too, with its own relay table: `ui-common/` holds what
both UIs share, and the image copies it in beside this directory's files.

**Security headers on every response, and why the script became a file.** A
`security_headers` middleware sets a Content-Security-Policy (plus `X-Frame-Options`,
`nosniff`, `no-referrer`) on everything this app serves, refusals included —
`install` registers it *after* the request guard, which under Starlette makes it the
**outer** middleware, so a refused framing attempt is itself delivered under the
policy. The policy is
`default-src 'none'` naming only what the page uses, and it is applied by assignment
rather than `setdefault` because relayed backend responses pass through it and an
upstream header must not be able to weaken the frontend's policy.

The directive that shaped a file move is `script-src 'self'`. The page's behaviour used
to be inline in `index.html`, which would have forced `'unsafe-inline'` and reduced the
whole policy to decoration — on the one page that renders **agent-controlled** strings
(the requested host, url and client on each approval card). So the script now lives in
`control-plane-ui/app.js`, served from this origin (never a CDN, for the same reason the
favicon is an inline data URI: a governance UI must not fetch its own control logic from
a third party). The payoff is doubled: it also made the frontend testable for the first
time. Because that invariant spans two files and re-inlining would break nothing
*visible*, a test asserts the page carries no inline script or event handlers, and
another asserts every `getElementById` in the page's modules matches an id that
exists in `index.html` — the split's new failure mode is a renamed id, which is a `null`
dereference that would otherwise appear only in a browser.

## The page

**Frontend mechanics — the rationale lives in `control-plane-ui/app.js` and the modules
it imports.** A cluster of UI behaviours exists for one reason: the operator must never
be *silently* blind, because an unseen hold default-denies after `CONTROL_HOLD_TIMEOUT`.
Each is documented at its point of use, in `app.js` or one of those modules; only the
cross-cutting points are kept here.

- **Reconnect.** An `EventSource` retries itself only from `CONNECTING`; a non-200 (the
  relay's 502 during a backend restart) puts it in `CLOSED` for good. So the relay
  returns a clean 502 and `stream.js` reconnects by hand with bounded backoff, instead of
  sitting on "reconnecting…" while blind — the exact failure the traffic light exists for.
  Silence past the watchdog's threshold, measured on the server's heartbeat interval,
  also reconnects, because a half-open socket behind the relay never errors.
- **Keyed, non-jumping list + minimum dwell.** Cards are keyed by id and updated in place
  (`diffPending`) so a row of egress-granting buttons never shifts under the pointer; a
  departed card is marked stale in place and swept only after a per-reason dwell
  (`DWELL_MS`), so an expiry — the one departure that reports a governance failure —
  stays on screen long enough to read. Cards are built with `createElement`/`textContent`,
  so the agent-controlled host/url/client render as text with no escaping question.
- **Markup reaches the page only through `html` and `setHtml`** (`dom.js`). The tables
  built from templates (decisions, rules, leases) carry agent-chosen hosts and server
  text, and a per-cell `esc()` was a duty one forgotten call broke with every test
  green. `html` escapes every value that is not a fragment it made, and is default-deny
  about where one goes: in text, or in the quoted value of `title`, `class`, `data-*` or
  `aria-*`, and nowhere else. Where the browser has more than one reading of a template
  (a `<` that starts no tag name, a comment, a script or other raw-text element) it
  refuses the template rather than model the reading. A fragment is read again where it
  is placed and has to end where it began. `setHtml` accepts only fragments, and only
  ones that end outside a tag. An unescaped value then takes an edit to `dom.js`, whose
  tests read it.
  `PageChecks` holds both pages to it: no module but the declared one names a markup
  parser (none on the tasks page), `html` is only ever a tag, and
  `MarkupTemplateSourceTests` keeps every markup literal in the table modules tagged.
  Each poll renders inside its `try`, so a render the tag refuses reads as a failed
  refresh over the old rows.
- **The card reports its own outcome and deadline.** A resolve shows its result inline,
  the pattern echoed from the *backend* so it names what was stored; the hold countdown
  comes from `GET /api/config` (`{"hold_timeout"}`, on the relay allowlist — the one
  cross-component piece) with a two-clock clamp so skew makes it wrong, not absurd. Fails
  soft: no config, no countdown, page otherwise unaffected.
- **An allowed tool card waits for its call.** The call runs when the agent resumes,
  not at the click, so an allow is not a result. The card stays, without buttons or a
  countdown, for `/api/config`'s `tool_outcome_wait`, and says what the stream's
  `granted` entry says of the call (`grantedStep` in `holds.js`): its status, reason
  and facts once it ends, or why it will not run. Each of those dwells as an expiry
  does; with none by the deadline it points at the record under the card's id, and
  goes after a resolve's dwell. Only a live stream's entry may name when the grant
  lapses. Fails soft as the countdown does: with no wait known, an allow reads and
  goes as it did. Independently of any card, the "Live tool grants" strip below Live
  leases (`grants.js`) lists every live `granted` entry (`waiting`, `refused`,
  `running`) on the Approvals view of every browser tab until the grant lapses or its
  call ends, along with any `granted_cut` count and an "as of the last push" note while
  the stream is down.

**Presenting a payload for approval.** A schema-driven view gets most of the way —
the tool's JSON Schema gives a field tree with each field's description beside it —
but the rule the approval UI already established governs: the **raw payload is
authoritative and always one click away**, exactly as the persist-confirm shows a
chosen pattern verbatim rather than describing it. A prettifier that truncates,
unescapes or reorders is a place to hide something from the person deciding, so the
card's indentation is whitespace between tokens (`indentPayload`), with one exception.
A `\n` inside a string is drawn as `↵` and a line break, because a PR body as one line
of escapes is the text most worth reading and the hardest to read. The mark is what
keeps a break inside a string from passing for one between fields, so a payload
carrying its own `↵` is named in the note, and shows it in the string's colour rather
than the mark's. Nothing else is unescaped, and the escaped
view shows `\n` as written. Past `RESULT_DEPTH_MAX` levels (`nestingDepth` in
`control-plane-ui/payload.js`), the arguments, like a result, are shown as sent,
without the indentation or the `↵` breaks. The other change to content runs the opposite way: a
payload carrying a hidden character (`isHidden` in `ui-common/escape.js`, bar a
U+FE0F directly after a pictographic emoji) is shown *escaped* by default, `\u202e` spelled out where it
sits, with the raw text one click away — because a bidi override lets the browser
reorder what the operator reads while the bytes stay as they are, which is the
reordering this rule forbids, performed by the renderer (`payloadHazards` in
`control-plane-ui/payload.js`). Any other non-ASCII is only noted. The
limit worth stating rather than engineering around: an operator cannot judge an
opaque identifier, and resolving one would mean the control plane making its own MCP
calls — new capability on the crown-jewel container and a fine SSRF surface. Where the
operator sets a tool to run first, the gateway resolves it instead, by making the call
(`DESIGN.md`, "Run then ask"): the card then shows a cut of the result under the
arguments, labelled as the server's reply, set as text and escaped first where a hidden
character could reorder it, as the arguments are (`buildHeldResult` in
`control-plane-ui/holds.js`, `payloadHazards` with `result`). In a result a line break
and a tab are layout and are left as they are; every other control is still a hazard.
When the view is JSON (an object or array up to `RESULT_DEPTH_MAX`, `resultLayout` in
`control-plane-ui/payload.js`), it is indented as the arguments are, whitespace only,
and a cut one up to where it stops, with a `raw` toggle beside `escaped` and hazards
still measured on the view as sent: as on a danger arguments card, the unescaped text
is one untick away, and only the unindented form costs a second click.
It adds information, not trust: a subject line is written by whoever sent the mail.
An egress card's URL is the one payload that starts folded when it is long: the host is
what an egress decision grants, and it is the card's title. The meta line shows the
URL's start, and the whole value as the proxy sent it is one click away
(`urlDisclosure` in `control-plane-ui/payload.js`).

**A pin is shown stricter than a payload.** The same rule applies — the stored form,
never a parsed copy — and one level further: every non-ASCII character in a pin is
spelled out, not only the invisible ones (`pinText` in `control-plane-ui/mcp.js`). A
payload is often prose, where an em dash is ordinary and alarming about it teaches the
operator to click past the warning. A pin value is an identifier that a future call
must equal exactly, so a U+0430 CYRILLIC SMALL LETTER A in a pinned `owner` is a grant
for a different owner than the one on screen, and there is no prose to protect. Task
prose is a third rule, between the two (`tasks-ui/DESIGN.md`).

**A push card uses both rules** (`pushWords` in `control-plane-ui/holds.js`). The branch,
the default branch and the paths are identifiers, spelled as a pin is; a commit's subject
is prose, so only its hidden characters are spelled, a line break included, or one
subject could pass for two. Both SHAs are whole, since another commit can be made to match
a shortened one. A list the control plane could not read back says "could not be read",
never nothing, and the card can still be answered. What the card shows is the git
service's word, and the card says so.

**The push rule's conditions are one text, shown twice** (`PUSH_RULE_CONDITIONS` in
`control-plane-ui/git.js`): beside the form, to be checked before one is written, and in
the confirm. A push rule removes the card its pushes would have shown, so there is no
later screen to say them on, and the control plane cannot check them (the root
`DESIGN.md`, "Push invariants").

**`[hidden]` wins globally, and the test guards the rule rather than a list.** The
script hides things by setting `.hidden`, which relies on the user-agent rule
`[hidden] { display: none }` — and that rule loses to *any* author rule setting
`display` on the same element, because author beats user-agent at equal specificity.
`.saturation` and `.countdown` both set `display: flex`, so on its own the attribute
would leave a dismissed banner and an empty countdown row on screen. The stylesheet
therefore carries a global `[hidden] { display: none !important; }` — the one context
where `!important` is the right tool rather than a smell, since outranking author
`display` declarations on hidden elements is the rule's entire job.
`test_the_hidden_attribute_survives_this_stylesheet` guards **the global rule**, not a
list of elements, and fails on a narrower re-patch: one rule makes the class
impossible, whereas an enumeration is something someone has to remember to extend.

**Timestamps are formatted, not deferred to the viewer's locale.** A correctness call,
not a preference: `toLocaleString()` renders the same audit row as different dates for
different browsers, and a record of *when* something happened cannot mean two things. So
the UI fixes ISO-8601 ordering, local time, 24-hour, with the UTC instant on the row's
`title`, and pins the format in a test. The shaping and the `Number(null)`→`1970-01-01`
guard live in `time.js`; `NOTES.md` has what six locales produce.

**Empty vs. stale, on both polled lists.** "Nothing has happened yet" and "the poll
failed" must not render identically — and the header cannot disambiguate them, because
`conn` reports the SSE *stream* while the decisions and policy tables are filled by a
*separate poll* that can be failing while the stream is healthy. So each list tracks two
facts (has a load succeeded; did the last one fail), keeps its rows on a failed
refresh while saying they may be stale, and stays silent before the first response. The
three-state logic is shared (`pollStatus`, in `ui-common/`) with per-view wording a test
keeps distinct — a stale **policy** table is worse than a stale decisions one, since it
misstates what is currently allowed before an operator decides a hold. Details in
`audit.js` and `egress-rules.js`, the two polls.

Rows are kept only while they answer the question the controls now ask. After a filter
or mode change in the decisions view, a read that fails or is refused clears the old
rows, with their outage line, coverage line and pager, and reads as a list not yet
loaded (a refusal shows the backend's sentence). A failed Older or Newer click keeps the
drawn page, since the question is the same; the next good poll opens the page asked for,
and until then the two buttons do nothing.

Two reads of one table can be out at once, a poll and the re-read after a revoke say, and
the older can answer last. Every table drops such an answer, success or failure, or a
rule just revoked would come back on screen (`answerOrder`, in
`ui-common/list-status.js`). It drops by order of answers, only once a later-asked read
has been answered: keeping only the latest asked would freeze a table, with no stale
line, whenever answers took longer than the poll interval. The decisions' reads also
change with the filter, the mode and the page, so a change of any of them counts as a
later read already answered: what was asked before it is dropped whenever it arrives.

**The frontend's own tests.** `tests/test_control_plane_ui_js.py` runs the pure helpers
under `node` (skipped when node is absent, the way `make lint` skips a missing linter)
and asserts in Python, so failures read like the rest of `tests/`. What each helper
must hold is in its test's name; that file is the inventory, not this one. Everything
that touches the DOM runs from `start()`, which only a browser calls — so importing
a module under node must be side-effect free, and the test asserts that too: if DOM
work migrates to import time, the `import` throws and the file cannot quietly become
untestable again.

The page is ES modules, one file per surface, and `app.py` serves them by name from
`UI_MODULES` — a list a human wrote, with the path behind each name built from it at
import; the name off the URL only picks an entry, so the route hands out nothing else
in the directory. The list has two other copies with no
compiler between them, the Dockerfile's `COPY` lines and the modules' own imports, and
a test holds each equal to it; a module left out of the image would 404 in the
container with every unit test green, and stop the whole page at the entry's first
`import`. A module another UI shares sits in `ui-common/` instead, and the image copies
it in beside these, so the page imports it as `./time.js` like any other; the tests and
`make ui-diff` assemble the same single directory.

A surface's DOM code sits in its own module below the pure half, and `start()` mounts
it. Its `mount…()` functions look up its elements into module-level `let`s and wire
its listeners, since a lookup at import would fail under node. When what a mounted
surface drives still lives in `start()`'s locals (as `mountStream` receives `onOpen`,
which calls `refreshConfig`), `mount…()` takes those callbacks as arguments so `start()`
keeps its locals without adding exports. Its state lives in the module that writes it,
and what other modules call is a named export, so a misspelling stops the page at link
time, where the import test sees it, not at a click. A module that needs to know whether
its view is up reads its section's `hidden`, which `showView` sets before the first
refresh or poll runs, rather than keeping its own copy of the current view or being
handed one: the page keeps one source of truth for it, and `app.js` gains no export.
The one mistake this shape adds is a lookup left out of a
mount, a name that resolves and holds `undefined`;
`test_every_element_a_module_declares_is_looked_up_once_in_its_mount`
(`PageChecks`, run for this page and the tasks page) is its guard.

Modules may import each other in a cycle, as `holds.js` and `stream.js` do, so long as
none reads another's `let` or `const` while it loads: only a mount or something it wired
may. An imported function is safe to name at any time. Such a read throws, or silently
copies a starting value, depending on which module the entry reaches first, so the page
can load with it; `test_each_module_imports_as_the_page_s_entry` (`PageChecks`) makes it
throw.

Two cross-file couplings have no compiler between their ends, and a test stands in at
each. The first asserts every `getElementById` in the page's modules matches an id in
`index.html`. The second asserts **every path the page `fetch`es is either served here
or on the relay allowlist** — the deliberately narrow allowlist is what keeps `POST /authorize`
unreachable from a browser, and the cost of that narrowness is that adding a call
without adding its route yields a 403 visible only where the real page meets a real
backend: to an operator, or in the few flows `real-backend.test.js` drives. That is
precisely how `/api/config` would have failed; the guard was verified by removing the
route and watching it fail. The guard earned its keep a second time on
`POST /api/saturation/ack`: removing the route from the allowlist fails the suite rather
than the browser.

The **converse** is asserted too — every relayed route must be called by the page
(`test_every_relayed_route_is_actually_called`) — and that direction is about a
different failure. A route with no caller does not break anything, which is exactly
the problem: nothing would reveal it if it were wrong, and a relayed route the page has
stopped using still hands whatever it serves — a superseded form of the pending list
carries every pending host, client and URL — to any caller that gets past the Host and
`Sec-Fetch` guards. The test carries no exception list on purpose: a route that must
stay uncalled should arrive with its reason attached, as an edit someone has to
justify.

A further guard is source-level rather than behavioural: `shouldSweep`'s dwell floor
defaults to `0`, so **dropping the argument at the call site** would restore the
swept-in-a-second bug with every unit test still green, since they exercise the function
directly. The call site is therefore asserted to pass a dwell. Ugly, and the honest
alternative — making omission impossible — is what was done for `markStale` instead;
`shouldSweep` keeps its primitive signature because that is what makes it cheap to
assert at the boundaries.

**The DOM code has expected-value tests in a browser, and `make test` stays browser-free.**
`tests/ui-harness/approval.test.js` drives the approval page's cards against values
worked out by hand from the harness's fixture and this spec: a push card's fields, its
two answers and its unreadable lists, each persist pattern's
preview against the select's value and the pattern its confirm sends, the confirm
panels' cancel and confirm, the pins sent, both kinds of countdown, what a card says
once its resolve is answered, and a saved egress edit's notice.
`tests/ui-harness/failing-state.test.js` drives the signals that something is
wrong the same way: the approvals stream dropping, erring and going silent
and the reconnect after each, the favicon lamp and conn text that follow it,
the title and tab badges, the saturation banner: its levels, its decay by the
clock, and what Dismiss sends and shows when the acknowledgement is recorded, recorded
short or refused; and each list's stale vs failed views, for the decisions, policy,
repo rules, push rules, live leases, live repo leases, tool rules and pins: a failed
first read, a failed refresh that keeps its rows, and the good read that clears the
warning; the decisions after a failed or refused filter or mode change and after a failed
page turn; an answer a later read overtook, dropped, for those lists and for the servers
and the inventory; and the decisions' outage line and rows: the fail-closed denial's
row marked in the folded view and in the record, and the line counting its requests,
gone on a record page that has none. For tool rules the
good read is tested only after a failed refresh, as with nothing loaded there is no
revoke to trigger one. The same file drives the desktop notification against a faked
`Notification`: none for the holds the first push delivers or while the Approvals view
is on screen, one per arrival after it, a notice closed when its hold leaves however it
left, the button's label for each permission and outside a secure context, and a
constructor that throws latching it off; and the stream-down notice: raised at the
dwell from the edge that took the stream down, after a drop, a fault or the watchdog's
silence, or from the load, on any view and hidden or not, once per outage, and closed
by the stream being heard.

`tests/ui-harness/real-backend.test.js` runs the flows that write on the real control
plane and UI server (`tests/ui-harness/real-stack.js`): approve with a wildcard persist,
deny once, and allow with a pin, each read back from the card, the view that lists what
was stored, and the answer the waiting request got; and a push rule added and revoked,
read back from the store. A fake answers whatever the page
sends, so of the browser tests only these fail on a field the backend renamed, a status
it changed or a route the relay does not carry. Their
clock is real, where the others' is frozen: a frozen page against a live backend would
make every countdown wrong. So they wait for states and never for times, and the exact
countdowns stay with the frozen clock.

The harness serves each page under its own version's CSP, read from the `guards.py` its
server sends it from, and a violation the browser reports fails the `make ui-test` case
it happens in.

In `make test` the page's DOM code, in `start()` and in each module's mounted half, has
only the source-level guards and the free-name check below. Mutation testing is what
showed the gap: every mutation in a pure helper was caught and every one in the DOM code
survived.

What those tests guard against is bounded by what a frontend bug can and cannot do here. It **cannot** produce an
out-of-policy rule: `resolve` validates the action against a fixed set and the pattern
against `_persist_candidates` re-derived from the *durable approval row*, never from
anything the page sends, so no breakage in the UI reaches an outcome a hand-crafted curl
could not have asked for. What it **can** do is cause an operator to approve one of the
*legitimate* options they did not intend — sharpest case, a preview reading
`example.com` while the select's value is `.example.com`. That display-versus-value
divergence is the entire residual risk.

Three things already act on exactly that risk, and the load-bearing one is tested. The
card's outcome message reports `d.pattern` **from the backend response**, not from the
click, so a wrong send announces itself in words at the moment of the mistake, while the
operator is still looking (`test_the_response_names_the_pattern_that_was_stored` asserts
the backend echoes what it stored, and `approval.test.js` that the card says the pattern
the response names when it differs from the one clicked). The audit reason then says whether standing policy
was written, and the Policy view shows the rule with its scope named. That is the same
**detection-where-prevention-is-not-available** pattern this repo already applies to
host-local approval forgery — see "Approval provenance — detection where prevention is
not available" in `DESIGN.md`.

**Why the browser tests are a target of their own, `make ui-test`.** A hand-rolled stub
DOM would catch the value-flow class but largely asserts its own shape and needs editing
on every markup change; a headless browser runs the page itself. In `make test` it would
break the property that this suite runs identically on a host, in CI **and inside a
tier-1 sandbox image**: either tier-1 image carries a headless browser
(`claude-sandbox/Dockerfile` and `antigravity-sandbox/Dockerfile`), but
a host without one would skip such a test, and CI's strict mode (`DOCKADE_REQUIRE_TOOLS`)
would fail it, which is the "silently checks nothing" failure that mode exists to
prevent. The real services would break it too, since they need packages `make test` does
without. So `make ui-test` SKIPs without node or a browser, and SKIPs the real-backend
file alone where it cannot install those packages; strict mode FAILs either. CI runs it
in a job of its own, on the browser build the pinned `playwright-core` names. It runs
the tasks page's tests too (`tasks-ui/DESIGN.md`, "Its tests"). This page's assert on
DOM, text and requests, never pixels, so layout-level deception (a warning that renders
invisible, a confirm button that lands under the pointer) is still theirs to miss.

**Moving `start()`'s code is checked twice: by comparison, outside the suite, and by
name, inside it.** The `app.js` split moves exactly that code, so it does get a
browser, as `make ui-diff` rather than a test in `make test`. `tests/ui-harness/` drives one scenario against the base tree and
against this one, with the backend faked and the clock frozen, and diffs what each page
did: its DOM after every step, every request it sent, everything on its console. The
oracle is the previous page, so there are no expected values to keep up, and the
question only has an answer on a branch — which is what keeps it out of `check`. The
page's expected values are `make ui-test`'s, above; the two share the harness's page
setup (`tests/ui-harness/page.js`).
Neither the host nor CI runs it; a move PR runs it in either tier-1 image.
Each move PR adds the steps that exercise its surface to
`tests/ui-harness/scenario.js`; the tasks page has its own
(`tests/ui-harness/tasks-scenario.js`, `make ui-diff UI_DIFF_PAGE=tasks`).

A comparison needs two runs of the same page to read the same, so the harness fixes
what the network and the clock would otherwise decide: the page's API requests are
answered one at a time in the order it made them, unless a step names a read to answer
after the rest, a step ends only once the page is quiet, and no answer arrives while
time moves or the page navigates — a clock step waits for the answers asked for before
it, runs its timers, and only then answers what they asked for, and a navigation waits
for them too, so only a read asked for inside it goes unanswered. Settling between timers
would be closer to a browser, but Playwright's clock has no next-timer call to stop at.
The price is what the oracle cannot see: a page bug that depends on the order answers
arrive in, or on an answer landing mid-countdown, reads the same on both sides unless a
step names that order — the jittered runs that measured this found one, and a step now
names it (NOTES.md, "The UI harness had three races, all between it and the page").

The comparison sees behaviour only where its scenario runs, and the commonest mistake a
move makes needs no scenario: a `start()` local left behind, referenced from its new
file, is a ReferenceError at the first click that reaches it.
`test_every_free_name_in_the_page_is_a_browser_global` (`PageChecks`) sees that
everywhere and sees nothing else: V8 compiles every function eagerly and names each
reference it could not resolve, and the page's only unresolved names may be the
browser's.

**Tabbed views + traffic-light favicon, both driven by "don't hide a failing state."**
Approvals / Audit / Policy / Tools are tabs (via `location.hash`, with arrow-key nav), and
the hazard tabs introduce — a hidden view drifting unnoticed — is answered by badges
that stay current while their views are hidden: a live pending count, pushed by the
event stream, and a policy **unseen** marker, fed by a rules poll that runs under every
view, keyed on each rule's pattern, action and client class (a flipped rule leaves the
count unchanged). The favicon is an inline SVG data URI (never a CDN — a governance UI
must not fetch its own control logic or icons per page load) whose lit lamp means
**red = blind** (SSE down or silent past the watchdog; an unseen hold default-denies
after `CONTROL_HOLD_TIMEOUT`) rather than red = denied, with the
pre-JS fallback amber ("unknown", not "all clear") and a `(n)` title prefix so the
background tab nobody watches still shows the count. Rendering specifics (lamp opacity,
`href`-reassignment throttling) are in `stream.js`. Past the tab strip, **an opt-in desktop
notification** is the only indicator that reaches an operator who is looking at
something else — which a ~120s fuse makes the case worth covering, since the tab is not
what they are watching while the hold burns. Opt-in literally: the Notification API
needs a user gesture to ask, so a header button asks and the browser's own permission is
the setting. It notifies per ARRIVAL and only past the first push (a reload delivers the
whole queue as arrivals), stays quiet while the approvals view is on screen, and closes
a notice when its hold leaves the queue however it left. The rules are `approvalNotices`
/ `shouldNotify` in `holds.js`. A second notice fires on the stream being down past a
dwell, on any view whatever the visibility, since an outage has no card on screen and a
visible console can be an unwatched one, and withdraws itself when the stream is heard
again; its rule is `streamDownNoticeDue` in `stream.js`. The notifications' one
environmental dependency: a secure context, which `127.0.0.1` satisfies over plain HTTP
and another origin would not — so the button says so rather than going quiet.
