# Control plane — policy, holds, approvals and the audit views

The control plane's decisions as an operator meets them: how a card grants, how holds
behave under load, the audit views, the verbs over standing policy, why the tool
surface gets tables of its own but shares the queue, and how the repo surface reuses
the holds with no allow-once, and the push surface with one narrow rule and otherwise a
card per push. Each sits beside the code that decides it, in this directory, including where the approval page (`control-plane-ui/`) presents it. What
the control plane shares with the rest of the system stays in the root, and this file
does not repeat it:

- the control nets and the enforcers' bridges, `DESIGN.md` → "Control plane — policy,
  audit, hold-for-approval";
- what a client class is, `DESIGN.md` → "Policy is scoped to a client class";
- the hold-for-approval flow across the proxy, this backend and the page,
  `DESIGN.md` → "Hold-for-approval";
- why the frontend is a container of its own, `DESIGN.md` → "Approval UI — the one
  surface that can grant egress", and its browser boundary and the page, in
  `control-plane-ui/DESIGN.md`;
- the tool surface, `DESIGN.md` → "MCP gateway — governed tool capability".

## Client classes, where the control plane applies them

**Unplaceable fails safe, and cannot become a scope.** A client in no configured
range is `unclassified`: it matches no rule and is held, the same default-deny an
unknown host gets. `resolve` refuses to *persist* for one, because a rule scoped to
"whoever we could not identify" would grant to every future unidentified client —
the erosion this dimension exists to stop, reintroduced through the approval flow.
`allow_once` still works, so an operator is never stuck; the card says so before the
click rather than after.

**No address at all is refused.** The per-client caps count the address and an ask's
ownership compares it, so without one the caps would bound nobody and any caller that
names none would own an ask that has none. A sandbox can cause such a request, by
resetting its connection to the tool gateway (`NOTES.md`, "uvicorn serves a request
whose connection was reset, with no peer address"). Every enforcer route that carries a
client therefore answers a missing or empty one with an audited deny, before policy or a
cap is read and without acting on an ask. The reason is `store.NO_CLIENT`, except on a
claim, a withdrawal or a result report whose token names no ask: that is answered and
recorded as any unknown token or operator's id is.

**Existing rules were backfilled to the agent's class, and that is what they meant.**
They were approved while the proxy had one client population. Widening them to every
client would have granted the whole accumulated allowlist to `mcp-net`; narrowing
them differently would have revoked policy a human decided. Uniqueness became the
*pair* — the same pattern can be allowed for one class and blocked for another — so
this needed a table rebuild rather than an added column, and the store now has a real
`_migrate` (see the NOTE under `store._init_db`, and the SQLite DDL note in
`NOTES.md`).

## Granting from a card: persist and lease

**A `+ persist` says what it will write, lets you choose it, and asks twice.** This one
closes a sharp edge, not just a UX gap. `resolve` used to store the **requested host
verbatim** as the rule pattern, and two facts made that worse than it looks: a leading
dot is a *subdomain wildcard* in `_match`, and the host on an approval is chosen by the
**agent** — so a request for `.example.com` turned one click into a standing rule over
every subdomain, chosen by the agent rather than the operator and outliving the session
(revoking it is a separate, deliberate step — see "Taking a rule back").

The fix puts the pattern under the operator's control and out of the requester's.
`_persist_candidates(host)` derives a **bounded set** in the backend, beside the
`_match` it must agree with: the exact host, `.host`, and `.<last two labels>` (the
registrable domain, which is what one usually wants when a service spreads over many
hostnames) — narrowest first, so the default is the safest on offer: the exact host,
or a wildcard on the card of a malformed host whose exact pattern is filtered out
(below). Leading dots, trailing FQDN dots and case are normalized away, IP literals get
no wildcard at all (`.1.2.3.4` is nonsense), and a one-label wildcard is never offered
because `.com` as a standing allow rule would end governance for an entire TLD in one
click. `ResolveRequest` gained an optional `pattern`, **validated against that set
server-side**, then by `policy._rule_error` (the set bounds breadth, not grammar), and
refused with a `400` *before* the conditional UPDATE — so a rejected pattern neither
resolves the hold nor consumes it, and the operator can choose again rather than losing
the approval to a race they didn't cause. The candidate list, filtered by the same
`_rule_error` as for an `allow`, travels with each pending approval, so the UI offers
what the backend will accept instead of reimplementing the derivation in JavaScript and
drifting into offering a pattern that then 400s. One list serves both persist buttons,
so a wildcard ending in an all-digit label, refused for an `allow` only, is left off the
card even though a `deny_persist` naming it is accepted. The exception is a host too
malformed for any candidate to pass: the list is empty, and the page falls back to the
exact host, which is a 400.

On the card, both `*_persist` buttons now open a confirm panel — justified by **the
question it asks rather than by risk**: which pattern to write, a choice one click
cannot make, for a rule that then decides every later match with no hold. Undoing a
mis-click is a separate revoke, after the fact (see "Taking a rule back"), and does not
undo what the rule already decided. It names the pattern verbatim in a `<code>` (not
described — exact-host and whole-subtree differ by one dot, and that dot *is* the
grant), offers the candidates in a select, shouts specifically about a wildcard ("covers
… and every subdomain of it, including hosts nothing has requested yet"), and labels its
own button `Confirm — allow .example.com from now on`. It sits **below** the action row,
which stays exactly where it was: if the confirm button appeared where the pointer
already is, a double-click on "Allow + persist rule" would sail straight through the
confirmation it had just opened — the same concern that drove keyed rendering. The
action row is disabled while the panel is open, so the only live buttons are Confirm
and Cancel, and Escape backs out.

Known limitation, stated rather than hidden: with no public-suffix list the two-label
suffix of `example.co.uk` is `.co.uk`, which grants far more than it appears to. That
is exactly why the operator picks and why the pattern is shown verbatim in a step where
it is still reversible. The audit trail also learned to say whether policy changed at
all — the reason now reads `human approval (standing rule written: <pattern>)` vs
`human approval (this request only)` (with older rows predating `approvals.pattern`
saying `standing rule written`), from the durable `mode` and `pattern` columns; the
resolver sits in the `actor` column with no `[peer=…]` suffix (`_decision_scope`,
`control-plane/api_authorize.py`). The rule itself is recorded with its pattern and
`source='operator'` in the rules table, and every later use of it is audited as
`allowed by rule (…)`. The answer's row is the released waiter's, written after the click
has committed, so the rule or lease also gets a `create` row in the click's own
transaction, naming the card.

**A lease is the third grant duration.** The resolve vocabulary had two rungs — this
request, or a standing rule forever — and nothing between them, so the answer for a
host an agent is about to hit twenty times was either twenty clicks or permanent
policy. `allow_lease` is the middle rung: it allows one exact host, for one client
class, until `CONTROL_LEASE_SECONDS` elapses.

It gets its **own table** rather than an `expires_at` column on `rules`, by the same
test that gave tool policy its own (see "Tool policy gets its own table" below): the
rows are a different *kind*, not a differently keyed one. A lease belongs to the card it
was granted from, self-destructs, and must not appear in the answer to "what have I
permanently allowed?". The consequence that settled it is that every existing reader of
`rules` is a reader of standing policy — the rules view, the conflict check in
`resolve`, `revoke_rule`, the edit path and `_decide` — so a nullable expiry would have
taught each of them "except the expired ones", which is five places to drift instead of
one new pass.

Four properties are decisions rather than defaults, and each is one someone would
otherwise add later as an obvious improvement:

- **A lease loses to a block.** `_decide` runs blocks, then standing allows, then live
  leases, and the ordering is what guarantees it: a timed grant must never be a way
  around policy an operator wrote down. Leases come *last* among the two allows because
  when both cover a host the standing rule is the more informative audit reason —
  which of two allows answers a request cannot change the answer, only the record.
- **No breadth choice.** `_persist_candidates` exists because a permanent rule needs an
  operator decision about how wide it is; a lease answers that question by expiring
  instead, so it is always the exact host and the card stays one click. The visible
  cost is real and accepted: one page load often touches several hosts, so a lease for
  `example.com` can be followed immediately by a card for `cdn.example.com` — and the
  live-lease table then carries a row for each. It **folds** those under their
  registrable domain rather than truncating to a `+N more`, because a live grant hidden
  behind a click is a grant nobody revokes, which was the whole reason for showing them.
  The fold is keyed `(client class, domain)` and not domain alone, the same way
  `api_rules` groups standing policy by class first: two populations under one heading
  would read as one grant covering both tenants. Folding is a display fix for a cost the
  exact-host decision creates; offering `.example.com` as a lease pattern would remove
  it at the source, and the expiry makes that far safer than it is for persist — which
  is the shape of the next decision here if the folding stops being enough.
- **No `deny_lease`.** An unmatched host is *held*, not denied, so a timed deny would
  mean "stop raising this card for a while" — silencing a looping agent, which is a
  different feature wearing this one's name.
- **An unclassified client cannot be leased to**, exactly as it cannot be persisted for.
  Expiry bounds how *long* a grant lasts and says nothing about *who* it covers, and a
  grant scoped to "whoever we could not identify" covers a population rather than a
  client.

Revocation is why `CONTROL_LEASE_SECONDS` defaults long (the value is beside it in
`control-plane/policy.py`) rather than to the few minutes a safety floor would want.
`POST /api/egress/leases/{id}/revoke` closes a grant early, so
the duration stopped being a safety floor and became an ergonomics number — long enough
that an agent finishes what it was doing without a second card. The action is named
`allow_lease` and not `allow_30m` for the same reason: the number is configuration, and
a button that spelled it into the page would keep saying it on a store set to something
else. `/api/config` serves it so the button labels itself.

**A lease does not release a card already raised for a sibling request.** A lease is
keyed `(host, client_class)`; a hold's group key is its surface, then `(client, host,
port, proto)` (`holds._group_key`). Those do not line up, so granting a lease from one
card leaves another card for the *same host on a different port*, or from a different
client in the same class, still pending — its waiter blocking until `CONTROL_HOLD_TIMEOUT` elapses
and it default-denies, even though leased policy now allows it. The agent's retry then
sails through on the live lease.

Accepted rather than fixed, and the alternative is why. Re-deciding every pending card
when a lease is granted would make a card resolvable by something other than a human
clicking it, which means a third writer to the `approvals` row — and "exactly one of
the resolve and the timeout flips it out of `pending`, via a conditional UPDATE SQLite
serializes" is the invariant that keeps a resolve landing as a hold expires from
telling the agent *deny* while recording *allowed* and writing a grant. Trading that
for one avoided card is the wrong trade. The common case is collapsed anyway: one agent
retrying one host is already one card (see "Duplicate holds share one card — and that
changes what a click grants"), so the uncollapsed shapes are the rarer two-port and
two-client-one-class ones.

**A persist cannot overwrite, so one that would is refused.** `rules` carries
`UNIQUE(pattern, client_class)`, and the insert was `INSERT OR IGNORE` — so persisting
a pattern that already
carried the **opposite** action wrote nothing, while the endpoint returned
`persisted: true` and the card confirmed a standing rule. Deny-over-allow was the
dangerous direction: the operator believed a subtree was permanently blocked, and every
later request to it was allowed without so much as raising a hold.

Reachability is the part worth recording, because it looks unreachable at first. A
conflicting rule cannot already exist when the hold is raised — every persist candidate
is derived from the held host and matches it, so a pre-existing rule would have *decided*
the request instead of holding it. The conflict can therefore only be created **while the
hold is pending**, which gives one shape: two concurrent holds for sibling hosts, resolved
with the same broadened pattern in opposite directions. That is what a burst of holds
across one domain looks like, and it reproduces in a few lines.

Refused before the `UPDATE`, matching the rejected-pattern branch beside it, so the
approval stays pending and decidable rather than half-applying with the decision recorded
and the rule not — which is exactly the state that branch's comment already called "the
worst of both". Overwriting was the alternative and was declined: `ON CONFLICT DO UPDATE`
would make a click the operator was never shown silently flip standing policy, and it
would pre-empt the rule-mutation design rather than settle it. That design is now built
and named (see "Changing a rule is one operation, not two"), which is what keeps this
refusal honest rather than merely restrictive — replacing a rule is available, as an act
the operator asks for by name and that records what it displaced.

The check and the write share one `BEGIN IMMEDIATE` transaction, so no rule can be
created, edited or revoked between them: the race ends in the refusal, and the rule the
check found is the one in force at commit. The insert is a plain `INSERT`, not `OR
IGNORE`, so a write the check did not foresee rolls the whole resolve back rather than
recording a rule that is not there.

Two supporting changes make the refusal legible rather than surprising. `persisted`
reports **whether a row was written**, decided by that locked read instead of by what was
asked for, with `already_present` carrying the harmless same-action case — so a card
stops claiming a write it did not make. That case is stored with mode `present` and
audited as "standing rule already in place", not as written. And each offered pattern
travels with any rule already holding it, so the confirm panel says so *before* the
click. Both halves are required: the panel is prevention, and the backend check covers
the race that is the only way the conflict arises at all.

## Holds under load: the banner, grouping and the caps

**The banner for requests that never became cards.** Over any of the four hold caps
(see "Four hold caps: two nouns, two scopes"), `/authorize` fails closed **without creating an
approval row** — correct, since default-deny is the right failure and a held request
pins a threadpool worker this control plane shares across every sandbox. But it meant
the agent was being refused while the operator's queue looked exactly like a quiet
afternoon. The refusal existed only as a reason string in the audit table. A tool ask
refused over its own caps, global or per client, raises no card either and reaches the
same banner (`holds._refuse_tool`).

Two things about the shape of that problem drove the design, and the second overturned
the obvious fix:

- **The count cannot be taken from the visible cards.** The cap is measured against the
  in-memory hold set; the card list comes from `status='pending'` rows. They normally
  agree and diverge exactly when it matters — after a restart the table can carry
  pending rows with no live hold behind them — so a card-derived gauge would be
  confidently wrong in the one situation it exists to report. `_saturation()` counts
  the in-memory waiter set, and reports the card count beside it (see duplicate
  grouping below, which gave the two numbers a second way to diverge).
- **Saturation is a burst, so a gauge is nearly useless.** Holds drain in seconds; by
  the time anyone looks, the level is healthy again. What was filed here was an
  `n/16 holds` counter, and that would have reported almost nothing. The **rejection
  record** is the load-bearing part — a count plus the last one's time, scope and
  subject (the host, the repo, or the tool and its server), kept in memory — and the
  gauge is context beside it, shown only from 75% of the cap.

In-memory is not a weakening: the deny is already audited with its reason, so this is a
display index over a durable record. It does mean a restart resets the count, which is
why the payload carries `since` and the banner says *3 since 14:02* rather than a bare
3 — and why it renders nothing at all at zero, since an in-memory counter must never be
able to present itself as a positive all-clear.

Two decisions worth keeping. The banner **does not auto-clear**: the failure it reports
is precisely that nobody was looking, so expiring the notice after a minute would
re-create the bug for the only population it serves. Emphasis decays (`recent` → `past`
at 60s) and dismissal is explicit. And it says nothing in its headline about *which*
cap fired: the operator's response is the same either way, and per-client detail would
be the first thing in this UI to expose client identity, so it sits in the detail line.

**Dismissal is server-side, and it is a high-water mark.** It began as page state,
which meant a reload restored the banner — worse than offering no button, because the
operator believes they cleared something and the page disagrees on refresh. It now
POSTs to `/api/saturation/ack`, and three properties of that endpoint are load-bearing:

- **A count, not a "dismiss".** Acknowledging *the two I have read* leaves a third that
  landed while the click was in flight still unread. Zeroing a counter would swallow
  it, and rejections arrive in bursts — exactly when that window is open.
- **Monotonic and clamped to what actually happened.** A lower count never
  un-acknowledges (a stale tab, a replay), and a count above the current total is
  clamped, because otherwise an unvalidated client number silences *future* rejections
  until they catch up. Same reasoning as validating `pattern` in `resolve`.
- **The window moves with it.** `since` becomes the acknowledgement time, so the banner
  reports what has happened *since you dismissed* and the number always describes the
  span the stamp names. The count shown is therefore the **unread** delta, not the
  lifetime total — which the audit table holds durably anyway.

Not audited, deliberately: the rejections are already in the audit table with their
reasons, and acknowledging one changes what the banner displays while touching no
evidence. A row here would put a non-decision in the decisions log.

The dismiss path also reaches into the page's DOM code, `mountSaturation` in
`control-plane-ui/saturation.js`, which `make test` cannot run; its browser tests are in
`make ui-test` (`tests/ui-harness/failing-state.test.js`), and it is built to make its
own mistakes loud all the same. `ackCount()` is a pure function purely so
the optimistic hide and the POST body are *one expression* and cannot disagree, and the
handler adopts the acknowledgement the backend **echoes back** rather than assuming its
own number stuck, so a wrong count re-raises the banner immediately instead of failing
silently. Those two lines are each other's safety net — drop the echo and the detector
for the first mistake goes with it — which is why a source-level guard in `make test`
asserts both.

It rides the existing SSE payload rather than a new endpoint — `/approvals` and the
stream now return `{holds, saturation, withdrawn, granted, granted_cut}` — so a rejection reaches
the banner within a second through the push the page already listens to, with no new
relay-allowlist entry and no poll to lag behind the burst. That carries one constraint
into the backend: the stream emits on *serialized payload change*, so every field must
be stable while nothing happens. An `elapsed_seconds` convenience would defeat the
change detection, silence the heartbeat, and make an idle page a 1 Hz firehose — hence
absolute timestamps only, with the client doing the arithmetic exactly as the countdown
already does. A test pins the field set for that reason rather than for tidiness.

`withdrawn`, the ids of tool asks the agent withdrew while pending, rides the same
payload for the same reasons and meets the same constraint: it changes only when a
withdrawal lands, and it lets a vanished tool card say *withdrawn by the agent* rather
than hedge between resolved elsewhere and a restart.

`granted` says how each tool ask a human allowed lately stands, so its card can wait
on screen for the call it released, which runs later, when the agent resumes, and so
every browser tab can list live grants in its Approvals view strip
(`holds._list_granted_with_cut`). Absolute
fields only, for the same constraint. Inside twice `CONTROL_TOOL_OUTCOME_WAIT` every
allowed ask is listed as before; past that window only live entries remain —
`waiting` and `refused` (each carrying `ends_at`) until `CONTROL_TOOL_GRANT_TIMEOUT`
lapses them, and `running` until its outcome row lands or `claimed_at +
ingest.TOOL_STALL_GRACE`, whichever is first, so a call cut by a gateway restart leaves
the list. Each entry also carries `tool`, `server`, `client`, `resolved_at` and
`ran_first` (`result_sha256` set), with no held result content. Live entries are
ordered before finished ones, newest first within each, capped at
`CONTROL_MAX_TOOL_PENDING` (clamped at 0), and `granted_cut` counts how many live
entries the cap left out. Which outcome
row is the card's is decided at ingest, not read off the id: a pin made from the card
credits its calls to the same id, so ingest marks the row whose id came from the
card's resume token (`audit.settled_by`), and a claim refused by policy, which tells
the agent the call will not run, is stamped on the ask (`tool_approvals.refused_at`),
since the audit's `deny` rows on a claim also cover refusals that leave it claimable.
How long the card waits is `CONTROL_TOOL_OUTCOME_WAIT`, served on `/api/config`; after
it the card points at the record under its id.

**Duplicate holds share one card — and that changes what a click grants.** A retrying
agent asks the same question repeatedly, and each attempt used to become its own card
and its own slot. With `CONTROL_MAX_PENDING_PER_CLIENT` at its default, as many
retries as it allows filled the client's whole budget with copies of one question and
the next was refused with no card at all — the failure the banner above exists to
report, reached by the most ordinary
behaviour an agent has. Identical holds now attach to the existing card, keyed on
`(client, host, port, proto)`: `client` is in the key because approving one sandbox's
request must not release another's, and `method`/`url` are out because they are exactly
what varies between retries, so keying on them would defeat grouping in the case that
motivates it.

What made this more than a UI tidy-up is that **the two caps were counting the same set
while protecting different things**, and nothing made that visible until duplicates
stopped being distinct. The global cap bounds *blocked workers* — the availability of
governance for every other sandbox. The per-client cap bounds *cards on the operator's
screen* — attention. Grouping forced them apart. Skip that split and the feature is
cosmetic; the fifth retry is still refused at four, just after showing one card instead
of four. Forcing them apart is also what left a gap on the other diagonal — see "Four
hold caps: two nouns, two scopes" below.

The governance cost is real and is paid explicitly. **"Allow once" now releases every
request on the card**, which widens what a single click grants — the precise class of
surprise the hold mechanism exists to prevent. What keeps it honest is a count on the
card, and the count is *live*: a retry can join between the render and the click, so a
number frozen at first paint would understate what the button is about to do. Two
invariants sitting in different files back that up. The joining window is closed in the
critical section right after the decision commits — a duplicate can still slip into the
narrow gap between the commit and that close, but it is identical by group key
(client/host/port/proto), so it rides the same grant just made for that key and a deny
is fail-safe regardless; and
a joiner inherits the card's **existing deadline** rather than starting a fresh window,
or an agent retrying on a loop would push the deadline out indefinitely and the
countdown on the card would be a lie.

Grouping is a concept of the screen and the worker pool, and deliberately **not** of the
record: every joined request still writes its own audit lines with its own `method` and
`url`, and the joiner's hold reason names the card it attached to — so the log explains
why four requests produced one approval without the reader needing to know grouping
exists. One consequence worth stating, because several waiters now wake together on one
row: only one of them wins the conditional expiry `UPDATE`, so the outcome each reports
is read from the row's *status* rather than from "did I win". Branching on the latter —
which is what the single-waiter code did — told every loser that a human had rejected
their request.

**Four hold caps: two nouns, two scopes.** Grouping split *cards* from *waiters*, and
the caps were left describing three of the four cells: global waiters, per-client cards,
and nothing bounding one client's share of the workers. That missing cell was a real
defect rather than a tidiness gap. Duplicates cost the card caps nothing by design, so
one agent retrying one host filled the entire global pool **from a single card**, and
every other sandbox was refused until those holds drained. The per-client cap could not
see it at any setting, because it was counting the wrong noun.

So the grid is completed and the names say which cell they are:
`CONTROL_MAX_PENDING` / `CONTROL_MAX_PENDING_PER_CLIENT` count **cards** and protect
attention; `CONTROL_MAX_WAITERS` / `CONTROL_MAX_WAITERS_PER_CLIENT` count **waiters**
and protect the threadpool. Three consequences worth recording, because none is
recoverable from the constants:

- **`CONTROL_MAX_PENDING` changed meaning**, from waiters to cards. It is the same name
  for a different noun, which is the one kind of change a config file cannot announce,
  so `_bootstrap` logs all four with their units at every boot.
- **The ordering rule is the actual fix**: every cap a request will draw on is checked
  *before* the early return that consumes it. The bug was positional — the join
  returned above the per-client check — and `_reserve_hold` now runs global waiters,
  per-client waiters, join-and-return, global cards, per-client cards. A cap check
  after an early return is the shape to look for. The tool surface follows the RULE and
  lands on the opposite ORDER: its join sits below both caps, because a tool joiner
  costs no row, no card and no attention, where an egress joiner still pins a worker.
  Copying the sequence rather than the reasoning would have denied a call whose question
  is already on the operator's screen.
- **The defaults are chosen so every cap can fire first.** Cards are always ≤ waiters,
  so a card cap set equal to its waiter cap is dead code that no test would notice.
  The defaults in `control-plane/holds.py` keep all four live — each card cap strictly
  below its waiter cap — and a test asserts the relationship rather than the numbers.

Zero means different things by scope, deliberately: on a global cap it refuses
everything (fail-closed, and a plausible way to say "stop holding anything"; the
refusal is an answer, `policy`, since it never clears, where a full cap's is `busy`),
on a per-client cap it disables the cap — the fail-closed reading would make every
client's first hold impossible, which cannot be what setting it meant.

**Hold bounds are fail-closed, so their values stay env vars.** The obvious home for the
four caps and `CONTROL_HOLD_TIMEOUT` would be the store, on the reasoning that governs
everything else here: policy belongs in the crown-jewel volume, and every change to it
is audited. That reasoning does not reach these values, and the distinction decides
where the next governed service's numbers live too.

Every one of these knobs can only produce a **deny**. Over a cap, `/authorize` refuses
fail-closed; with no decision inside the window, the hold default-denies; an allow
requires a human resolution, recorded with its actor. A wrong value therefore makes the
system more restrictive, never more permissive — which is what separates these from
rules. "Everything consequential is audited" exists to record capability *granted*, and a
number that cannot grant capability is not what it governs. The record already carries
the part an investigation needs, too: every deny names **which** bound fired, in its
reason string. The magnitude of that bound is readable off the running config, which
`_bootstrap` prints with its units at every boot.

For values changed this rarely — compose sets none of them — a compose diff is also
the better trail than a row in a named volume, carrying a message, an author, a date and
a review. It is the argument `AGENTS.md` already makes for commit messages, applied to
configuration.

So per-surface hold config is a **naming** problem rather than a storage one, and the MCP
gateway's hold window is a second constant with its own name, beside the tool policy that
does get its own table (see "Tool policy gets its own table" below). What survives of
2c-2 is rule **editing**, where the audit argument does apply, because a rule grants.

Grant durations are the counter-case. `CONTROL_LEASE_SECONDS`,
`CONTROL_PIN_LEASE_SECONDS` and `CONTROL_TOOL_GRANT_TIMEOUT` say how long an allow
lasts, so a wrong value widens, and the argument above does not reach them. They stay
env vars only because `policy._grant_seconds` holds them under a ceiling kept in code,
which no override can raise.

What none of this excuses is that both cross-value invariants here went unenforced at
runtime. The four caps must each be able to fire, and the test asserting it covers only
the defaults — an override could silence a cap with nothing to notice. And the egress
proxy's authorize timeout must outlast the hold window, or the proxy abandons a request
whose card is still on the operator's screen and the click decides nothing; those two
live in different images and neither can see the other. Both are now guarded — see
"A dead cap warns, it does not refuse to boot" for why the first warns rather than
exiting, and `ProxyOutlastsTheHoldWindowTests` in `tests/test_topology.py` for the
second, which compares the two images' defaults because compose overrides neither.

**A dead cap warns, it does not refuse to boot.** `_assert_listeners_separated` exits on
a wildcard management bind, and copying that shape here would be wrong. A cap that cannot
fire is not a containment failure: cards are bounded by waiters regardless, so the system
stays bounded and only the operator's belief about *which* limit binds is wrong. Refusing
to start would trade that for an outage of the governance authority, which denies every
sandbox's egress — a strictly worse failure than the one being prevented. The zero cases
settle it: a global cap of zero legitimately means "refuse everything" and a per-client
zero legitimately disables that cap, so a naive ordering assertion would refuse to boot
on two documented settings. `_warn_on_dead_caps` therefore exempts zeros and prints
beside the caps line that `_bootstrap` already emits. A value outside its setting's range
(`control-plane/env_numbers.py`) refuses to boot all the same: a dead cap is two
meaningful values in a wrong relation, and that one has no meaning to run on.

## The audit views

**A decision row says whose request it was.** `/api/audit` carries `client`, the peer
address the proxy records on every decision. On a control plane **shared across every
sandbox** that is the difference between a record and half a record: "egress to
pypi.org was allowed" does not answer the question an audit trail exists for once two
agents are running.

**`client` asked; `actor` acted.** `client` is only ever the sandbox whose request the
row concerns, and `client_class` is derived from it alone, so a row no sandbox asked
for — a rule written, a server registered, an inventory push — carries neither, and an
egress rule's class goes in its reason. Whoever performed the act, when that is not
the client, is `actor`: the operator behind a click, the gateway behind a push, or the
migration step that removed a seed rule (`schema=vN`), and only there, since a reason
says what happened rather than who did it. A row with both is a human answering a
sandbox's request. Kept apart because a search for one sandbox or one class must
return what that population asked for, not the configuration written about it.
`ActorColumnTests` holds every writer to this. On the page the two share one `who`
cell, the actor on a labelled line of its own (`auditRow` in
`control-plane-ui/audit.js`): apart in the store, adjacent where a reader asks "who".

This is not a reversal of keeping client identity out of the saturation banner's
headline. That banner is a glanceable alert where a bare IP is noise; this table is the
forensic view where *who* is the entire question. The two decisions point the same way —
put the address where someone is reading carefully, not where they are only glancing.

Both proxy hooks — `http_connect` and the plaintext `request` — derive `client` the
same way, and `test_a_connect_and_a_request_report_the_client_the_same_way` holds
them to it, because one derivation in two places is exactly the shape that drifts
silently: an HTTP decision stored against no client at all stays invisible for as long
as nothing renders the column.

What stays out of the response matters as much: `url` is agent-controlled and unbounded,
and `method`/`port`/`proto` are noise in a forty-row glance. All four remain in the
table and in `make logs-cp`. This endpoint is a legible summary, not the record — and
the record is what the invariant is about. (2c-1 gave the record its own endpoint,
which does serve those four; see "Browsing it" below for why that is a scoped
reversal rather than a change of mind.)

**The list groups; the record does not.** `/api/audit` folds rows whose *displayed*
fields are identical into one, with a count and the span's start. It exists because a
client retrying a permanently-refused host on a timer — a background exporter or
updater denied by a standing rule, once a minute — writes 1440 identical rows a day,
and a forty-row list of them covers under an hour. Everything else, including the
fronting refusal that "Ingesting the decisions the proxy makes alone" in `DESIGN.md` was
built to surface, falls off the bottom before
anyone looks.

Three choices in it are less obvious than the feature:

- **Group by key over a window, not by consecutive runs.** Runs were the first idea and
  the live log disproved it: two periodic sources (the refused retry loop, the lifeline
  allows) interleave and chop each other's runs into singletons, so run-collapsing folds
  almost nothing on exactly the data that motivated it.
- **The key is the set of displayed fields.** Rows that would look the same are then the
  same group, and it settles the edge cases by itself: `client` is in the key because one
  host refused for two sandboxes is two facts, while `port`/`proto` are out because keying
  on what is not shown splits a group into rows a reader cannot tell apart. The one
  exception is the approval id, on rows without a host and on a push's allow and result:
  two approved tool calls, or two approved pushes, are two human decisions and stay two
  lines though they look alike (`audit.grouped`).
- **The scan is bounded by event count, not by a time window.** Cost then stays fixed as
  the table grows, and coverage adapts on its own — about a day when something is
  retrying every minute, months when nothing is. A time bound would go empty on a quiet
  system, which is the one thing a decisions list must not do.

It also introduced one honest limitation, which is filed here rather than fixed: a
grouped `client` is an **address**, not a sandbox. Docker reassigns `172.30.0.130` to
whichever container starts first, so a group spanning days covers every sandbox that
held that address. Concurrently the column still does its job — two live sandboxes are
two rows — but folding a fortnight into one line makes an address look like an identity,
which an ungrouped row (one instant) never did. A real fix needs stable per-sandbox
identity on every row. The tool path now has one, the id a sandbox mints at boot, which
a card and a timed pin read (`DESIGN.md`, "A card names its sandbox by an id the
sandbox mints"), but it is the agent's word and no audit column carries it; the egress
path has none, and its only sources are the Docker socket (which the egress proxy must
never hold) or a launcher-to-control-plane path that does not exist. Neither is worth
inventing for a label, so `first_ts` stands as the cue that a long span is involved.
The id a sandbox mints at boot is no such source: it travels only on the tool path, has
no audit column of its own (the `hold` row's reason text carries its 8-character
prefix), and is the agent's own word (root DESIGN.md, "A card names its
sandbox by an id the sandbox mints").

**Browsing it: two views, not one view with a page parameter (2c-1).** The trail was
the artifact the whole design exists to keep trustworthy and the only way to read it
was a forty-row live summary — so the interface could not answer a question about a
*specific* request, and "browse the audit log" meant `docker compose exec` and SQL
against the crown-jewel volume. It is now two endpoints over one table
(`control-plane/audit.py`), and the split is the design decision rather than an
implementation detail:

- The **glance** (`/api/audit`) folds, bounds its scan by event count, and cannot
  page — a group is defined *relative to its window*, so paging it would either split
  one group across two pages with partial counts on each, or need a second definition
  of what a group is. Filtering it has no such problem.
- The **record** (`/api/audit/events`) is one row per decision, keyset-paged on
  `(ts, id)`, and serves the columns the glance drops. An offset would have been
  simpler and wrong: this table takes an insert per governed request, so
  `LIMIT/OFFSET` drops rows between pages exactly while something interesting is
  happening, and a `ts`-only cursor mis-pages whenever two rows share a timestamp,
  which nothing rules out (`time.time()` need not advance between two writes).

Three consequences worth stating because each was a choice against the obvious one.
**A view searches exactly what it displays** — the same discipline the group key
follows, which is why `url` is searchable in the record and not in the glance rather
than being either everywhere or nowhere; a result whose visible content does not
contain what was typed is the worst kind of list. **`total` follows the filter**, or a
complete filtered view reports itself as truncated on every query, and the response
says whether it filtered at all so the frontend can say "matching" rather than implying
the store is that size. And **the record serving `url`/`method`/`port` is a scoped
reversal** of what the glance deliberately omits: unboundedness is handled where it
belongs — capped on write, page-bounded on read, escaped under a CSP that gives an
injected string nowhere to go — and a forensic view without the field that identifies
the request cannot do its job.

## Standing policy and its three verbs

**Standing policy is visible in the UI (`GET /api/egress/rules`).** The UI showed
pending approvals and recent decisions but never the **rules** — the thing that
actually decides every request. So answering "what have I permanently allowed?" meant
`docker compose exec` plus SQL against the volume, and in practice rules accumulated
across weeks unseen. Policy that is invisible drifts, and every `*_persist` approval
writes to it, so the read-only view is the small half of the rule-management item and
removes most of its risk. Three deliberate choices: **unpaginated**, because a
silently truncated view of policy is worse than none (the opposite of `/api/audit`,
which is capped precisely because it grows without bound); **blocks listed first**, so
the listing reads in the same precedence order `_decide` applies rather than
alphabetically; and the **match scope named in words** (`host + subdomains` vs
`exact host`, derived by `_pattern_scope` beside the `_match` that implements it, so
the frontend cannot drift from the real semantics) — because a leading-dot wildcard
otherwise looks exactly like an ordinary hostname in a list. Read-only on purpose:
this makes policy reviewable, it does not add mutation. `_pattern_scope` earns its
keep twice over now — the same words label the candidates in the persist confirm step,
so what an approval promises to write and what the policy view later shows it wrote are
described identically.

**Taking a rule back (`POST /api/egress/rules/{id}/revoke`).** A governance plane that can
grant but never revoke is half a plane, and until this landed a mistaken `+ persist`
was permanent short of hand-editing SQLite in the volume. Four decisions worth
recording, because none of them is the obvious one:

- **The two directions are opposites, and the confirm carries the difference.**
  Revoking an *allow* tightens; revoking a *block* loosens — an explicit operator
  denial becomes a request that can then be approved, quite possibly by someone who
  never knew it had been deliberately refused. A revoked rule leaves its hosts to
  whatever else decides them: usually a hold, but a wider rule or a live lease may
  still allow or deny. So the direction comes from the revoked action, not from where
  the hosts land, and only wording can carry it. The audit reason computes the
  landing from the store the revoke produced (`policy._landing`); `revokePreview`
  hedges it, since the page keeps no copy of `_decide`, and states the consequence
  rather than the row, the same discipline the persist confirm uses. An unrecognised
  action warns as the dangerous direction rather than the safe one.
- **Seed rules cannot be revoked, and the refusal is in the BACKEND.** Their source
  of truth is reviewed and under version control: `policies/egress-allowlist.txt` for a
  fresh store, and a migration for an existing one. A click that left the store
  disagreeing with both would make them a lie. It also closes a trap for free: a boot
  loads that file whenever the rules table is empty, so a store whose every rule could
  be revoked would resurrect the entire seed allowlist on the next restart. With seed
  rules undeletable that state is unreachable — which is why the property is asserted as
  behaviour rather than left as a consequence. The cost is that retiring a
  *transitional* seed entry (npm, PyPI) is a migration shipped beside the
  code that replaces it, not an operator action. That is the right shape for a
  versioned change to a declared policy.
- **A seed line is validated at every boot, and a bad one refuses it.**
  `policy._seed_patterns` holds each line to what `create_rule` holds an operator's
  pattern to. It refuses rather than skips because a skipped line seeds a partial
  allowlist that no later boot completes: the store then holds rules, so the file is
  not loaded again, and the entry returns only by a migration. It runs whether or not
  the store is empty, before the store is touched: a bad line is a defect of the image,
  and would otherwise wait for the first fresh install to show.
- **Keyed on `id`, not pattern.** A pattern-keyed delete would have to exact-match the
  stored `rules.pattern` string, inheriting every normalization subtlety (case, a
  leading wildcard dot) and possibly missing the row the operator is looking at; an
  integer `id` is unambiguous about the row, and the request names the rule it expects
  for the rest (see "Changing a rule is one operation, not two"). The relay bounds
  that segment to digits, and the bound is
  load-bearing rather than tidy: it lands in a URL path, so a looser class admits
  dot-segments that httpx resolves upstream into a different path than the allowlist
  approved.
- **Deletion, not a tombstone, with the audit row as the history.** Dead rows in the
  rules table would have to be filtered by every reader of it — including `_decide`,
  the one place a mistake is unrecoverable. Provenance is recorded exactly as
  `resolve` records it: editing standing policy is more consequential than any single
  egress decision, and nothing recorded that it had happened at all.

**Writing a rule with no request behind it (`POST /api/egress/rules`).** Every other
rule in the store is *downstream of something the agent already did*: a seed entry is a
declared allowlist, and a `*_persist` approval can only write about a host that was
requested. So the operator could answer questions and never state a position —
pre-authorizing a registry meant letting a build block for the whole hold window first,
and writing a **block** before anything asked for it was not expressible at all, because
there was no card to click. This is the config-first half, and the reasoning that spans
files is what does *not* carry over from the persist path:

- **The pattern is caller-supplied, so it must be validated rather than constrained.**
  A persist is safe because `_persist_candidates` derives a bounded ladder from an
  observed host and `resolve` re-checks the choice against it, then runs
  `policy._rule_error` on it, since a malformed host yields malformed candidates. Here
  there is no observed host, so there is no ladder and `policy._rule_error` is the whole
  check, as it is for an edit and for each line of the seed file. Both live in
  `policy.py`, beside the `_match` that defines what a pattern means, so the grammar has
  one home rather than a copy per entrance — and every writer stores the form
  `_normalize_pattern` defines, for the sharper reason that `_decide` strips a trailing
  FQDN dot from the *host*: a pattern that keeps one matches nothing while reading, in the
  rules view, as policy in force. An **inert rule is worse than a refused one**, which
  is why malformed input is a 400 and not a stored row.
- **The wildcard floor applies to `allow` only.** `.com` as an allow ends governance for
  a TLD in one call and nothing afterwards raises a hold to notice it by; as a block it
  only tightens, announces itself the first time anything is denied, and is revocable.
  Refusing both would make the broadest blocks — the ones most worth writing — the ones
  this endpoint cannot express. The refusal of a wildcard whose last label is all digits
  is `allow`-only for the same reasons: `_match` compares a suffix, so `.3.4` would also
  allow the address `8.8.3.4`.
- **`source` is server-set to `operator` and is not a field on the request model.**
  `seed` is the value `revoke_rule` refuses to delete, so a caller that could set it
  could write an *unrevocable* rule — and one that would also stop every later
  boot from loading the seed file. The two guards are in different modules and only
  compose because neither trusts the caller for this one string.
- **The class is checked against `CLIENT_CLASSES`, and the UI is told the list.** An
  unlisted class inserts cleanly, lists cleanly and decides nothing, so a typo is the
  quiet failure this endpoint is most exposed to. `GET /api/config` carries the names
  for the form to offer; deriving them from the *rules* instead would be worse than
  guessing, because a class with no rules yet is exactly the one an operator needs to
  write the first rule for. `UNCLASSIFIED` is absent by construction rather than by
  exclusion — `_parse_client_classes` refuses it as a name.
- **A create still never replaces a rule.** An existing rule with the opposite action is
  a 409 with the conflict described; the same action is a 200 that reports it wrote
  nothing. Same refusal and same reasoning as the persist path (see "A persist cannot
  overwrite, so one that would is refused"). Replacing one is a named operation of its
  own (see "Changing a rule is one operation, not two") — the distinction being that an
  edit records what it displaced, where a create that silently overwrote would be the
  same act with nothing in the record saying so.
- **The page mirrors three refusals and no more.** `createPreview` in
  `control-plane-ui/egress-rules.js` checks the wildcard floor, a conflicting rule and
  an identical one — the floor because a pattern like `.com` is the likely mistake, and
  its refusal would otherwise arrive only *after* clicking a button labelled with the
  grant, the other two because the rule in the way is on screen already.
  Everything else a pattern can be wrong about, the rarer all-digit ending included, is
  left to the backend and rendered from its `detail`. That keeps the duplicated policy
  down to one constant instead of a second copy of the grammar, and the constant plus
  the normalizer are held equal across the two languages by tests rather than by intent.

This is also a **third way to grant egress**, and the first that does not begin with a
request. It sits on the management listener with `resolve` for that reason, and the
audit vocabulary (`audit.KINDS`) gains `create` beside `revoke`. A rule written from a
card has a `create` row too, and that row names its card; one written here has no approval
id. So the record tells the two apart, which, once the rule is sitting in the table, the
table does not.

**Changing a rule is one operation, not two (`POST /api/egress/rules/{id}/edit`).**
Create and revoke could already express every end state; what they could not express is
a *transition*. Narrowing `.example.com` to `api.example.com` meant revoking and
re-creating, which cost two things. One is the record: two rows that each describe half
of an intent, with nothing tying them together and no order guaranteed between them in a
busy log. The other is a window in which the subtree was unknown and every request under
it was held, one card at a time, for as long as the second step took. That window failed
to `hold` rather than to allow, which is why this was tolerable rather than a hole — but
tolerable is not atomic, and the operator paying for it was the one tightening policy
under load. A single `UPDATE` in one transaction closes it.

Four things follow, and each is a consequence of *which* endpoint this resembles:

- **It carries create's exposure, so it gets create's validation.** There is no
  `_persist_candidates` bounded set behind an edit any more than behind a create, so
  `policy._rule_error` is the whole of what stands between this and a rule matching more
  than the operator meant. The wildcard floor matters more here than anywhere: an edit is
  the one operation that can walk a narrow allow outward a label at a time.
- **The seed refusal is the same one `revoke_rule` makes, for a stronger reason.** A
  revoked seed rule at least *leaves*, and the next boot on an empty table loads the
  file again. An edited one stays, indexed and deciding, while
  `policies/egress-allowlist.txt` says something else about the same host.
- **The class is not editable.** Moving a rule between client classes takes policy from
  one population and gives it to another, which is two changes wearing one audit row —
  the exact defect this endpoint exists to remove, reintroduced from the other side. The
  request model has no such field and the UI locks the picker; revoke-then-create stays
  the honest shape for a re-scope.
- **The conflict check must exclude the rule being edited.** A rule always holds its own
  pattern, so a naive uniqueness check refuses every action flip. The backend answers it
  with an `id<>?` clause and `editPreview` in `control-plane-ui/egress-rules.js`
  mirrors it; both are tested, because a page that previews a collision with itself
  makes the operation look broken rather than refused.

**An id names a row, not the rule a page showed.** So the egress edit and revoke and
the tool rule edit each carry the rule as the page showed it, and are refused on a
mismatch; why each can widen is in `api_egress._stale`. The check holds only because
each page sends the row its confirm described, which for the egress form is the row
captured on entering edit mode (`editingExpected` in
`control-plane-ui/egress-rules.js`), not the one its preview re-reads at save.
The MCP server edit writes every field of the server, so it carries every field as the
page last read it (`serverExpected` in `control-plane-ui/mcp.js`). For the edit form
that is the row its confirm described, fetched again just before it. Enable and disable
ask no confirm. Enable widens, so it sends the row on screen, and a change to any of
those fields since is refused. Disable narrows, so it sends the row fetched just before
the write, and only a change to them landing in that gap is refused.

`audit.KINDS` gains `edit`, and the row carries **both** states. That is the whole
difference from what it replaces: the record now says what a rule was, not only what it
became. The UI's confirm says the same thing in the same shape, which is why
`editPreview` flags *both* loosening directions where `createPreview` only has a new
action to judge — narrowing a block loosens too, since the hosts falling out from under
it stop being denied. Like a create's and a revoke's, the row also says where the hosts
land, here the new pattern's, since an edit into an allow can leave them denied by a
wider block.

## The tool surface: its own tables, the one queue

**Tool policy gets its own table, not a new scope on `rules`.** The three states are
the same three (`allow` / `deny` / `ask` against `allow` / `block` / `hold`), and the
two-column key looks like a near-fit — a tool rule wants `(tool, server)` where an
egress rule has `(pattern, client_class)`. Both are false friends. `action` is the
only column that carries over.

`client_class` is not a label anyone writes: `policy._client_class` derives it from
the peer address, and it names a *network*. The server on a tool call is the name the
gateway dialled — the other of the two identities "Per-server identity has two
different answers" in `DESIGN.md` keeps apart. Sharing the column puts both meanings in
one table, sorting `mcp` (a network whose egress is being decided) beside `mcp-github`
(a server whose tools are) in a view that groups by that column precisely so unrelated
rules are never adjacent (`api_rules` in `control-plane/api_egress.py`). `pattern` fares no
better: its leading-dot wildcard and the breadth ladder built over it
(`policy._match`, `policy._persist_candidates`) describe a host namespace, and a tool
name has no hierarchy to widen along.

Deeper than the key, and the reason this is a different *kind* of row rather than a
differently keyed one: an egress rule decides a whole request, because the host is
the unit of decision, while a tool name is only a prefix of one — the payload carries
the rest. `ask` not decaying (see "`ask` does not decay" in `DESIGN.md`) is a
consequence of that same fact, and it makes pinning an argument a predicate over a
payload rather than a string in a column. The write paths also run opposite ways: egress
policy accumulates from approvals, with editing retrofitted onto it; tool policy is
configuration first, and the one thing that grows by use, a pin, grows only beneath an
`ask` an operator configured.

Cost breaks the same direction, which settles the choice rather than makes the case
for it. A new table is a `CREATE TABLE IF NOT EXISTS` over no existing rows; a shared
one needs a discriminator inside `UNIQUE(pattern, client_class)`, and SQLite cannot
add a uniqueness constraint by `ALTER`, so that is the drop-copy-rename rebuild
`_migrate` in `control-plane/store.py` already had to write once. What the two
surfaces share is a *pattern* and not code — the backend derives a bounded candidate
set, the operator picks from it, the chosen value is shown verbatim — and the ladders
themselves have no common implementation: one is host-breadth, the other
argument-shaped.

**Pins get a table of their own, and a rule with pins cannot be revoked.** A rule is
one row per (server, tool); a pin set is a predicate over the payload, and a tool can
have several, so `tool_pins` sits beside `tool_rules` rather than in it.
`UNIQUE(server, tool, pins_json, sandbox)` means what it says because a pin set is
stored in one canonical form (`policy._canonical_pins`) and a permanent pin's `sandbox`
is `''`, never NULL, which SQLite would count as distinct: one permanent row per pin
set, and one timed row per sandbox beside it. Revoking a rule that still has pins is
refused rather than cascading, as revoking a server that still has rules is. The
reason is specific: a pin outliving its rule decides nothing until a rule for the
same tool returns as `ask`, and then the pin returns with it, with nobody having
asked for it. Editing the rule's action keeps its pins, and `/api/mcp/pins` reports
them as not deciding while the rule is `allow` or `deny`.

**A card pins only under `ask`, and the two writers cannot interleave.** A card
outlives the moment it was raised, so the rule may have been moved or revoked by the
time the operator pins from it, and a pin written then would be the leftover the
refusal above exists to prevent. `allow_pinned` therefore reads the rule and writes
the approval and the pin in one `BEGIN IMMEDIATE` transaction, and refuses the pin
(leaving the card decidable) unless the rule is still `ask`
(`holds._resolve_tool_ask_pinned`). The revoke puts its pin check inside its
`DELETE` (`api_mcp.revoke_mcp_rule`). Each side's check is atomic with its write, and
SQLite serializes the two writes, so whichever lands second sees the other. Neither
guard alone is enough, because a check separate from its write leaves room for the
other side to land in between.

**A timed pin is a column on `tool_pins`, where a lease got a table.** A lease needed
one because of who reads `rules`: every reader of standing policy would have had to
learn "except the expired ones" (`store._step_2_leases`). A timed pin is the same
predicate under the same ceiling as a permanent one and differs only in how long
and for which sandbox it answers (its `sandbox`, set exactly when it is timed), and the
readers that must know are few and name it: the decision (`policy._pins_met`), the
pins view, the rule revoke's pin check, the policy export (`api_export._policy_export`),
and the write that extends, rebinds, promotes
or revokes a pin set's rows (`holds._resolve_tool_ask_pinned`). The
cost is a reader that cannot learn: code from before v8 reads every timed pin as
permanent, lapsed ones included, as code from before v1 applies a class-scoped rule to
every client. Delete the timed pins before older code runs on the store. A pin is also
the one policy row a migration may discard, which is why v8 could drop the pins rather
than copy them: a pin only allows, so dropping one sends its calls back to a card. v12
drops them again, because a pin from before it was made under no recorded schema and
nothing can bind it now. v16 drops a live timed pin whose card recorded no sandbox,
since it would answer nobody, and copies every other with its id.

**Going back past v12 or v16 costs the pins twice.** Older code refuses a newer store
(`store._migrate`), so a rollback is an older image plus `make restore` of a backup
taken before the step. The restore brings the dropped pins back (every pin before
v12; before v16, the timed pins whose card recorded no sandbox), and the next forward
boot drops and audits them again, so the operator pins from cards a second time.

**Run first is a flag under `ask`, and its card waits for the result.** A fourth action
would make every reader of `ask` (the pins, the roster's presentation, the claim's
re-read) learn a new word for what is still an ask; a flag beside `action`, read only
while the action is `ask` and only as exactly 1 (`policy._run_first_rule`), leaves them
as they are. An edit that moves the rule off `ask` clears it, so ask, then allow, then
ask again does not quietly run calls first. An answering pin still makes a plain
`allow`. The flag is half the question: `api_tool._runs_first` adds the server's
`readOnlyHint` from the inventory, so the one input from `inventory.py` read at a call
can only take run first away (root `DESIGN.md`, "Run then ask").

The ask is registered before its call, as `preparing`: counted by the caps, joined, its
`hold` row written, and the call's outcome line owed, but in no listing and not
resolvable. `api_tool.tool_result` makes it pending with what the gateway reports of the
held result, in one UPDATE conditional on `preparing` (`holds._held_result`), so a second
report, one for a plain ask, and one for an ask withdrawn or expired first all change
nothing. It re-reads policy first, as the claim does: a rule moved off `ask`, a flag
cleared, a hint dropped or a server disabled retires the ask instead. A claim answers a
`preparing` ask as pending, and every answer to the agent side says whether the ask ran
first, so the gateway never tells an agent nothing has run of one that did.
`CONTROL_TOOL_PREPARE_TIMEOUT` bounds the wait for the report, a hold bound like the
others.

**What the store keeps of a held result: a view until the ask closes, its hash and size
after.** The whole result stays in the gateway. The card's view is a third party's text,
escaped and cut at `holds.TOOL_VIEW_MAX`, in `tool_approvals.result_view`; every write
that closes the ask (a resolve, a pinned resolve, an expiry, a withdrawal, a retire)
clears it, and the size and hash stay, which the resolve, withdrawal and expiry rows
carry and the release is checked against. No audit row holds the view. So a backup taken
while such a card is pending holds that view, possibly a third party's secret, and one
taken after does not. Going back past v19 is an older image and `make restore`, as for
every step.

**`approvals` splits the same way; the operator's queue does not.** The approvals
table is egress-shaped exactly as `rules` is — `host`, `port`, `proto`, `client`,
`client_class`, `method`, `url`, against a tool ask's server, tool and arguments — so
it splits for the same reasons, and `control-plane/holds.py` splits with it along a
seam it already has. The in-memory registry (events, deadlines, waiter counts, the
caps) is keyed by approval id and is entirely payload-agnostic; `_group_key` and
`_list_pending`'s SELECT and `persist_options` are not. The gateway brings its own
rim and reuses the core.

What must **not** split is the pending queue: one list, one SSE stream, one saturation
accounting. The principle is not that reads merge — it is that a union is worth
serving only when the union is itself the object. Nobody asks for every rule across
every subsystem, which is why the rules views stay per-surface. "How many decisions
are waiting, how long have I got, and is the queue at capacity" is asked constantly
and cannot be answered one surface at a time.

What forces it is that **a partly connected merged view is indistinguishable from an
empty one.** A pending decision is time-bounded and blocks work; with one stream,
"disconnected" is a single honest boolean the UI can show, whereas two streams merged
in the browser render a silent subset when one drops — and a subset of a queue looks
exactly like an empty queue. Saturation reporting pulls the same way, though less
hard: over a cap a request fails closed *without raising a card* (the invisibility
`_SATURATION` exists to fix), and an operator should not have to check two banners to
learn that governance is refusing things.

An earlier draft of this section rested the argument on a shared worker pool as well.
That leg is gone: a tool ask no longer pins a control-plane worker and no longer draws
on `MAX_WAITERS` (see "An `ask` answers immediately" in `DESIGN.md`), so the two
surfaces have separate capacity and the "one queue empties while another consumes the
pool" case cannot arise. The decision stands on the stream.

Merging the queue merges little else. The tables are separate, `resolve` keeps
per-surface action sets (dispatched on the card's kind, since the approval id already
determines its table), each surface renders its own card, and the merged payload is a
union of per-surface builders, one per surface, rather than one query over a
discriminator column.

## The repo surface

The governed git service asks the control plane per repo before it serves a fetch. Its
policy is a third surface beside egress and tools.

**Its own tables, as tool policy has them, and no seed.** `repo_rules`, `repo_leases`
and `repo_approvals` are shaped as `rules`, `leases` and `approvals`, over a repo
(`github.com/owner/repo`, or `github.com/owner/*` for a rule) where those name a host.
Repo and egress policy never read each other's tables: `github.com` allowed for a class
says nothing about which repos it may fetch through the service, and the reverse.
Nothing seeds them; they fill from the operator's edits and the cards' answers. The
decision is `_decide`'s order over them (`policy._repo_ruling`): block, then allow, then
a live lease, within the asking class, so no lease outlives a block.

**The hold machinery is reused; `/authorize`'s route is not.** A held fetch blocks as a
held request does, so `holds._authorize_repo` draws on the same registry, caps,
deadline and saturation account, and its cards join the one queue. It is served on
`git_app` (`POST /git/authorize`, `control-plane/api_git.py`), not on `authorize_app`,
because no two enforcers share a bridge. Two things keep the surfaces apart inside the
shared registry. The group key
carries the surface (`holds._group_key`), so an egress request for a host spelled
`github.com/acme/widgets` never joins a repo card. And the caps are shared, so a fetch
flood can make egress fail closed, which is the caps doing their job: the banner shows
it, its last host the repo path.

**A repo card has no allow-once.** One fetch is an advertisement GET and then one or
more upload-pack POSTs, so a grant for one request cannot let a fetch through, and a
grant for "one fetch" would need a window the operator chose not to add. The narrowest
allow is a repo lease at `CONTROL_LEASE_SECONDS`, and the card's actions are
`api_approvals.REPO_ACTIONS`: `allow_lease`, `allow_persist`, `deny_once` and
`deny_persist`. The cost, stated by the operator: the narrowest allow covers every fetch
of the repo by the class while the lease lasts. Two consequences follow, each in
`holds._authorize_repo`:

- Only the advertisement is held. An upload with nothing allowing it is denied at once
  with no card: a lease that lapsed between a fetch's requests, or a POST sent without
  asking. The next fetch is held anew.
- An unclassified client is denied at once with no card. A lease and a rule both need
  a class, so with no allow-once its card could only deny; the reason names
  `CONTROL_CLIENT_CLASSES`.

**A repo row is never host-less.** Its `host` is `policy.REPO_HOST` and `audit.repo`
names the repo, so the glance folds it by what it displays, as an egress row, and never
by approval id as a host-less tool row (`audit.grouped`). Its stage is the surface's own
literal (`git-advertise`, `git-upload`, `git`, `git-policy`), never the caller's word.

**Repo rules are created and revoked, never edited.** Without an edit a rule's id always
names the rule it was created as, so a revoke needs no "as the page showed it"
expectation (`api_repos.revoke_repo_rule`), and a change is a revoke and a create until
something needs it as one operation.

## The push surface

The git service asks once per push, on `POST /git/push`, when it holds every object the
push carries. Root `DESIGN.md`, "Git service — the governed git path", has the push
invariants and the phases; this is what the control plane adds to them.

**One standing grant reaches a push, and it is not a fetch's.** `holds._authorize_push`
reads no repo rule and no lease, so a repo a class may fetch is still held when it is
pushed to. It reads `push_rules`, which no fetch decision reads. A push rule names one
exact repo and one client class, and lets that class create a task branch there with no
card. All of these must hold (`policy._is_new_task_branch`, `policy._push_rule`): the old
SHA is zeros, the push is not forced, the branch is `task-` and then lowercase letters,
digits and hyphens, and the rule is for this repo and this client's class. Every refusal
below comes first, so a rule never reaches a default branch, whatever its name. Every
other push is held: an update of a branch is always a card, so nobody can silently replace
a commit the operator has looked at. The table is its own, not a kind of `repo_rules` row,
because each reader of those would have to leave it out, and one that did not would read a
push rule as a fetch allow. There is no pattern, no `owner/*`, no expiry and no edit:
nothing asks for them, and a revoke and a create is a change.

**A push rule's allow is recorded as an allowed card is, without the card.** Its
`push_approvals` row is written already `allowed`, with a result token and no
`resolved_by`, so ingest credits its result as it does a card's, and the audit's `allow`
row names the rule and no actor where a person's names theirs. Rule read and row write are
one transaction (`holds._allow_by_push_rule`): a revoke that commits first stops the push,
and one that commits later stops the next. It draws on no hold cap, because nothing waits,
so a cap of zero does not stop it; revoking the rule does.

**A push card grants this one push.** It takes `allow_once` and `deny_once` alone
(`api_approvals.PUSH_ACTIONS`) and writes no rule. So a card needs no class, and an
unclassified client gets one where its fetch would be refused; no push rule can name it.
The git service refuses that client's push before asking, all the same: a push starts with
what a fetch shows, so it needs what a fetch needs.

**The refusals come before the card, and are the control plane's own.** Refused from the
ref and the SHAs, whatever the rest of the question says: anything but one update of one
branch, a push to `main` or the default branch, and a deletion. Git refs differ by case,
so the refusal compares case-folded and the hold does not. The default branch is the
service's word: a missing or malformed one refuses the push, and a wrong one is the one
way the default branch reaches a card, except `main`, which needs no word. Force, the
subjects and the diffstat are the service's word too, shown and not checked, since the
control plane has no objects.

**A malformed question is an audited deny, not a 422.** The route's fields are typed
`object` and checked in `holds`, so the attempt leaves a row. For the same reason the
sender cuts the lists, and the caps on them fit the listener's body cap at their worst:
past that cap the answer is a 413 with no row. What that leaves unaudited is a body the
JSON parser cannot read, or one that is no object; no working git service sends either.

**One card, one result.** A duplicate of a waiting push is refused, naming the card,
where a duplicate fetch or request joins its card (`holds._reserve_hold`). A joined push
would be sent upstream twice on one answer, and the second can only change nothing or be
rejected.

**A list the store cannot give back is null on the card, never empty.** An empty list
says there is nothing to show; null says it could not be read, and the count of what was
left out is null with it. It is the one exception to the card root `DESIGN.md` describes
under "Phase 1", and it costs that card its list, not the queue its cards
(`holds._stored_list`). The card can still be allowed as well as denied: the allow
answers for the update the waiter holds, and the lists are shown, never checked.

**A push card's id is not secret.** The answer carries it to the git service, and a
duplicate's refusal names it to the agent, so the operator can be told which card to
answer; a tool ask's id never leaves the control plane. The id grants nothing where the
git service can send it: no route on the git listener takes one. `resolve` does, and
what guards `resolve` is that the agent cannot reach the management listener, not that
it does not know an id.

**The result is drained, and the card says whose it is.** How an allowed push ended is
known after an irreversible act, so it is buffered in the service's own file and not
posted (root `DESIGN.md`, "A record written after an irreversible act cannot fail
closed; it can only buffer"). A line names its push by a token the allow minted, and
the row takes its repo, client and update from the card, never from the line, so the
service cannot credit a result to a push nobody allowed. The first result is recorded on
the card, which is what lets ingest drop a line the writer wrote twice and keep one that
disagrees (`ingest._settle_push_row`).

## The policy export

**The policy export is one builder, for the page and any later export.**
`GET /api/policy/export` serves `api_export._policy_export` through `_export_bytes`,
and both the Policy and Tools tabs' buttons save those bytes unchanged. The file is the
backend's rather than assembled in the page from the per-surface views
(`/api/egress/rules`, `/api/mcp/servers`, `/api/mcp/rules`, `/api/mcp/pins`,
`/api/git/rules`, `/api/git/push-rules`), whose views can be filtered or sorted for reading. Every
caller gets one snapshot (`_policy_export`'s docstring says how). The route carries no
surface prefix — the exception to `"URLs carry the surface"` below — because the
document spans every surface (MCP, egress, repo and push) in one snapshot, and any later
surface adds its section inside this builder rather than writing a second format.

The format is written to be read back by an import that does not exist yet. Import
grants egress, repos, pushes and tools, so it is its own task with its own design.
What the file commits to:

- **A name and a version.** `format: "dockade-policy"` and `format_version`; a
  change an older reader would misread raises the version.
- **Every field a row is recreated from, and no id.** An id is local to one store; a
  tool rule is keyed by `(server, tool)`, its `UNIQUE` key, a registration by its
  name, a permanent pin by `(server, tool, pins_json)` (with `created_at` kept — the
  row's, preserved when a timed pin is made permanent — `approval_id` omitted as
  store-local, `granted_by` omitted as provenance an import cannot carry truthfully,
  holding a User-Agent no shape covers, and `schema_digest` exported so an import
  recreates the pin's exact binding rather than binding to a moved schema), and an
  egress or repo rule by `(pattern, client_class)` (`pattern`, `client_class`,
  `action`, `source`, `created_at`, with no `id` and no derived `scope`), and a push rule
  by `(repo, client_class)`, with `created_at`. Seed rows in
  `rules` are included, with `source` (`"seed"` vs `"operator"`) telling them apart:
  omitting them would produce a partial section, which the format cannot express.
  Timed pins and leases (`leases` and `repo_leases`) are excluded: each is a
  short-lived grant, not standing policy.
- **An absent section means "not exported", never "empty".** A later section is
  added beside the sections here, so an import must not read a missing key as "delete
  all".
- **Natural-key order, no timestamp.** Servers by name, tool rules by `(server, tool)`,
  permanent pins by `(server, tool, pins_json)` with each pin's entries sorted by field
  name, push rules by `(client_class, repo)`, and egress and repo rules by
  `(client_class, pattern)` — grouped by class as
  the views group them, with allows and blocks interleaved so an action edit changes
  one line of a diff. One store gives byte-identical files, and the date is in the
  file name (`dockade-policy-YYYY-MM-DD.json`).
- **Withheld, not refused.** The file reports what the store holds, including rows
  written before the write-time checks refused token-shaped values. A header name,
  auth template or path that does not have the shape of configuration is exported as
  null with a `..._withheld` flag. Each pinned value is checked alone by shape
  (`api_export._export_pin_value`): a failing value stays in `pins` as `null` with
  `withheld: true` — never dropped, because a pin with fewer fields answers more calls,
  and `policy._parse_pins` rejects `null` so an import cannot widen it. Because pin
  field names come from the call rather than the server's schema, a name holding a 24+
  alphanumeric run (`policy._token_run` with `policy._HEADER_TOKEN_CHARS`) withholds
  the row's whole `pins` as `null` with `pins_withheld: true` (as an unparseable
  `pins_json` does). `schema_digest` is exported when `inventory._DIGEST_RE` matches
  it, `null` when NULL, and `null` with `schema_digest_withheld: true` otherwise. The
  export still succeeds, and the flag tells the operator which registration, rule or
  pin the file cannot recreate. Each shape and why it is that narrow is in the
  comments on the patterns in `control-plane/api_export.py`. Server and tool names
  are exported as stored when JSON can carry the value, as every view, audit row and
  backup already shows them; a tool name is picked from what the server reported.
  Egress and repo patterns are exported as stored too when JSON can carry the value:
  the operator forms and repo routes validate them (`policy._rule_error`,
  `policy._normalize_repo_pattern`), a card's persist picks from derived candidates (an
  egress one passes `policy._rule_error` too), seeds come from the committed allowlist,
  and the views and audit already show them all. A field copied as stored is exported as
  stored when JSON can carry it (null, string, integer, or finite float); otherwise (a
  BLOB, undecodable text, or a non-finite float) it is exported as null and named in the
  row's `fields_withheld` list (dotted for nested fields such as `auth.type`, sorted,
  always present, and empty on a sound row). `enabled` and `run_first` are exported as
  policy reads them (`bool(...)` and `== 1`).

## The store, and the URLs

*Schema note (read before adding a column).* The store is a long-lived named volume
that deliberately outlives container and image churn, and `CREATE TABLE IF NOT
EXISTS` is a no-op on an existing table, so a column added to the DDL alone is
missing on every store already in the field. **Migration is therefore not optional
here, and the alternative to it is `make destroy`** — which discards the policy rules
and the audit history, i.e. the crown jewels. The mechanism (a stamped schema
version, append-only ordered steps, and the three edits a new column needs) lives in
`control-plane/store.py`: read the NOTE below `_init_db` before touching the schema.
Migration runs forward only, and a store newer than the code refuses to boot (`_migrate`
says why). So the way back past a step takes both an older image and `make restore` of
a backup from before the step. The older image alone refuses to start, and a restore
under the newer image migrates forward again at the next boot.

**One database, and maintenance on the live store takes the write lock only in short
transactions.** Every decision writes its audit row before it answers, so a write lock
held past `store._connect`'s 5 s wait turns decisions into denials. A separate audit
database would not end that: each decision would still wait on the file being pruned. It
would also split transactions that must stay whole. Ingest commits audit rows with its
cursor (root `DESIGN.md`, "Pulling makes the ingest exactly-once for free"), and SQLite
does not keep a transaction over two attached WAL files atomic across a host crash. Nor
can the wait simply grow, because other bounds count on it: the gateway's
`GATEWAY_DECIDE_TIMEOUT` over a pinned call's two writes, the proxies' control timeouts
over an expiring hold's one, and the page's `STREAM_SILENT_MS` over two waits in one
tick. So `audit_prune.py` deletes and reclaims in small batches with a pause after each,
and never runs `VACUUM`. That needs the store in incremental auto-vacuum, which
`_init_db` sets; an existing store takes one `VACUUM` for it, before any listener binds.

**A change and its audit row are one transaction.** A route, an expiry or the boot sweep
that changes policy, a card or a tool ask writes its row on the same connection before it
commits (`store._audit`'s `conn`), so a failed row undoes the change: the operator's click
answers 500 with the card or rule as it was, and a claim keeps its approval. A row written
alone records something that changed nothing: a decision, a refusal, a request joining a
blocking card. Not every write has a row in its own transaction, though. A click on a
blocking card is recorded in the card's own row, and its audit row is each released
waiter's. A pinned call's token commits before its `allow` row; if the row fails, the call
is refused and the token is never handed out. And a grant's sweep of lapsed leases or pins
writes no row, since they had stopped deciding.

Standing egress policy has all three verbs — create, revoke, and change as one atomic
operation rather than revoke-then-create (see "Changing a rule is one operation, not
two") — and no config surface beside them: the per-proxy values are fail-closed bounds
rather than policy, so they stay env vars and a second governed service names its own
(see "Hold bounds are fail-closed, so their values stay env vars"). Tool policy is a
table of its own (see "Tool policy gets its own table" above), so the gateway needs no
config surface either.

**URLs carry the surface.** `/api/egress/rules` is the standing-policy view and
`/api/egress/rules/{id}/revoke` takes a rule back; `/api/mcp/rules` and
`/api/mcp/servers` are the gateway surface's, and they precede the gateway rather
than arriving with it — tool policy is configuration first, so the surface that
states it is usable before anything consumes it. `/api/git/rules` and
`/api/git/leases` are the repo surface's, and precede the git service the same way, and
`/api/git/push-rules` is the push surface's. A
bare `/api/rules` would be a generic name on a specific thing. The lifecycle endpoints
keep unprefixed names (`/approvals`, `/approvals/stream`, `/approvals/{id}/resolve`), so
the URL shape states the split itself: prefixed is per-surface policy, unprefixed is
the one queue every surface feeds (see "`approvals` splits the same way" above) and
cross-surface endpoints such as `/api/policy/export` (see "The policy export" above). The
shape rejected is `/api/rules?surface=…`, a discriminator over a single path
— the storage mistake "Tool policy gets its own table" above turns down, wearing an API
hat.

**A lone surrogate is refused where it is decided on.** Where it is only recorded, it
is escaped. A JSON string can carry one and UTF-8 cannot, so SQLite cannot bind it,
and the agent can put one in a tool call's arguments or, through a raw path byte, in
the proxy's url (NOTES.md, "mitmproxy decodes a raw path byte to a lone surrogate").
Every write of caller text to the audit table goes through `store._escaped`, in
`store._audit` and in ingest's `_ingest_field`, so the attempt is always recorded and
a poisoned line cannot stop a stream. The management API's JSON is UTF-8 too, so caller
text held in memory and served is escaped as it is recorded: the inventory's `status`,
in `inventory.record`. `/authorize` and `/tool/authorize` refuse such a field before any
query or decision takes it, as an audited `deny`: an escaped host or url is not what the
caller asked about, and a decision about it would be about a different request. A tool
call's arguments are not checked on the route but in `holds._register_tool_ask`, the
only place they are stored, and refused there rather than escaped: the escapes of an
unpaired high and low surrogate read back as one astral character, so the card would
bind to a different call. Under `allow` or a pin the arguments are stored nowhere, so
the call runs as sent.

**Damaged policy rows fail unevenly, and decisions must not skip them.** SQLite can
store text that is not valid UTF-8 (for example via `CAST(x'ff' AS TEXT)`) or a BLOB
in a TEXT column. `store._connect` leaves Python's default UTF-8 decoder in place,
so undecodable text raises `sqlite3.OperationalError` on every fetch that reads it,
views and decisions alike. In the `pattern`, `action` or `client_class` of one
`rules` or `repo_rules` row that stops every decision on that surface; for tools it
stops the calls whose decision reads the damaged value. The proxy, the git service
and the gateway refuse on that error, so it fails closed. `/tool/roster` can fail
the same way; the gateway then keeps the last roster it read, which grants nothing
because each call is still decided live. A decision must not skip an unreadable row,
because it could be a block whose skip lets a wider allow through.

A BLOB fails less evenly. As a `pattern` in `rules` or `repo_rules` it raises in the
comparisons that reach it (`policy._match`, `policy._repo_covers`) and in the view
(`policy._pattern_scope`, `policy._repo_scope`). As an `action` there it compares
unequal to `block` and `allow`, so it matches nothing — a block damaged that way no
longer blocks, letting a wider allow answer for its hosts or repos. As a
`client_class` there it likewise matches nothing in `policy._rule_pass` (so a block
stops blocking), and in `policy._held` it raises when its pattern covers a held name
and the other classes are sorted and joined for the reason. For either, the view
fails if the bytes are not UTF-8 and otherwise shows the row as if it were sound. A tool rule's
BLOB `action` fails the `_TOOL_ACTIONS` check and denies. A BLOB
`tool_pins.pins_json` answers nothing because `policy._parse_pins` accepts `str` only,
and `/api/mcp/pins` still answers 200 with a fixed placeholder
(`api_mcp._PIN_NOT_TEXT`), `pins: null` and `decides: false`. (A BLOB `schema_digest`
answers no call either, though the pins view's `is not None` check still shows it as
`decides: true`.)

The way out of a damaged row is SQL on the store or `make restore` (a backup taken
after the damage holds it too), though a BLOB pin can simply be revoked from the pins
view, and a few other BLOB rows by id. `/api/policy/export` still reads damaged
standing rows through its own `text_factory` (`api_export._decode_text`) and flags
the damaged field (`fields_withheld` or a field's `..._withheld` flag), which helps
locate one.
