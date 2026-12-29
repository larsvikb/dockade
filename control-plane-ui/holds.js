// SPDX-License-Identifier: Apache-2.0
/* The pending queue's decisions: which cards a payload yields, what changed between
 * two pushes, when a departed card may be swept, how a hold's countdown reads, what a
 * persist or pin click is about to write, and how an arrival is announced. Everything here
 * decides whether a hold reaches a human and what they are told; the DOM work that
 * draws the cards is in app.js. Below them, the desktop notifications themselves,
 * which `mountNotify` wires when `start()` calls it.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */
import { resultFacts } from "./audit.js";
import { escapeNonAscii, isHidden } from "./escape.js";
import { durationWords, fmtStamp, fmtTime } from "./time.js";

// What changed between the pending list on screen and the one just pushed, keyed by
// approval id so a surviving card is kept and updated IN PLACE.
//
// This is load-bearing, not a rendering nicety. The old code assigned the whole list
// to `innerHTML` on every push (up to once a second), so a card leaving the middle of
// the queue — which happens on its own, since an unresolved hold expires after
// ~120s — shifted every card below it upwards between the operator's eye and their
// click, on a row of buttons that GRANT EGRESS. It also discarded the `disabled`
// state a resolve in flight had just set.
// Card kinds this page knows how to draw. The queue is ONE list over four builders
// (holds.py, `_pending_payload`), so the payload can carry a kind this version of the
// script has never seen — a backend one step ahead of the page, which in this repo
// means a container rebuilt while the browser tab stayed open.
//
// Filtered ONCE, where the payload arrives, rather than defensively at each consumer.
// That is the whole point: the count, the announcement and the rendered cards all read
// the same list, so the page can never say "3 waiting" over two visible cards. Showing
// fewer than exist is a compromise either way — but a wrong NUMBER is the one that
// makes an operator think they have finished a queue they have not.
//
// What differs between the ladder-shaped card kinds (egress and repo): what the card
// is about, its action ladder, how a persist pattern is a wildcard and its warning,
// the fallback option when `persist_options` is missing (an older payload) or empty (a
// malformed host, whose persist the backend refuses), the noun a once answer reports,
// and the tooltip when a client cannot be leased or persisted. A repo card has no
// `allow_once`: one fetch is an advertisement GET followed by one or more upload-pack
// POSTs, so a one-request allow does not fit.
export const LADDER_KINDS = {
  egress: {
    subject: a => a.host || "an unnamed host",
    actions: [
      ["allow_once", "Allow once", "allow"],
      ["allow_lease", null, "allow"],
      ["allow_persist", "Allow + persist rule", "allow"],
      ["deny_once", "Deny once", "deny"],
      ["deny_persist", "Deny + persist rule", "deny"],
    ],
    isWild: pattern => pattern.startsWith("."),
    wildWarn: pattern =>
      `⚠ Wildcard: this covers ${pattern.slice(1)} and every subdomain of ` +
      "it, including hosts nothing has requested yet.",
    fallbackOption: a => ({ pattern: (a.host || "").toLowerCase(),
                            scope: "exact host" }),
    onceNoun: "this request only",
    unclassifiedHint: "decide this request with a once action",
  },
  repo: {
    subject: a => a.repo || "an unnamed repo",
    actions: [
      ["allow_lease", null, "allow"],
      ["allow_persist", "Allow + persist rule", "allow"],
      ["deny_once", "Deny once", "deny"],
      ["deny_persist", "Deny + persist rule", "deny"],
    ],
    isWild: pattern => pattern.endsWith("/*"),
    wildWarn: pattern =>
      `⚠ Wildcard: this covers every repo under ${pattern.slice(0, -1)}, ` +
      "including repos nothing has requested yet.",
    fallbackOption: a => ({ pattern: (a.repo || "").toLowerCase(),
                            scope: "exact repo" }),
    onceNoun: "this fetch only",
    unclassifiedHint: "decide this fetch with deny-once",
  },
};

export const RENDERABLE_KINDS = [...Object.keys(LADDER_KINDS), "tool", "push"];

// A card with no `kind` at all is treated as egress, and that is not leniency for its
// own sake: it is the shape every payload had before the tool surface existed, so a
// page held in cache across that upgrade keeps working instead of blanking its queue.
export function renderableHolds(list) {
  return (list || []).filter(a => !a.kind || RENDERABLE_KINDS.includes(a.kind));
}

// A push card's answers, the whole of `api_approvals.PUSH_ACTIONS`. Its own list and not
// a ladder: nothing standing grants a push, so there is no lease, pattern or persist.
export const PUSH_ACTIONS = [
  ["allow_once", "Allow this push", "allow"],
  ["deny_once", "Deny this push", "deny"],
];

// The branch and the repo, as a card, its announcement and its notice name them. The
// branch is an identifier, so every non-ASCII character in it is spelled, as in a pin
// (`pinPreview` below): a lookalike letter names another branch.
function pushTarget(a) {
  return `${escapeNonAscii(a.branch || "an unnamed branch")} on `
    + (a.repo || "an unnamed repo");
}

// Only an explicit `false` reads as not forced: a card that does not say gets the caution.
const isForced = a => a.force !== false;

const isCount = n => Number.isSafeInteger(n) && n >= 0;

const counted = (n, one, many) =>
  isCount(n) ? `${n} ${n === 1 ? one : many}` : `an unknown number of ${many}`;

// One of a push card's lists: a line for each entry, and a note. A list the control plane
// could not read back is served as null (holds._stored_list), and it or any value not
// of the served shape says so, since an empty list would say there is nothing to show.
function pushList(entries, left, isEntry, line) {
  if (!Array.isArray(entries) || !entries.every(isEntry)) {
    return { lines: [], note: "could not be read" };
  }
  return { lines: entries.map(line),
           note: left > 0 ? `${left} more not shown` : entries.length ? "" : "none" };
}

const isPushPath = p => Boolean(p) && typeof p.path === "string"
  && [p.insertions, p.deletions].every(n => n === null || isCount(n));

// A subject is prose, so an accent stays; a hidden character is spelled, line breaks and
// tabs among them, so one subject cannot pass for two.
const subjectLine = text =>
  [...text].map(ch => (isHidden(ch) ? escapeNonAscii(ch) : ch)).join("");

// A path is an identifier, as the branch is. Null counts are a binary file's.
const pathLine = p => `${escapeNonAscii(p.path)} · `
  + ([p.insertions, p.deletions].includes(null) ? "binary"
                                                : `+${p.insertions} -${p.deletions}`);

// Everything a push card says, from the card as served (holds._list_push_holds). `how`
// is in the order `store._update_words` takes, so the card and the audit row agree.
// Both SHAs are whole, since another commit can be made to match a shortened one.
// `commits` counts what no branch of the repo has yet, not old..new, hence "new".
export function pushWords(a) {
  const forced = isForced(a);
  return {
    title: `${forced ? "Force push" : "Push"} to ${pushTarget(a)}`,
    how: forced ? "force push" : a.new_branch ? "new branch" : "fast-forward",
    shas: `${a.old_sha || "unknown"} → ${a.new_sha || "unknown"}`,
    caution: forced
      ? "⚠ Force push: any commit on the branch that is not in this push is lost, "
        + "one written through the GitHub API included."
      : "",
    commits: counted(a.commits, "new commit", "new commits"),
    subjects: pushList(a.subjects, a.subjects_left, s => typeof s === "string",
                       subjectLine),
    diffstat: `${counted(a.files, "file", "files")} changed, `
      + `${counted(a.insertions, "insertion", "insertions")}, `
      + counted(a.deletions, "deletion", "deletions"),
    paths: pushList(a.paths, a.paths_left, isPushPath, pathLine),
    report: "As the git service reported it, unchecked by the control plane. The "
      + `default branch, by the same report: ${escapeNonAscii(a.default_branch
                                                              || "unknown")}.`,
    grants: "No rule or lease can grant a push. The answer covers this push only.",
  };
}

// What a resolved push card says. "Allowed" is not "pushed": the git service pushes
// after the answer and reports how it ended, which the record files under the card's id.
export function pushOutcomeMessage(d, id) {
  return d.outcome === "allow"
    ? { text: "✓ allowed · this push only · the record will show its result under "
            + `${id} once the git service reports one`, tone: "ok" }
    : { text: "✕ denied · this push only", tone: "bad" };
}

// How much of a tool ask's window is left. Read off the card's OWN `deadline`, which
// is absolute and durable, rather than derived from `ts` plus a configured window the
// way an egress hold's countdown is. Two consequences, both wanted: a tool card can
// count down before `/api/config` has answered, and its window can differ per card
// without the page knowing anything about `CONTROL_TOOL_HOLD_TIMEOUT`.
export function toolRemaining(deadline, nowMs) {
  if (!Number.isFinite(deadline)) return null;
  return Math.max(0, deadline - nowMs / 1000);
}

// What a decided tool ask says on the card when the page cannot follow its call
// (`grantedStep` below): a deny, or an allow with `/api/config`'s `tool_outcome_wait`
// unknown. "Allowed" is NOT "ran": the gateway executes on resumption, when the agent
// comes back and claims the approval, so a message reading like a completed action
// would misreport the one property that keeps an approved side effect from happening
// with nobody to receive it. `ranFirst` words it for a card whose call was made before
// it was raised, which shows the held result Allow releases.
export function toolOutcomeMessage(d, ranFirst = false) {
  if (!d || d.outcome !== "allow") {
    return { text: ranFirst ? "✕ denied · the call ran first; its result is discarded"
                            : "✕ denied · the call will not run",
             tone: "bad" };
  }
  return { text: `✓ allowed${pinClause(d.pin)} · `
             + (ranFirst ? "its result is released when the agent returns for it"
                         : "runs when the agent returns for it"),
           tone: "ok" };
}

// What an allow's answer says it pinned, as a clause to follow "✓ allowed", or "" when
// it pinned nothing.
function pinClause(pin) {
  if (!pin) return "";
  // The fields come back from the BACKEND, so this reports what was pinned rather
  // than what was ticked, and says so when nothing new was written. The deadline is
  // the pin's as stored, not the button's, and a pin with none is said to be "for
  // good" outright: a timed click on values already pinned for good leaves that pin
  // permanent, and whoever clicked must not come away thinking the grant has an end.
  // A date and not only a time, since four hours from the evening is tomorrow.
  const stamp = fmtStamp(pin.expires_at);
  // A rebind is a new grant under the tool's new arguments, for as long as this click
  // said.
  const what = pin.created ? "pinned"
    : pin.rebound ? "pin rebound to the tool's current arguments,"
    : pin.extended ? (stamp ? "pin extended" : "pin made permanent")
    : "already pinned";
  const forGood = !stamp && !pin.extended ? " for good" : "";
  const until = stamp ? ` until ${stamp}` : "";
  // Which sandboxes the pin answers now: a timed one only the card's, by the prefix
  // that sandbox printed at boot, and a timed one made permanent every one.
  const reach = pin.sandbox_prefix ? ` for sandbox ${pin.sandbox_prefix} only`
    : pin.promoted ? " for every sandbox"
    : "";
  // The permanent pin a timed click deleted (holds._resolve_tool_ask_pinned): a side
  // effect the operator did not pick directly, so the card says it happened.
  const revoked = pin.revoked
    ? ` · pin ${pin.revoked.id} revoked: it answered every sandbox, under older `
      + "arguments of the tool"
    : "";
  return ` · ${what}${forGood} on ${(pin.fields || []).join(", ")}${until}${reach} `
    + `(pin ${pin.id})${revoked}`;
}

// An approved tool card's words while it waits for its call, from one decision.
//
// The card enters this on the allow (app.js, `enterGranted`): its own deadline is the
// page's clock then plus `/api/config`'s `tool_outcome_wait`, and the stream's
// `granted` list (holds._list_granted) says how the ask stands, one entry per card:
// `ended` with the call's status, reason and facts, `running`, `withdrawn`, `lapsed`,
// `refused`, or `waiting`. Called on each push and each one-second tick with:
//
//   prev     this function's last result for the card, or null;
//   g        the card's entry in the last push, or undefined if it had none;
//   leftS    seconds to the card's deadline;
//   live     whether the stream is delivering (stream.js's `streamUp`), since a kept
//            entry is only current while it is;
//   card     { id, pin, ranFirst }: the approval id the record files the call under,
//            the pin the allow's answer reported, if any, and whether the call ran
//            before the card, so what the agent comes back for is its held result.
//
// Returns { state, final, text, tone, dwellMs, pinned }. `dwellMs` is null while the
// card should stay, else how long it stays once it may go: a final state at once, for
// as long as an expiry is read (it is the call's result, or a reason it has none),
// and anything else at the deadline, for as long as a resolve. A final state never
// changes. `pinned` is carried, since an entry that later drops out of the push still
// came from a pinned card.
//
// Every message starts as the allow's did, "✓ allowed" and what it pinned, so the
// decision stays on the card; a pin known only from the stream reads "pinned · see the
// Tools tab". A pinned card that has no result says its pin may answer other calls,
// whose results are in the record under the same id and never on this card.
export function grantedStep(prev, g, leftS, live, card) {
  if (prev && prev.final) return prev;
  const pinned = Boolean(card.pin || (g && g.pinned) || (prev && prev.pinned));
  const head = "✓ allowed"
    + (card.pin ? pinClause(card.pin) : pinned ? " · pinned · see the Tools tab" : "");
  const say = (state, final, words, tone, dwellMs) => ({
    state, final, tone, dwellMs, pinned,
    text: [head, words, pinned && state !== "ended" ? " · its pin may answer other calls"
                                                    : ""].join(""),
  });
  const record = `see the record under ${card.id}`;
  if (g && g.state === "ended") {
    // The status, then the gateway's reason (third-party text, which app.js sets as
    // text), then the facts. No verb: a row with NULL facts may still be a call that
    // ran, so "ran" or "never ran" would be a guess.
    const words = [g.status, g.reason, ...resultFacts(g)].filter(Boolean).join(" · ");
    return say("ended", true, ` · ${words}`, g.status === "ok" ? "ok" : "bad",
               DWELL_MS.expired);
  }
  if (g && g.state === "withdrawn") {
    return say("withdrawn", true, " · withdrawn by the agent", "", DWELL_MS.expired);
  }
  if (g && g.state === "lapsed") {
    return say("lapsed", true, card.ranFirst
      ? " · not claimed in time; its result is discarded"
      : " · not claimed in time; it will not run", "bad", DWELL_MS.expired);
  }
  if (g && g.state === "refused") {
    return say("refused", true, ` · claim refused by policy · ${record}`, "bad",
               DWELL_MS.expired);
  }
  if (leftS > 0) {
    if (g && g.state === "waiting") {
      return say("waiting", false, " · waiting for the agent", "ok", null);
    }
    if (g && g.state === "running") {
      return say("running", false,
                 ` · claimed ${fmtTime(g.claimed_at)} · waiting for its result`, "ok",
                 null);
    }
    return say("unknown", false, " · waiting for its result", "ok", null);
  }
  // The deadline. Only a live stream's `waiting` is known to be current, so only it
  // may name when the grant lapses; anything else points at the record.
  if (live && g && g.state === "waiting") {
    return say("unclaimed", false,
               ` · not claimed yet · the agent has until ${fmtTime(g.ends_at)} · the `
               + `result will be in the record under ${card.id}`, "", DWELL_MS.resolved);
  }
  return say("no-result", false, ` · no result on this card · ${record}`, "",
             DWELL_MS.resolved);
}

// What "Allow + pin" is about to write, for the confirm panel: which calls it will
// answer, which arguments stay free, and a label for each of its two buttons. `options`
// is the card's `pin_options` (policy._pin_candidates), so every field and value here
// is one the backend offered for this call; `chosen` is the field names ticked.
// `leaseSeconds` is `/api/config`'s `pin_lease_seconds`, for the timed button's label
// only: the backend owns the duration, so an unknown one still pins, "for a while".
// `sandboxPrefix` is the card's, which is all a timed pin will answer.
//
// Values are spelled with every non-ASCII character escaped, as the pins table shows
// them (`pinText` in mcp.js): a pin value is an identifier, and this is the last look
// at it before it becomes standing policy.
//
// `options.stale` are the pins this call met that were made under other arguments of
// the tool, so did not answer it: a permanent one (no `sandbox_prefix`), and this
// card's sandbox's timed one. The two buttons touch different rows of the same fields
// (holds._resolve_tool_ask_pinned), so each is offered, refused and worded from its
// own: "for good" acts on the permanent row, or else makes this sandbox's timed row
// permanent; "timed" acts on this sandbox's row and revokes a stale permanent one.
// `refused` says why a click may not rebind a row, and `revoke_refused` why a timed
// click may not revoke the permanent one (holds._rebind_refusal).
// `options.timed_refused` says why this card offers no timed pin at all.
//
// `ok` is whether either button may be pressed; `permanentOk` and `timedOk` say which.
export function pinPreview(options, chosen, tool, server, leaseSeconds, sandboxPrefix) {
  const offered = (options && options.fields) || [];
  const stale = (options && options.stale) || [];
  const noTimed = (options && options.timed_refused) || null;
  const ticked = new Set(chosen || []);
  const picked = offered.filter(f => ticked.has(f.field));
  const lasting = `for ${durationWords(leaseSeconds) || "a while"}`;
  const whose = p => (p.sandbox_prefix ? ` (sandbox ${p.sandbox_prefix} only)` : "");
  const missed = stale.map(p => `Pin ${p.id} on ${(p.fields || []).join(", ")}`
    + `${whose(p)} matches this call but was made under other arguments of ${tool}, `
    + "so it did not answer it. ").join("");
  const untimed = noTimed ? `No timed pin: ${noTimed}. ` : "";
  const closed = { ok: false, permanentOk: false, timedOk: false, fields: [],
                   label: "Pin for good",
                   timedLabel: noTimed ? "No timed pin" : `Pin ${lasting}` };
  if (!picked.length) {
    return { ...closed,
             text: `${missed}${untimed}Tick the fields a later call must match exactly.` };
  }
  const key = picked.map(f => f.field).sort().join("\n");
  const same = p => [...(p.fields || [])].sort().join("\n") === key;
  const shared = stale.find(p => same(p) && !p.sandbox_prefix);
  const own = stale.find(p => same(p) && p.sandbox_prefix);
  const permanentWhy = shared ? shared.refused : own ? own.refused : null;
  const timedWhy = noTimed || (own && own.refused) || (shared && shared.revoke_refused)
    || null;
  if (permanentWhy && timedWhy) {
    const nor = timedWhy === permanentWhy ? "" : ` Nor for a while: ${timedWhy}.`;
    return { ...closed, text: `Cannot pin these: ${permanentWhy}.${nor}` };
  }
  const free = [...offered.filter(f => !ticked.has(f.field)).map(f => f.field),
                ...((options && options.unpinnable) || []).map(u => u.field)];
  const conditions = picked.map(f => `${f.field} = ${escapeNonAscii(f.value)}`)
    .join(" and ");
  const rest = free.length
    ? `Every other argument is free: ${free.join(", ")}, and any this call did not set.`
    : "Every argument this call carries is pinned; one it did not set is still free.";
  const names = picked.map(f => f.field).join(", ");
  const reach = noTimed || !sandboxPrefix ? ""
    : ` Pinned for good it answers every sandbox; ${lasting} it answers only sandbox `
      + `${sandboxPrefix}, the one this call came from.`;
  const forGood = permanentWhy ? ` It cannot be pinned for good: ${permanentWhy}.`
    : shared ? ` Pinning for good rebinds pin ${shared.id} to the arguments this call `
               + "was made under."
    : own ? ` Pinning for good rebinds pin ${own.id} to the arguments this call was `
            + "made under, and makes it answer every sandbox."
    : "";
  const timed = timedWhy ? ` It cannot be pinned ${lasting}: ${timedWhy}.`
    : shared ? ` A timed pin ${own ? `rebinds pin ${own.id} and ` : ""}revokes pin `
               + `${shared.id}, which answers every sandbox but under older arguments.`
    : own ? ` A timed pin rebinds pin ${own.id} to the arguments this call was made `
            + "under."
    : "";
  return { ok: true, permanentOk: !permanentWhy, timedOk: !timedWhy,
           fields: picked.map(f => f.field),
           text: `Allows this call, and every later ${tool} call on ${server} `
               + `with ${conditions} runs without a card while the pin lasts. ${rest}`
               + reach + forGood + timed,
           label: permanentWhy ? "Pin for good" : `Confirm — allow and pin ${names} for good`,
           timedLabel: timedWhy ? (noTimed ? "No timed pin" : `Pin ${lasting}`)
             : `Confirm — allow and pin ${names} ${lasting}` };
}

export function diffPending(shownIds, list) {
  const incoming = new Set(list.map(a => a.id));
  return {
    add: list.filter(a => !shownIds.includes(a.id)),
    gone: shownIds.filter(id => !incoming.has(id)),
  };
}

// A card that has left the pending queue (its hold expired, someone else resolved it,
// or the agent withdrew its ask) is marked stale in place rather than yanked out, and
// swept only once removing it cannot move a button under the pointer — i.e. when
// nothing in the list is hovered or focused. The age cap keeps a cursor parked over
// the list from freezing it permanently.
export const STALE_MAX_MS = 15000;

// How long a departed card stays on screen REGARDLESS of where the pointer is, by why
// it left. This is not cosmetic: the sweep above triggers as soon as removal cannot
// move a button under the pointer, which for anyone whose cursor is not inside the list
// means the very next 1s tick — so the `expired — default-denied` marker, the one
// departure that reports a GOVERNANCE FAILURE, was on screen for about a second and
// only readable by an operator who happened to be hovering. The audit row survives
// either way, but the card is where it would be noticed.
//
// An expiry therefore gets long enough to actually be read. A resolve gets less (the
// operator performed it and knows the outcome, but may move the mouse away before
// reading the confirmation), and a card resolved elsewhere least — it is purely
// informational. Longer than these and stale cards would compete with real pending
// holds for attention on what is fundamentally a work queue; the Audit tab is the
// durable record.
export const DWELL_MS = { expired: 60000, resolved: 8000, gone: 5000 };

export function shouldSweep(busy, ageMs, dwellMs = 0) {
  if (ageMs < dwellMs) return false;   // must have been readable this long
  if (!busy) return true;              // nothing can shift under anyone
  // A parked cursor must not freeze the list forever. No need to also max() this
  // against dwellMs: the check above already returned for everything younger than the
  // floor, so by here ageMs >= dwellMs and a longer floor has already had its say.
  return ageMs >= STALE_MAX_MS;
}

// How long this hold has left, in seconds. A held request BLOCKS the agent and is
// default-denied when CONTROL_HOLD_TIMEOUT elapses, and that deadline was the one
// thing a card could not tell you: it showed `requested 14:32:05` and then vanished,
// so 100 seconds left and 4 seconds left looked identical.
//
// Clamped at BOTH ends, because these are two different clocks — `requestedTs` is the
// backend's time.time(), `nowMs` the browser's. They agree in the intended deployment
// (both are the operator's host), and where they don't, a skewed clock should make the
// countdown wrong rather than absurd: never more than the whole window, never negative.
export function holdRemaining(requestedTs, holdTimeout, nowMs) {
  return Math.max(0, Math.min(holdTimeout, requestedTs + holdTimeout - nowMs / 1000));
}

// Below this many seconds left the countdown is called out, because by then the
// decision is being made for the operator rather than by them.
export const COUNTDOWN_URGENT_S = 20;
export function countdownState(remainingS, holdTimeout) {
  return {
    // At zero this says "expiring", not "expired": the BACKEND's clock decides, so a
    // click may still land. If it doesn't, the 409 path reports that honestly.
    text: remainingS < 1 ? "expiring now" : `expires in ${Math.ceil(remainingS)}s`,
    frac: holdTimeout > 0
      ? Math.max(0, Math.min(1, remainingS / holdTimeout)) : 0,
    urgent: remainingS <= COUNTDOWN_URGENT_S,
  };
}

// Why a card left the pending queue — the wording AND the kind, from one decision, so
// the message and how long it dwells (DWELL_MS above) cannot disagree about what
// happened. Worth distinguishing rather than covering both cases with one hedge: an
// EXPIRY is a governance outcome — the agent was denied because nobody looked in time —
// whereas a card vanishing with time still on the clock was resolved elsewhere, or its
// request failed, or the control plane restarted. Falls back to the hedge when the
// window is unknown (/api/config unreachable), because then we genuinely cannot tell,
// and a card we cannot classify must not claim the expiry wording.
//
// `withdrawn` is the backend saying the agent took the ask back, so it is checked
// before either clock reading: the backend's status outranks the browser's arithmetic.
export function departure(remainingS, holdTimeout, withdrawn = false) {
  if (withdrawn) return withdrawnDeparture();
  if (holdTimeout === null || holdTimeout === undefined) {
    return { kind: "gone", dwellMs: DWELL_MS.gone,
             text: "no longer pending — the hold expired (default-denied) or was " +
                   "resolved elsewhere" };
  }
  if (remainingS <= 0) {
    return { kind: "expired", dwellMs: DWELL_MS.expired,
             text: `expired — no decision within ${Math.round(holdTimeout)}s, ` +
                   "so the request was default-denied" };
  }
  return { kind: "gone", dwellMs: DWELL_MS.gone,
           text: "no longer pending — resolved elsewhere, or its request failed, or " +
                 "the control plane restarted" };
}

// Informational like any resolve-elsewhere, so it dwells as long as one.
function withdrawnDeparture() {
  return { kind: "withdrawn", dwellMs: DWELL_MS.gone,
           text: "no longer pending — withdrawn by the agent" };
}

// The same shape for a resolve the backend refused with a 409 because the ask or hold
// was no longer pending, from the `status` that body carries (a tool ask's row status;
// an egress 409 carries none). Only `withdrawn` has words of its own so far.
//
// The 409 also says `withdrawn` for an ask approved in another tab and withdrawn
// before its call was claimed, which the stream's `withdrawn` list leaves out because
// that card left on the operator's resolve. Accepted: the words are still true, and
// the window is the moment between the two resolves.
export function conflictDeparture(status) {
  if (status === "withdrawn") return withdrawnDeparture();
  return { kind: "gone", dwellMs: DWELL_MS.gone,
           text: "no longer pending — the hold expired or was already resolved" };
}

// What a `+ persist` click is about to write, for the confirm step. The pattern is
// reported VERBATIM next to its scope rather than described, because exact and
// wildcard patterns differ by a single leading dot (egress) or trailing `/*` (repo),
// and that marker is the entire grant.
export function persistPreview(action, option, kind = "egress") {
  const pattern = (option && option.pattern) || "";
  const spec = LADDER_KINDS[kind] || LADDER_KINDS.egress;
  return {
    // Defaults to the SAFER reading if the action is somehow absent: a preview that
    // says "block" where an allow was meant is caught by the operator; the reverse
    // is the mistake this whole step exists to prevent.
    verb: (action || "").startsWith("allow") ? "allow" : "block",
    pattern,
    scope: (option && option.scope) || "",
    // Flagged separately so the UI can shout about it: a wildcard covers targets that
    // have never been requested, and decides them with nobody asked until the rule is
    // revoked or narrowed.
    wild: spec.isWild(pattern),
    // A standing rule already holding this pattern. `conflict` is the case the backend
    // REFUSES: nothing here replaces a rule, so persisting the opposite action would
    // have written nothing while reporting success. `redundant` is harmless — the
    // policy asked for is already in force — but worth saying so the operator is not
    // told a rule was written when none was.
    existing: (option && option.existing) || null,
    conflict: !!(option && option.existing
                 && option.existing !== ((action || "").startsWith("allow")
                                         ? "allow" : "block")),
    redundant: !!(option && option.existing
                  && option.existing === ((action || "").startsWith("allow")
                                          ? "allow" : "block")),
  };
}

// How a card announces that one click decides more than one blocked request.
//
// This exists because grouping changed what the buttons MEAN. Duplicate requests share
// a card (see _group_key in the control plane), so "Allow once" can release four
// blocked requests — and an operator granting egress to four while believing it is one
// is exactly the surprise this system is built to prevent. Empty string for the
// ordinary single-request card, so the badge is ABSENT rather than reading "1 request"
// on every row: a marker that appears on every card is one nobody sees on the card
// where it matters.
// No default for a missing or junk count: NaN > 1 is false, so anything we were not
// told renders nothing, which is the same outcome as being told "1". A `|| 1` fallback
// here looked more careful and was unobservable — the two differ in no case this
// function can return.
export function requestsLabel(n) {
  return Number(n) > 1
    ? `${Number(n)} identical requests — one decision releases all of them`
    : "";
}

// What a screen reader should hear when the pending queue changes.
//
// Announced from a SEPARATE element rather than by making the card list a live
// region, which is the obvious move and would be actively hostile: every card holds
// a countdown that rewrites once a second, so the region would read a timer aloud
// instead of the arrival, continuously, for the life of the hold. `aria-relevant`
// could suppress some of that, but only by relying on how each screen reader
// classifies a text replacement inside an existing node.
//
// ARRIVALS only. A departure is either the operator's own click, or an expiry the
// card already announces in place and keeps on screen long enough to read (DWELL_MS).
//
// The subject is in the message because it IS the decision. "One approval
// pending" says something is waiting; it does not say whether the agent is asking
// for the package registry or for an address nobody recognises, which is the whole
// question the operator is being woken up to answer.
//
// KNOWN LIMIT: identical consecutive text is not re-announced by a live region, so
// two arrivals for the same subject with the same total would speak once. The total
// differs in almost every real case, and the alternative — salting the string to
// force a change — makes the region announce noise on purpose.
// What a card is ABOUT, in words, for anyone reading the queue rather than looking at
// it. Per kind, because the surfaces name their subject differently and the
// announcement is the only place a screen-reader user learns which decision arrived:
// a tool ask or repo hold read out as "an unnamed host" is worse than no announcement,
// since it describes the wrong sort of thing entirely. A push says that it is one, and
// whether it is forced, so it never sounds like a fetch of the same repo.
export function cardSubject(a) {
  if (!a) return "an unnamed host";
  if (a.kind === "tool") {
    const tool = a.tool || "an unnamed tool";
    return a.server ? `${tool} on ${a.server}` : tool;
  }
  if (a.kind === "push") {
    return `${isForced(a) ? "a force push" : "a push"} to ${pushTarget(a)}`;
  }
  const spec = LADDER_KINDS[a.kind] || LADDER_KINDS.egress;
  return spec.subject(a);
}

export function pendingAnnouncement(added, total) {
  if (!added || !added.length) return "";
  if (added.length === 1) {
    const subject = cardSubject(added[0]);
    return total > 1
      ? `Approval needed for ${subject}. ${total} pending.`
      : `Approval needed for ${subject}.`;
  }
  return `${added.length} new approvals needed. ${total} pending.`;
}

// ── desktop notification for an arriving approval ───────────────────────────
//
// The same ARRIVALS the live region announces, one surface further out. The `(n)`
// title prefix and the favicon lamp only reach a tab someone can see; a hold with a
// two-minute fuse on a page nobody watches needs to reach past the window.
//
// One notice per arrival, tagged with the approval id, which buys two things the
// tag-less form does not: the OS replaces rather than stacks on a repeat, and
// `renderPending` can CLOSE the notice when its hold leaves. That second one matters
// here in a way it does not for mail — a notification still asking for a decision
// that already default-denied is worse than no notification at all.
//
// Above NOTIFY_MAX arrivals in a single push that stops being true: a dozen separate
// notices is not information. They collapse into one summary, which carries no id and
// is therefore closed for none of them — the count is the message by then, and the
// page is where the detail is.
export const NOTIFY_MAX = 3;

// The title NAMES THE APP, which a title inside the page never has to. The OS
// attributes the notification to the browser — "Google Chrome" — so "Approval needed"
// arrives from an application that has dozens of pages open and says nothing about
// which one is asking, or that the thing asking is a governance decision at all.
export function approvalNotices(added, total) {
  if (!added || !added.length) return [];
  if (added.length > NOTIFY_MAX) {
    return [{ tag: "", title: `${added.length} Dockade approvals needed`,
              body: added.map(cardSubject).join(", ") }];
  }
  // Only when there is a backlog BEYOND what this notice is about. Two arrivals on an
  // otherwise empty queue saying "· 2 pending" is the notice restating itself.
  const pending = total > added.length ? ` · ${total} pending` : "";
  return added.map(a => ({ tag: a.id || "", title: "Dockade approval needed",
                           body: cardSubject(a) + pending }));
}

// Whether an arrival may raise a notification, in one place because the rule is four
// conditions and three of them are easy to get subtly wrong:
//
//   `granted` only. `default` must not notify — asking needs a user gesture in Firefox
//   and Safari, and the header button is what supplies one.
//
//   `primed` is false until the first push has rendered. A reload delivers every
//   waiting hold as an arrival, and a browser restoring the tab in the background
//   would fire a notification per hold for approvals that arrived while it was shut.
//   Nothing NEW happened; the queue was simply read for the first time.
//
//   Visible AND on the approvals view means the card is already on screen. Visible is
//   not focused — a second monitor counts — but in both cases the operator is looking
//   at the thing the notification would point them to.
export function shouldNotify(permission, primed, visible, view) {
  if (permission !== "granted" || !primed) return false;
  return !(visible && view === "approvals");
}

// The header button, by permission state. Split from the DOM so the states are
// legible in one glance, since three of the four are states nobody hits by accident:
//
//   granted     nothing to offer — it works.
//   default     the only clickable state, and the gesture the API requires.
//   denied      SHOWN, disabled. Script cannot undo a denial; only the browser's own
//               site settings can. Hiding it is how a misclicked "Block" turns into a
//               feature that is silently gone forever with nothing on screen to say so.
//   unavailable no API here. Notification needs a SECURE CONTEXT: compose publishes
//               this UI on 127.0.0.1, which counts as one over plain HTTP, so the
//               ordinary deployment is fine — but front it under another name and the
//               API is either absent or auto-denies. That is precisely the operator
//               who needs telling, hence the title text.
const NOTIFY_BUTTON = {
  granted: { hidden: true, disabled: false, text: "", title: "" },
  default: { hidden: false, disabled: false, text: "notify me",
             title: "Raise a desktop notification when an approval arrives" },
  denied: { hidden: false, disabled: true, text: "notifications blocked",
            title: "This browser is blocking notifications for this site. "
                 + "Only its site settings can undo that." },
  unavailable: { hidden: false, disabled: true, text: "notifications unavailable",
                 title: "Notifications need a secure origin. This page is served over "
                      + "plain HTTP under a name the browser does not treat as one — "
                      + "reach it on localhost instead." },
};

export function notifyButton(state) {
  return NOTIFY_BUTTON[state] || NOTIFY_BUTTON.unavailable;
}

// ── the notices themselves ───────────────────────────────────────────────────
// The one indicator that reaches OUTSIDE the tab. Everything else on the page needs
// it to be looked at; see `approvalNotices` for why this one exists and
// `shouldNotify` for when it fires, and `streamDownNoticeDue` in stream.js for the second
// notice, on the stream being down.
//
// The DOM half of this surface, wired by `mountNotify`, which `start()` calls. The
// button is looked up there rather than at import, so the node tests can still import
// this file with no DOM.
let notifyEl;
// tag (an approval id) -> the live Notification, so a hold that leaves the queue
// takes its notice with it.
const notices = new Map();
let notifyPrimed = false;
// Latched by a constructor that throws: some browsers expose `Notification` but
// allow only the service-worker form, and a page that has no worker cannot get
// there. One failure is enough to know the rest will fail the same way.
let notifyBroken = false;

export function notifyState() {
  if (typeof Notification === "undefined" || !window.isSecureContext
      || notifyBroken) {
    return "unavailable";
  }
  return Notification.permission;
}

export function syncNotifyButton() {
  const b = notifyButton(notifyState());
  notifyEl.hidden = b.hidden;
  notifyEl.disabled = b.disabled;
  notifyEl.textContent = b.text;
  notifyEl.title = b.title;
}

export function mountNotify() {
  notifyEl = document.getElementById("notify");
  notifyEl.addEventListener("click", async () => {
    await Notification.requestPermission();
    syncNotifyButton();
  });
}

// A notice raised, or null, with notifications latched off, if the constructor threw.
export function raiseNotice(n) {
  let note;
  try {
    // Deliberately NOT `requireInteraction`. Pinning the toast on screen until it is
    // dealt with reads like the right call for a hold with a ~120s fuse, but Chrome
    // answers a persistent notification with a Close button of its own — unlabelable
    // from here, and a second way to dismiss next to the one the toast already has.
    // An ordinary notification fades after a few seconds into the OS notification
    // centre, which is where an operator who was away from the desk looks anyway;
    // `closeNotice`, and `heard` in stream.js, take it back out of there once what it
    // says is over.
    note = new Notification(n.title, { body: n.body, tag: n.tag || undefined });
  } catch (e) {
    notifyBroken = true;
    syncNotifyButton();
    return null;
  }
  note.onclick = () => {
    // Bring the console forward AND land on the queue: a notification that raises
    // the window on whatever view was last open has done half its job.
    window.focus();
    location.hash = "approvals";
    note.close();
  };
  return note;
}

export function notifyArrivals(added, total) {
  if (!shouldNotify(notifyState(), notifyPrimed, visible(),
                    approvalsShown() ? "approvals" : null)) return;
  for (const n of approvalNotices(added, total)) {
    const note = raiseNotice(n);
    if (!note) return;
    // Kept until the HOLD departs rather than until the toast does. Dropping the
    // reference on the notification's own `close` event looks tidier and is wrong:
    // a toast that has merely faded into the notification centre is still there to
    // be read, and whether that fires a close event is the browser's business.
    // `close()` on an already-closed notification does nothing, so holding the
    // reference costs nothing and never misses.
    if (n.tag) notices.set(n.tag, note);
  }
}

// A notice is closed by its hold LEAVING the queue, whichever way it went — the
// operator's own click from this page, a resolve from somewhere else, or the
// expiry that default-denied it. All three make the question moot, and only the
// first is one the operator already knows about. This reaches further than the
// screen: a faded toast is still sitting in the OS notification centre, and that
// is exactly where a stale one would be read hours later as a live question.
export function closeNotice(id) {
  const note = notices.get(id);
  if (!note) return;
  notices.delete(id);
  note.close();
}

// What `renderPending` in app.js calls once a push has been rendered (see there).
export function primeNotices() {
  notifyPrimed = true;
}

// Whether the Approvals view is on screen, read from the section `showView` hides
// rather than from a copy of the current view.
const approvalsShown = () => !document.getElementById("view-approvals").hidden;

// app.js's `visible`, which gates the polls, written again: an unknown visibility
// state reads as visible here as there.
const visible = () => document.visibilityState !== "hidden";
