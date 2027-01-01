// SPDX-License-Identifier: Apache-2.0
/* The pending queue's decisions: which cards a payload yields, what changed between
 * two pushes, when a departed card may be swept, how a hold's countdown reads, what a
 * persist or pin click is about to write, and how an arrival is announced. Everything here
 * decides whether a hold reaches a human and what they are told. Below them, the
 * desktop notifications themselves, which `mountNotify` wires when `start()` calls it,
 * and then the cards, which `mountHolds` wires the same way.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */
import { refreshAudit, resultFacts } from "./audit.js";
import { refreshRules } from "./egress-rules.js";
import { escapeNonAscii, isHidden } from "./escape.js";
import { refreshRepoLeases, refreshRepoRules } from "./git.js";
import { renderGrants } from "./grants.js";
import { leaseLabel, refreshLeases } from "./leases.js";
import { pinText, refreshToolPins, serverCredentialState } from "./mcp.js";
import { payloadDisclosure, payloadHazards, payloadTokens, renderPayload,
         resultDisclosure, resultLayout, urlDisclosure }
  from "./payload.js";
import { streamUp, updateIndicators } from "./stream.js";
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
// a ladder: an answer covers one push, so there is no lease, pattern or persist.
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
    grants: "The answer covers this push only and writes no rule.",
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
// The card enters this on the allow (`enterGranted`): its own deadline is the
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
    // The status, then the gateway's reason (third-party text, which the card sets as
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
// The DOM half of the notices, wired by `mountNotify`, which `start()` calls. The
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
// `renderPending` calls it on the push that drops the hold, and `sweep` for a card
// removed before that push came, which the push then cannot report as gone.
export function closeNotice(id) {
  const note = notices.get(id);
  if (!note) return;
  notices.delete(id);
  note.close();
}

// What `renderPending` calls once a push has been rendered (see there).
export function primeNotices() {
  notifyPrimed = true;
}

// Whether the Approvals view is on screen, read from the section `showView` hides
// rather than from a copy of the current view.
const approvalsShown = () => !document.getElementById("view-approvals").hidden;

// app.js's `visible`, which gates the polls, written again: an unknown visibility
// state reads as visible here as there.
const visible = () => document.visibilityState !== "hidden";

// ── the cards ────────────────────────────────────────────────────────────────
// The DOM half of the queue, wired by `mountHolds`, which `start()` calls: one card per
// hold, from its arrival through its confirm panel and its resolve until it is swept.
let pendingEl, emptyEl, pendingLive;
// Approvals waiting on a human: what the badge, the title and the lamp in stream.js
// report. `renderPending` alone writes it.
export let pendingCount = 0;
// Seconds a hold waits before it default-denies, from GET /api/config. Stays null
// until the backend says, and the page works without it — one fewer thing that can
// stop an approval from reaching a human.
let holdTimeout = null;
// Seconds a lease lasts, also from GET /api/config, and null until it answers. Used
// for the BUTTON LABEL only — never to compute a deadline, which every lease carries
// as an absolute instant of its own. That split is deliberate: a wrong label is
// cosmetic, while a locally-computed expiry could show a grant ending at a time it
// does not, and the second failure is the one that matters.
let leaseSeconds = null;
// Seconds a timed pin lasts, from the same GET, for the pin panel's timed button
// label and nothing else, for the same reason.
let pinLeaseSeconds = null;
// Seconds an approved tool card waits for its call's outcome, from the same GET.
// Until it answers, an allow reads as it always did and goes after a resolve's
// dwell, since a card with no deadline could wait for ever.
let toolOutcomeWait = null;
// How each tool ask allowed lately stands, by approval id, from the last push's
// `granted` (holds._list_granted). Kept between pushes, because the stream sends a
// payload only when it changes.
let granted = new Map();
// id -> entry (see buildCard for the shape)
//   state: pending → resolving → resolved
//          pending → confirming → resolving → resolved   (the *_persist actions)
//          any of the above → stale
const cards = new Map();

// The resolve ladder, in increasing order of how far the click reaches. `allow_lease`
// carries a `null` label because its wording depends on the configured duration —
// `leaseLabel` derives it, and `relabelLeaseButtons` fills it in again when
// /api/config answers after a card was already drawn. The per-kind ladders live in
// `LADDER_KINDS` above (a repo card omits `allow_once`).

// Built with createElement/textContent rather than an HTML string: the host, repo,
// url and client on an approval are AGENT-CONTROLLED, and a text node needs no
// escaping to be safe, so the question of whether esc() covers every context
// does not arise for this list at all. The persist patterns are derived from that
// same host or repo by the backend, so they get the same treatment.
//: A tool ask's answers. Deliberately not LADDER_KINDS above: the backend keeps
//: per-surface action sets and refuses the egress vocabulary here, so a shared list
//: would render buttons that 400. `allow_pinned` is the one that writes standing
//: policy, so it opens a confirm panel, whose buttons send it or its timed twin
//: `allow_pinned_lease`. "Allow this tool forever" is not here: it is promoting the
//: rule in the Tools tab, not a rung anyone should reach by clicking twice.
const TOOL_CARD_ACTIONS = [["allow", "Allow", "allow"],
                           ["allow_pinned", "Allow + pin…", "allow"],
                           ["deny", "Deny", "deny"]];

// The parts every card has: the countdown, the button row and the message that reports
// what became of the card. The countdown stays hidden until there is a deadline to
// show, which an egress, repo or push card has only once /api/config has told us the
// window: the page does not invent one it cannot know.
function buildControls() {
  const cd = document.createElement("div");
  cd.className = "countdown";
  cd.hidden = true;
  const cdText = document.createElement("span");
  cdText.className = "cdtext";
  const bar = document.createElement("span");
  bar.className = "bar";
  const fill = document.createElement("i");
  bar.append(fill);
  cd.append(cdText, bar);

  const actions = document.createElement("div");
  actions.className = "actions";

  const msg = document.createElement("div");
  msg.className = "cardmsg";
  msg.hidden = true;
  return { cd, cdText, fill, actions, msg };
}

// A tool ask, which shares the card's shell and almost none of its body. A pin
// panel where an egress card has its persist panel, no duplicate badge (nothing
// joins a card by waiting on it), and a payload where an egress card has a URL.
//
// Built with createElement/textContent throughout, and here that matters more than
// it does for a host: the arguments are AGENT-AUTHORED and may contain anything a
// model can emit. A text node needs no escaping to be safe, so the question of
// whether an escaper covers every context does not arise.
function buildToolCard(a) {
  const el = document.createElement("div");
  el.className = "card tool";
  el.dataset.id = a.id;

  const title = document.createElement("div");
  title.className = "host";
  title.textContent = a.tool || "(unnamed tool)";

  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = [a.server ? `on ${a.server}` : null,
                      `asked ${fmtTime(a.ts)}`,
                      a.client ? `from ${a.client}` : null,
                      // The prefix the sandbox printed at boot, which is all of its
                      // id the backend serves (policy.SANDBOX_PREFIX).
                      a.sandbox_prefix ? `sandbox ${a.sandbox_prefix}` : null]
    .filter(Boolean).join(" · ");

  // The payload, verbatim, one click away at worst. This is the thing being
  // approved: the tool name says what KIND of act it is and only the arguments say
  // what it does to which repository.
  // Measured, checked and escaped on the payload as sent, and indented only for
  // display when `disclosure.indented` holds: the newlines indenting adds are
  // control characters to payloadHazards. Past RESULT_DEPTH_MAX levels no tokens
  // are built, and the pre gets the text as sent (neither indented nor with `↵`
  // breaks, and uncoloured).
  const disclosure = payloadDisclosure(a.args_json);
  const hazards = payloadHazards(a.args_json);
  const details = document.createElement("details");
  details.className = "payload";
  details.open = true;
  // A DANGEROUS payload is shown escaped first; a merely non-ASCII one gets the note
  // and nothing else (see payloadHazards for why the two differ).
  const danger = hazards.level === "danger";
  const summary = document.createElement("summary");
  summary.textContent = disclosure.summary;
  const pre = document.createElement("pre");
  let show;
  if (disclosure.indented) {
    const raw = payloadTokens(a.args_json, { breaks: true });
    const escaped = payloadTokens(hazards.escaped);
    show = on => renderPayload(pre, on ? escaped : raw);
  } else {
    show = on => { pre.textContent = on ? hazards.escaped : a.args_json; };
  }
  show(danger);
  details.append(summary);
  if (hazards.level !== "none") {
    details.append(hazardRow(hazards, show));
  }
  details.append(pre);

  // The result, when the call ran before the card: what Allow releases.
  const held = buildHeldResult(a.result);

  const cred = document.createElement("div");
  cred.className = "dup";
  cred.hidden = true;

  const controls = buildControls();
  const { cd, actions, msg } = controls;
  const entry = {
    el, ...controls, cred,
    kind: "tool",
    server: a.server || "",
    // Whether the call ran before this card, so the words after a click say what
    // becomes of its held result rather than of a call still to run.
    ranFirst: Boolean(a.result),
    state: "pending", staleAt: null, dwell: 0,
    ts: a.ts,
    deadline: Number(a.deadline),
    // The card's own window, so `countdownState` gets a total to take a fraction of
    // without the page knowing what the backend's tool timeout is set to.
    window: Number(a.deadline) - Number(a.ts),
  };
  updateToolCredential(entry, Date.now());

  // No `pin_options` means a backend that predates pins, and nothing is offered.
  const pinOptions = a.pin_options || { fields: [], unpinnable: [],
                                        refused: "this control plane offers no pins" };
  for (const [action, label, kind] of TOOL_CARD_ACTIONS) {
    const b = document.createElement("button");
    b.className = kind;
    b.textContent = label;
    if (action === "allow_pinned" && pinOptions.refused) {
      // Said before the click, as an unclassified egress card says it cannot persist.
      b.disabled = true;
      b.title = `Nothing to pin: ${pinOptions.refused}.`;
      actions.append(b);
      continue;
    }
    b.addEventListener("click", () => action === "allow_pinned"
      ? askPin(a) : resolve(a, action));
    actions.append(b);
  }

  buildPinConfirm(entry, a, pinOptions);
  el.append(title, meta, details, held, cd, cred, actions, entry.confirm, msg);
  return entry;
}

// The note and toggles above a payload or a held result: when `hazards` has
// something to report, its note and `escaped` box (checked FIRST at `danger` — see
// payloadHazards); for a JSON result (`json`), a neutral `.resultbar` row carrying
// the layout note and `raw` box beside any hazard note and `escaped` box.
function hazardRow(hazards, show, json = null) {
  const danger = hazards.level === "danger";
  const row = document.createElement("div");
  row.className = json ? "resultbar" : (danger ? "hazard" : "hazard quiet");
  const check = (label, checked, onChange) => {
    const toggle = document.createElement("label");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = checked;
    box.addEventListener("change", () => onChange(box.checked));
    toggle.append(box, document.createTextNode(` ${label}`));
    return toggle;
  };
  if (hazards.level !== "none") {
    const note = document.createElement("span");
    if (json) note.className = danger ? "hazard" : "hazard quiet";
    note.textContent = hazards.note;
    row.append(note);
  }
  if (json) row.append(json.note);
  if (hazards.level !== "none") row.append(check("escaped", danger, show));
  if (json) row.append(check("raw", false, json.onRaw));
  return row;
}

// The result of a call run before its card (run then ask), or an empty hidden
// element on a card whose call did not run first. A third party's text, which may
// address the operator: set as text and never as markup, escaped first where a
// hidden character could reorder it, indented by whitespace alone when JSON, and
// labelled as the server's reply. It adds information, not trust
// (control-plane-ui/DESIGN.md, "Presenting a payload for approval").
function buildHeldResult(result) {
  const box = document.createElement("details");
  box.className = "payload result";
  box.open = true;
  if (!result) {
    box.hidden = true;
    return box;
  }
  const view = typeof result.view === "string" ? result.view : "";
  const words = resultDisclosure(result);
  const layout = resultLayout(view, Boolean(result.cut));
  const hazards = payloadHazards(view, { result: true, json: Boolean(layout) });
  const summary = document.createElement("summary");
  summary.textContent = words.summary;
  const note = document.createElement("div");
  note.className = "resultnote";
  note.textContent = words.note;
  const pre = document.createElement("pre");
  box.append(summary, note);
  if (!layout) {
    const show = on => { pre.textContent = on ? hazards.escaped : view; };
    show(hazards.level === "danger");
    if (hazards.level !== "none") box.append(hazardRow(hazards, show));
    box.append(pre);
    return box;
  }
  const indented = payloadTokens(layout.stripped, { breaks: true });
  const escapedIndented = payloadTokens(escapeNonAscii(layout.stripped));
  const layoutNote = document.createElement("span");
  const layoutText = rawOn => layout.kind === "cut"
    ? (rawOn
        ? "JSON that stops before its end, shown raw"
        : "JSON that stops before its end, indented up to where it stops")
    : (rawOn ? "JSON, shown raw" : "JSON, shown indented");
  let escapedOn = hazards.level === "danger";
  let rawOn = false;
  const render = () => {
    layoutNote.textContent = layoutText(rawOn);
    if (rawOn) pre.textContent = escapedOn ? hazards.escaped : view;
    else renderPayload(pre, escapedOn ? escapedIndented : indented);
  };
  render();
  box.append(hazardRow(
    hazards,
    on => { escapedOn = on; render(); },
    { note: layoutNote, onRaw: on => { rawOn = on; render(); } },
  ));
  box.append(pre);
  return box;
}

// ── the confirm step for "Allow + pin" ────────────────────────────────────
// The persist panel's shape, for the persist panel's reason: this click writes
// standing policy. Below the action row, which is disabled while it is open, and
// nothing is ticked to begin with — there is no "narrowest" default, because pinning
// every field answers only this call and pinning none is not a pin.
function buildPinConfirm(entry, a, options) {
  const box = document.createElement("div");
  box.className = "confirm";
  box.hidden = true;

  const what = document.createElement("div");
  what.className = "cwhat";

  const choices = document.createElement("div");
  choices.className = "cpins";
  const boxes = [];
  for (const f of options.fields) {
    const label = document.createElement("label");
    const tick = document.createElement("input");
    tick.type = "checkbox";
    tick.value = f.field;
    tick.addEventListener("change", () => renderPinPreview(entry, a));
    const code = document.createElement("code");
    // The value as the backend will store it, every non-ASCII character spelled out.
    code.textContent = pinText(f.value).text;
    label.append(tick, document.createTextNode(` ${f.field} = `), code);
    choices.append(label);
    boxes.push(tick);
  }
  for (const u of options.unpinnable) {
    const line = document.createElement("div");
    line.className = "note";
    line.textContent = `${u.field} — not pinnable: ${u.why}`;
    choices.append(line);
  }

  // Two confirms, the shorter grant first, as the egress card orders its lease
  // before its persist.
  const cactions = document.createElement("div");
  cactions.className = "cactions";
  const goTimed = document.createElement("button");
  goTimed.className = "confirmgo allow";
  const go = document.createElement("button");
  go.className = "confirmgo allow";
  const cancel = document.createElement("button");
  cancel.textContent = "Cancel";
  cancel.addEventListener("click", () => cancelConfirm(entry));
  // Each button checks its own half of the preview: the two touch different rows,
  // so one can be refused while the other is not.
  goTimed.addEventListener("click", () => {
    const p = pinPreview(options, entry.pinned(), a.tool, a.server, pinLeaseSeconds,
                         a.sandbox_prefix);
    if (p.timedOk) resolve(a, "allow_pinned_lease", null, p.fields);
  });
  go.addEventListener("click", () => {
    const p = pinPreview(options, entry.pinned(), a.tool, a.server, pinLeaseSeconds,
                         a.sandbox_prefix);
    if (p.permanentOk) resolve(a, "allow_pinned", null, p.fields);
  });
  cactions.append(goTimed, go, cancel);

  box.addEventListener("keydown", e => {
    if (e.key === "Escape") { e.preventDefault(); cancelConfirm(entry); }
  });

  box.append(what, choices, cactions);
  Object.assign(entry, {
    confirm: box, cwhat: what, confirmBtn: go, timedBtn: goTimed, pinBoxes: boxes,
    pinOptions: options,
    pinned: () => boxes.filter(t => t.checked).map(t => t.value),
  });
}

function renderPinPreview(entry, a) {
  const p = pinPreview(entry.pinOptions, entry.pinned(), a.tool, a.server,
                       pinLeaseSeconds, a.sandbox_prefix);
  entry.cwhat.textContent = p.text;
  entry.confirmBtn.disabled = !p.permanentOk;
  entry.timedBtn.disabled = !p.timedOk;
  entry.confirmBtn.textContent = p.label;
  entry.timedBtn.textContent = p.timedLabel;
}

function askPin(a) {
  const entry = cards.get(a.id);
  // No boxes means nothing to pin, which the button is disabled for.
  if (!entry || entry.state !== "pending" || !entry.pinBoxes.length) return;
  entry.state = "confirming";
  entry.el.classList.add("confirming");
  disableActions(entry, true);
  renderPinPreview(entry, a);
  entry.confirm.hidden = false;
  // The first box, not Confirm: Confirm starts disabled, and focusing a disabled
  // button would drop focus out of the panel that Escape is bound on.
  entry.pinBoxes[0].focus();
}

// A held git push: what `pushWords` says of it, and two buttons that answer this push
// alone. No confirm panel, since one click leaves no question open, so the caution on
// a forced push sits right above the buttons.
function buildPushCard(a) {
  const words = pushWords(a);
  const el = document.createElement("div");
  el.className = "card push";
  el.dataset.id = a.id;
  const line = (className, text) => {
    const div = document.createElement("div");
    div.className = className;
    div.textContent = text;
    return div;
  };

  const caution = line("dup", words.caution);
  caution.hidden = !words.caution;

  const controls = buildControls();
  const { cd, actions, msg } = controls;
  for (const [action, label, tone] of PUSH_ACTIONS) {
    const b = document.createElement("button");
    b.className = tone;
    b.dataset.action = action;
    b.textContent = label;
    b.addEventListener("click", () => resolve(a, action));
    actions.append(b);
  }

  el.append(
    line("host", words.title),
    line("meta", `requested ${fmtTime(a.ts)} · from ${a.client || "an unknown client"}`
                 + (a.client_class ? ` (${a.client_class})` : "")),
    line("pushhow", words.how),
    line("pushshas", words.shas),
    buildPushList(words.commits, words.subjects),
    buildPushList(words.diffstat, words.paths),
    line("pushnote", words.report),
    line("pushnote", words.grants),
    cd, caution, actions, msg);
  return { el, ...controls, kind: "push", state: "pending", staleAt: null, dwell: 0,
           ts: a.ts };
}

// One of a push card's lists under its count, numbered, so a long entry that wraps
// does not read as two.
function buildPushList(heading, { lines, note }) {
  const box = document.createElement("details");
  box.className = "payload pushlist";
  box.open = true;
  const summary = document.createElement("summary");
  summary.textContent = heading;
  const list = document.createElement("ol");
  list.hidden = !lines.length;
  for (const text of lines) {
    const item = document.createElement("li");
    item.textContent = text;
    list.append(item);
  }
  const rest = document.createElement("div");
  rest.className = "resultnote";
  rest.textContent = note;
  rest.hidden = !note;
  box.append(summary, list, rest);
  return box;
}

// One builder per card kind.
const CARD_BUILDERS = {
  tool: buildToolCard,
  egress: buildLadderCard,
  repo: buildLadderCard,
  push: buildPushCard,
};

function buildCard(a) {
  const entry = (CARD_BUILDERS[a.kind] || buildLadderCard)(a);
  // The buttons the builder left enabled: the only ones `disableActions` switches, so
  // one withheld for good stays off when a cancel or a failed click gives the rest back.
  entry.offered = [...entry.actions.querySelectorAll("button")].filter(b => !b.disabled);
  return entry;
}

function buildLadderCard(a) {
  const kind = a.kind in LADDER_KINDS ? a.kind : "egress";
  const spec = LADDER_KINDS[kind];
  const el = document.createElement("div");
  el.className = kind === "egress" ? "card" : `card ${kind}`;
  el.dataset.id = a.id;

  const title = document.createElement("div");
  title.className = "host";
  title.textContent = kind === "repo"
    ? (a.repo || "(unnamed repo)")
    : a.host + (a.port ? ":" + a.port : "");

  const meta = document.createElement("div");
  meta.className = "meta";
  // The client class rides WITH the address rather than replacing it: the address
  // is what was observed and the class is what a persisted rule would be scoped to,
  // and an operator deciding a card needs both — "from 172.28.0.11 (mcp)" answers
  // both "who asked" and "who would this grant cover".
  const who = a.client
    ? `from ${a.client}` + (a.client_class ? ` (${a.client_class})` : "")
    : (kind === "repo" && a.client_class ? `class ${a.client_class}` : null);
  const url = urlDisclosure(a.url);
  meta.textContent = (kind === "repo"
    ? [`requested ${fmtTime(a.ts)}`, who,
       "no rule or live lease decides this repo for this class"]
    : [a.proto || null, `requested ${fmtTime(a.ts)}`, who, url.shown])
    .filter(Boolean).join(" · ");

  // Immediately above the buttons, not up with the host line: it qualifies what the
  // click does, so it belongs where the eye already is at the moment of clicking.
  const dup = document.createElement("div");
  dup.className = "dup";
  dup.hidden = true;

  const controls = buildControls();
  const { cd, actions, msg } = controls;
  const entry = {
    el, ...controls, dup,
    kind,
    state: "pending", staleAt: null, dwell: 0,
    ts: a.ts,
    // What a persist may write, as the BACKEND will accept it. A backend that has
    // not been restarted into this change sends no options; fall back to the exact
    // host or repo, which is also what resolve() defaults to when no pattern is sent.
    // An EMPTY list means no pattern of a malformed host can be a rule: the same
    // fallback, which resolve() then refuses.
    options: (a.persist_options && a.persist_options.length)
      ? a.persist_options
      : [spec.fallbackOption(a)],
    action: null,            // which *_persist action the confirm panel is for
  };

  // Whether a standing rule can be written for this request at all. A rule is
  // scoped to a client class, and a client the backend could not place has none —
  // `resolve` refuses the persist with a 400. Offering the button anyway would put
  // the operator through the confirm panel to reach a refusal, so it is disabled
  // here with the reason on it, the same "say it before the click" the conflict
  // preview does. `!== false` so a backend that predates the field behaves exactly
  // as it did: absent means allowed.
  //
  // One persist still leads to a refusal: a malformed host's, whose `persist_options`
  // is empty. Disabling it would take telling an empty list from an absent one (the
  // `options` fallback above merges them) and a tooltip of its own, since the one
  // below is about an unclassified client; no payload field is missing. Left, because
  // no exact rule can name such a host, a real IPv6 address with a scope id among
  // them (`policy._rule_error` refuses it), and nothing is written.
  const persistable = a.persistable !== false;
  // Whether a LEASE can be granted for this request, which fails in exactly the same
  // case and for the same reason (`holds._classified`): a grant outliving the request
  // is scoped to a client class, and an unplaceable client has none. Read from its own
  // field rather than reusing `persistable`, so the page is not quietly relying on the
  // two preconditions staying identical. `!== false` so a backend that predates the
  // field behaves as it did: absent means allowed.
  const leasable = a.leasable !== false;
  for (const [action, label, tone] of spec.actions) {
    const b = document.createElement("button");
    b.className = tone;
    // On the button so `relabelLeaseButtons` can find it later. Every action carries
    // one rather than only the lease, because a marker present on one button and
    // absent on its neighbours is the kind of asymmetry a future reader has to test
    // for to trust.
    b.dataset.action = action;
    b.textContent = label === null ? leaseLabel(leaseSeconds) : label;
    const grants = action.endsWith("persist") || action.endsWith("lease");
    if (grants && !(action.endsWith("lease") ? leasable : persistable)) {
      b.disabled = true;
      b.title = `No ${action.endsWith("lease") ? "lease" : "standing rule"} can be `
              + `written for an unclassified client — ${spec.unclassifiedHint}, `
              + "or map its network in CONTROL_CLIENT_CLASSES. Deny "
              + "requests from infra rather than mapping its network; a sandbox "
              + "outside sandbox-net's pool means that network kept its old IPAM.";
      actions.append(b);
      continue;
    }
    // The two `*_persist` actions write standing policy, so they open the confirm
    // panel; the `*_once` actions decide this request or fetch only and stay a
    // single click.
    //
    // `allow_lease` is a single click too, and that is a judgement rather than an
    // oversight. The confirm panel exists to name the PATTERN a persist would write,
    // because that choice is a question one click cannot answer, and the rule it
    // writes decides every later match with nobody asked; a lease chooses nothing,
    // expires on its own, and can be revoked from the table below — so a second
    // click would be friction with no question behind it.
    b.addEventListener("click", () => action.endsWith("persist")
      ? askPersist(a, action)
      : resolve(a, action));
    actions.append(b);
  }

  buildConfirm(entry, a);
  setRequests(entry, a.requests);
  el.append(title, meta, cd, dup, actions, entry.confirm, msg);
  if (url.summary) meta.after(buildWholeUrl(a.url, url.summary));
  return entry;
}

// The whole of a URL the meta line cuts. Closed, unlike a tool card's payload:
// control-plane-ui/DESIGN.md, "Presenting a payload for approval".
function buildWholeUrl(url, words) {
  const details = document.createElement("details");
  details.className = "payload";
  const summary = document.createElement("summary");
  summary.textContent = words;
  const pre = document.createElement("pre");
  pre.textContent = url;
  details.append(summary, pre);
  return details;
}

// The lease button's wording depends on a number that arrives after the first cards
// do, so it is written twice: once at build time (with whatever is known then) and
// again here when /api/config answers. Cheaper and less surprising than deferring the
// whole card — the button is live and correct from the first paint either way, and
// only its wording sharpens.
//
// Skips a card that is no longer pending: a resolved or stale card's buttons are
// disabled and its message reports what already happened, so relabelling one would
// rewrite a record of a click that has been made.
function relabelLeaseButtons() {
  const text = leaseLabel(leaseSeconds);
  for (const entry of cards.values()) {
    if (entry.state !== "pending" && entry.state !== "confirming") continue;
    const b = entry.actions.querySelector('button[data-action="allow_lease"]');
    if (b) b.textContent = text;
  }
}

function setRequests(entry, n) {
  const text = requestsLabel(n);
  entry.dup.textContent = text;
  entry.dup.hidden = !text;
}

// ── the confirm step for a `+ persist` ────────────────────────────────────
// Justified by the QUESTION it asks and by what the answer goes on deciding. A
// persist has to choose which pattern to write — the exact host or a wider
// candidate, a wildcard among them — and one click cannot ask that. The rule it
// writes is standing policy: it outlives the session and decides every later
// request it matches with no hold, so nobody is asked again and those requests
// show only in the audit afterwards. Undoing it is possible (the Policy view's
// revoke and edit) but is a separate trip to another view, after the fact, and does
// not undo what the rule already decided. So the click that writes policy is two
// clicks, and the second one names the pattern and lets the operator narrow or
// widen it.
//
// Laid out BELOW the action row, which stays exactly where it was. That is
// deliberate, and the same concern that drove keyed rendering: if the confirm button
// appeared where the pointer already is, a double-click on "Allow + persist rule"
// would sail straight through the confirmation it had just opened.
function buildConfirm(entry, a) {
  const box = document.createElement("div");
  box.className = "confirm";
  box.hidden = true;

  const what = document.createElement("div");
  what.className = "cwhat";

  const label = document.createElement("label");
  label.className = "cscope";
  label.append(document.createTextNode("rule "));
  const select = document.createElement("select");
  for (const opt of entry.options) {
    const o = document.createElement("option");
    o.value = opt.pattern;
    o.textContent = `${opt.pattern} — ${opt.scope}`;
    select.append(o);
  }
  select.addEventListener("change", () => renderPreview(entry));
  label.append(select);

  const warn = document.createElement("div");
  warn.className = "cwarn";
  warn.hidden = true;

  const cactions = document.createElement("div");
  cactions.className = "cactions";
  const go = document.createElement("button");
  go.className = "confirmgo";
  const cancel = document.createElement("button");
  cancel.textContent = "Cancel";
  cancel.addEventListener("click", () => cancelConfirm(entry));
  go.addEventListener("click", () => resolve(a, entry.action, select.value));
  // `askPersist` moves focus here while the Enter that opened the panel may still be
  // down, and its auto-repeat would click Confirm: a rule written with no second
  // decision. Only Enter clicks on keydown; Space does on release.
  go.addEventListener("keydown", e => {
    if (e.repeat && e.key === "Enter") e.preventDefault();
  });
  cactions.append(go, cancel);

  // Escape backs out, as a dialog-shaped thing should.
  box.addEventListener("keydown", e => {
    if (e.key === "Escape") { e.preventDefault(); cancelConfirm(entry); }
  });

  box.append(what, label, warn, cactions);
  Object.assign(entry, { confirm: box, cwhat: what, cwarn: warn,
                         select, confirmBtn: go });
}

function renderPreview(entry) {
  const opt = entry.options.find(o => o.pattern === entry.select.value)
    || entry.options[0];
  const spec = LADDER_KINDS[entry.kind] || LADDER_KINDS.egress;
  const p = persistPreview(entry.action, opt, entry.kind);
  // Rebuilt as nodes so the pattern (derived from an agent-chosen host or repo) is
  // text, never markup — same reason as the card body above.
  entry.cwhat.replaceChildren();
  entry.cwhat.append(document.createTextNode(`Writes a standing rule to ${p.verb} `));
  const code = document.createElement("code");
  code.textContent = p.pattern;
  entry.cwhat.append(code, document.createTextNode(` — ${p.scope}.`));
  // A conflict outranks the wildcard warning: the wildcard caution is about a rule
  // that would be too broad, while a conflict means the click cannot write a rule at
  // all. Saying the second is more urgent than saying the first.
  const warn = p.conflict
    ? `⚠ ${p.pattern} is already a standing ${p.existing.toUpperCase()} rule, and ` +
      "nothing here replaces one. This will be refused — decide the request with " +
      "a one-off action, or pick a different pattern."
    : p.redundant
      ? `Already a standing ${p.existing.toUpperCase()} rule — confirming decides ` +
        "this request and leaves policy unchanged."
      : p.wild
        ? spec.wildWarn(p.pattern)
        : "";
  entry.cwarn.hidden = !warn;
  entry.cwarn.textContent = warn;
  entry.cwarn.className = "cwarn" + (p.conflict ? " bad" : "");
  // Disabled rather than merely warned about, because the backend will refuse it:
  // letting the click through would spend a round trip to arrive at the same place.
  // The panel still opens, so the operator can read WHY and pick another pattern.
  entry.confirmBtn.disabled = p.conflict;
  entry.confirmBtn.textContent = p.conflict
    ? `Cannot ${p.verb} ${p.pattern} — already a ${p.existing} rule`
    : `Confirm — ${p.verb} ${p.pattern} from now on`;
  entry.confirmBtn.className = "confirmgo " + (p.verb === "allow" ? "allow" : "deny");
}

function askPersist(a, action) {
  const entry = cards.get(a.id);
  if (!entry || entry.state !== "pending") return;
  entry.state = "confirming";
  entry.action = action;
  entry.el.classList.add("confirming");
  // The action row is disabled while the panel is open, so the only live buttons are
  // Confirm and Cancel — a stray second click cannot fire a different action.
  disableActions(entry, true);
  // Narrowest first from the backend, so the default selection is the safest one on
  // offer: a wildcard when a malformed host's exact pattern was left out. Set on every
  // opening, so a pattern picked before a cancel or a failed persist is not still
  // chosen under the focused Confirm.
  entry.select.selectedIndex = 0;
  renderPreview(entry);
  entry.confirm.hidden = false;
  // Focus lands on the pattern select when Confirm is disabled by a conflict —
  // focusing a disabled button drops focus to the body, which would strand a
  // keyboard operator outside the panel that just opened, with Escape (bound on the
  // panel) no longer reaching anything.
  (entry.confirmBtn.disabled ? entry.select : entry.confirmBtn).focus();
}

function cancelConfirm(entry) {
  if (entry.state !== "confirming") return;
  entry.state = "pending";
  entry.action = null;
  entry.confirm.hidden = true;
  entry.el.classList.remove("confirming");
  disableActions(entry, false);
}

function setMessage(entry, text, kind) {
  entry.msg.hidden = false;
  entry.msg.textContent = text;
  entry.msg.className = "cardmsg" + (kind ? " " + kind : "");
}

function disableActions(entry, off) {
  entry.offered.forEach(b => { b.disabled = off; });
}

// Takes the whole `{text, dwellMs}` from `departure()` rather than the two
// separately, so the message and how long it stays readable cannot be passed apart —
// omitting the dwell would silently give an expiry the 5s treatment and undo the fix
// above, with nothing failing. The 409 caller below takes it from
// `conflictDeparture()` for the same reason.
function markStale(entry, d) {
  entry.state = "stale";
  entry.staleAt = Date.now();
  entry.dwell = d.dwellMs;
  entry.el.classList.remove("busy", "confirming");
  entry.el.classList.add("stale");
  // A card nobody can act on any more shows neither a deadline nor a half-finished
  // confirmation — the message below replaces both.
  if (entry.confirm) entry.confirm.hidden = true;
  entry.cd.hidden = true;
  if (entry.cred) entry.cred.hidden = true;
  disableActions(entry, true);
  setMessage(entry, d.text, "bad");
}

// An allowed tool card follows its call (`grantedStep` above) until a final
// state or its deadline, `toolOutcomeWait` from now. Entered from the resolve's
// allow answer, or from a push that names a card still resolving here; `pin` is the
// answer's, when there is one. No buttons and no countdown: nothing is left to
// decide, and the deadline is the page's, not the ask's.
function enterGranted(entry, id, pin) {
  entry.state = "granted";
  entry.id = id;
  entry.grantDeadline = Date.now() + toolOutcomeWait * 1000;
  entry.pin = pin || null;
  entry.grant = null;
  entry.el.classList.remove("busy", "confirming");
  entry.el.classList.add("done-allow");
  entry.confirm.hidden = true;
  entry.cd.hidden = true;
  if (entry.cred) entry.cred.hidden = true;
  entry.actions.hidden = true;
  applyGranted(entry, Date.now());
}

function applyGranted(entry, now) {
  const was = entry.grant;
  const g = grantedStep(was, granted.get(entry.id),
                        (entry.grantDeadline - now) / 1000, streamUp,
                        { id: entry.id, pin: entry.pin, ranFirst: entry.ranFirst });
  entry.grant = g;
  setMessage(entry, g.text, g.tone);
  // The sweep's clock starts once the card may go, and again on reaching a final
  // state, so its result is on screen for that state's whole dwell.
  if (g.dwellMs !== null
      && (entry.staleAt === null || (g.final && !(was && was.final)))) {
    entry.staleAt = now;
    entry.dwell = g.dwellMs;
  }
}

// `pattern` is sent only for the `*_persist` actions, and `pins` only for the two
// pinning actions, and each is only ever what the backend itself offered on this
// approval (it re-derives and re-validates the set, so the choice is bounded there
// too, not merely here).
async function resolve(a, action, pattern, pins) {
  const entry = cards.get(a.id);
  if (!entry || (entry.state !== "pending" && entry.state !== "confirming")) return;
  entry.state = "resolving";
  if (entry.confirm) entry.confirm.hidden = true;
  if (entry.cred) entry.cred.hidden = true;
  entry.el.classList.remove("confirming");
  entry.el.classList.add("busy");
  disableActions(entry, true);
  setMessage(entry, "resolving…");
  try {
    const r = await fetch(`/approvals/${encodeURIComponent(a.id)}/resolve`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, ...(pattern ? { pattern } : {}),
                             ...(pins ? { pins } : {}) }),
    });
    const d = await r.json().catch(() => ({}));
    // A push entered the card into `granted` while this was in flight: the allow
    // landed, and all this answer can add is what it pinned, which only an allow's
    // answer carries. A failure adds nothing, since the stream has already said the
    // ask was allowed.
    if (entry.state === "granted") {
      if (d.pin) {
        entry.pin = d.pin;
        applyGranted(entry, Date.now());
        refreshToolPins();
      }
      return;
    }
    if (r.ok) {
      // Report the outcome HERE instead of waiting for the stream to drop the
      // card. The card disappearing on the next SSE tick used to be the ONLY
      // feedback, so with the feed down — precisely the state the reconnect logic
      // below exists for — a successful approval was indistinguishable from a
      // hung click.
      entry.state = "resolved";
      entry.staleAt = Date.now();
      // Long enough to read the outcome after moving the mouse off the list, which is
      // the natural thing to do right after clicking — before this, the card could go
      // in about a second and take the confirmation with it.
      entry.dwell = DWELL_MS.resolved;
      entry.el.classList.remove("busy");
      entry.cd.hidden = true;
      entry.el.classList.add(d.outcome === "allow" ? "done-allow" : "done-deny");
      if (entry.kind === "tool") {
        // Its own sentence, because the egress one below reports what was PERSISTED
        // and a tool ask persists nothing — the fields it reads are all absent here,
        // so it would settle on "this request only", which is both wrong and
        // reassuring about the wrong thing. An allow then waits on screen for its
        // call to end, when the page knows how long to wait.
        if (d.outcome === "allow" && toolOutcomeWait !== null) {
          entry.staleAt = null;
          enterGranted(entry, a.id, d.pin);
        } else {
          const m = toolOutcomeMessage(d, entry.ranFirst);
          setMessage(entry, m.text, m.tone);
        }
        refreshAudit();
        // A pin is standing policy in the Tools tab's table, so it appears there now.
        if (d.pin) refreshToolPins();
        return;
      }
      if (entry.kind === "push") {
        // Its own sentence too: the allow is not the push's result.
        const m = pushOutcomeMessage(d, a.id);
        setMessage(entry, m.text, m.tone);
        refreshAudit();
        return;
      }
      // The pattern comes back from the BACKEND, so this reports what was stored
      // rather than what was clicked — and it is the exact string an operator would
      // have to go and delete.
      //
      // `persisted` now means A ROW WAS WRITTEN, set from the locked read.
      // The comment that used to sit here reasoned that "standing rule" was true
      // even when nothing was written, "because that only happens when the identical
      // rule was already there". That was the bug: it also happened when the
      // OPPOSITE rule was there, and the card cheerfully confirmed a block that
      // policy had discarded. The conflicting case is refused outright now, and the
      // already-in-place case says so in its own words.
      // The lease clause reads the deadline the BACKEND returned rather than adding
      // the configured duration to this machine's clock, so the time shown is the
      // time the grant actually ends. `fmtTime` for the instant and not a duration:
      // the countdown in the table below is where "how long left" belongs, and this
      // sentence is a record of what was granted.
      const spec = LADDER_KINDS[entry.kind] || LADDER_KINDS.egress;
      const fallback = spec.fallbackOption(a).pattern;
      setMessage(entry,
        (d.outcome === "allow" ? "✓ allowed" : "✕ denied") +
        (d.persisted ? ` · standing rule written: ${d.pattern || fallback}`
          : d.already_present
            ? ` · standing rule already in place: ${d.pattern || fallback}`
            : d.leased
              ? ` · leased until ${fmtTime(d.lease_expires_at)}`
              : ` · ${spec.onceNoun}`),
        d.outcome === "allow" ? "ok" : "bad");
    } else if (r.status === 409 && (d.conflict || d.pin_refused)) {
      // A persist that would contradict an existing rule, or a pin whose tool is no
      // longer ruled `ask`. NOT a stale card: the approval is deliberately left
      // pending so the operator can choose again, so the buttons come back — the
      // same treatment as a rejected pattern.
      entry.state = "pending";
      entry.el.classList.remove("busy");
      disableActions(entry, false);
      updateToolCredential(entry, Date.now());
      setMessage(entry, d.detail || "that rule already exists", "bad");
    } else if (r.status === 409) {
      // Backend says it is no longer pending, and for a tool ask says why.
      // Re-enabling the buttons would only invite a second failing click.
      markStale(entry, conflictDeparture(d.status));
    } else {
      entry.state = "pending";
      entry.el.classList.remove("busy");
      disableActions(entry, false);
      updateToolCredential(entry, Date.now());
      setMessage(entry, `could not resolve: ${d.detail || "HTTP " + r.status}`, "bad");
    }
  } catch (e) {
    if (entry.state === "granted") return;
    entry.state = "pending";
    entry.el.classList.remove("busy");
    disableActions(entry, false);
    updateToolCredential(entry, Date.now());
    setMessage(entry, `request failed: ${e}`, "bad");
  }
  refreshAudit();
  if (entry.kind === "repo") {
    // A repo persist or lease updates the repo rules and live repo leases tables.
    refreshRepoRules();
    refreshRepoLeases();
  } else if (entry.kind !== "push") {
    // A push's answer writes no rule and no lease.
    //
    // A "+ persist" action just changed standing policy. Refresh it at once so the
    // Policy badge marks the change while you are still on the approvals view.
    refreshRules();
    // And a lease just changed what is in force RIGHT NOW, in a table on the view the
    // operator is looking at — so it appears with the click rather than up to a poll
    // interval later, which for a grant with a countdown on it would read as the table
    // having missed it.
    refreshLeases();
  }
}

function listBusy() {
  return pendingEl.matches(":hover") ||
    (document.activeElement !== null && pendingEl.contains(document.activeElement));
}

export function sweep() {
  const busy = listBusy();
  const now = Date.now();
  for (const [id, entry] of cards) {
    if (entry.staleAt === null) continue;
    if (shouldSweep(busy, now - entry.staleAt, entry.dwell)) {
      entry.el.remove();
      cards.delete(id);
      closeNotice(id);
    }
  }
  emptyEl.hidden = cards.size > 0;
}

// `withdrawn`: ids of tool asks the agent withdrew while pending, from the same push.
// `grants`: the push's `granted`, how the tool asks allowed lately stand.
// `grantedCut`: how many live grants the cap left out.
export function renderPending(list, withdrawn, grants, grantedCut) {
  granted = new Map(grants.map(g => [g.id, g]));
  renderGrants(grants, grantedCut, streamUp);
  pendingCount = list.length;
  const { add, gone } = diffPending([...cards.keys()], list);
  // Before the DOM work, so the announcement reflects what is arriving rather than
  // racing the cards that carry it.
  const say = pendingAnnouncement(add, list.length);
  if (say) pendingLive.textContent = say;
  // The same arrivals, one surface further out.
  notifyArrivals(add, list.length);
  for (const a of add) {
    const entry = buildCard(a);
    cards.set(a.id, entry);
    pendingEl.append(entry.el);
  }
  // The one field on a SURVIVING card that changes while it waits: how many blocked
  // requests it now speaks for. Updated in place on every push, because a retry can
  // join between the render and the click — a count frozen at first paint would
  // understate what the button does at the moment it is pressed. Left alone once the
  // card is resolving or stale: by then the number is history, and rewriting it
  // under a click that has already been sent would be a lie in the other direction.
  for (const a of list) {
    const entry = cards.get(a.id);
    // Only a card with a badge (`dup`) has a count to keep current. A tool or push
    // card has none: nothing blocks on an ask, and a push joins no other
    // (holds._authorize_push), so each of its cards is one request.
    if (entry && entry.dup
        && (entry.state === "pending" || entry.state === "confirming")) {
      setRequests(entry, a.requests);
    }
  }
  for (const id of gone) {
    closeNotice(id);
    const entry = cards.get(id);
    // A resolve still in flight here, and the stream already says a human allowed
    // it: its answer is late, or lost, and the card follows the call regardless.
    // `granted` names tool asks only.
    if (entry.state === "resolving" && granted.has(id) && toolOutcomeWait !== null) {
      enterGranted(entry, id, null);
      continue;
    }
    if (entry.state === "pending" || entry.state === "confirming"
        || entry.state === "resolving") {
      // Say WHICH way it went. An expiry is a decision the operator failed to make
      // in time and the agent was denied for it; a card leaving with time left is
      // somebody or something else resolving it, or the agent withdrawing its ask.
      // These used to read the same — and the expiry now also stays put long enough
      // to be read (see DWELL_MS).
      // A tool card knows its own window, so it can tell an expiry from a
      // resolved-elsewhere even when `/api/config` never answered — the egress card
      // cannot, and passes null to say so. Only a tool ask can be withdrawn.
      const d = entry.kind === "tool"
        ? departure(toolRemaining(entry.deadline, Date.now()), entry.window,
                    withdrawn.has(id))
        : departure(
          holdTimeout === null ? null
            : holdRemaining(entry.ts, holdTimeout, Date.now()),
          holdTimeout);
      markStale(entry, d);
    }
  }
  updateGranted();
  sweep();
  updateIndicators();
  // Set AFTER the first push has been rendered, never at load: until a list has
  // arrived there is nothing to distinguish "the queue was already this long" from
  // "these just came in", and only the second is worth a notification.
  primeNotices();
}

// Every allowed tool card's words, on each push and each tick: a deadline passes
// with no event, and the stream going quiet changes what a kept entry can be
// trusted to say.
export function updateGranted() {
  const now = Date.now();
  for (const entry of cards.values()) {
    if (entry.state === "granted") applyGranted(entry, now);
  }
}

// A tool card whose call has not run first warns while its server's recorded
// credential expiry has passed, so the operator renews before approving.
function updateToolCredential(entry, now) {
  if (entry.kind !== "tool" || entry.ranFirst || !entry.cred) return;
  if (entry.state !== "pending" && entry.state !== "confirming") {
    entry.cred.hidden = true;
    return;
  }
  const st = serverCredentialState(entry.server, now);
  const expired = st.state === "expired";
  entry.cred.hidden = !expired;
  entry.cred.textContent = expired
    ? `Credential for ${entry.server} ${st.text} — renew it before approving.`
    : "";
}

// Redrawn once a second for every live card. Cheap, and the only thing that makes a
// deadline legible: the text for a reading, the bar for a glance.
export function updateCountdowns() {
  const now = Date.now();
  for (const entry of cards.values()) {
    if (entry.state === "resolved" || entry.state === "stale"
        || entry.state === "granted") continue;
    updateToolCredential(entry, now);
    // A tool card carries its own absolute deadline, so it counts down whether or
    // not the config fetch ever succeeded. An egress, repo or push card cannot — its
    // window is configuration — so it stays hidden rather than inventing a deadline.
    const tool = entry.kind === "tool";
    const remaining = tool ? toolRemaining(entry.deadline, now) : null;
    // Same rule across every card kind: no countdown is shown for a deadline the page
    // cannot know. `countdownState` reads a null remaining as "expiring now" and
    // flags it urgent, so a card with a malformed deadline would sit there crying
    // wolf — the one thing an urgency signal must never do.
    if (tool ? remaining === null : holdTimeout === null) continue;
    const cs = tool
      ? countdownState(remaining, entry.window)
      : countdownState(holdRemaining(entry.ts, holdTimeout, now), holdTimeout);
    entry.cd.hidden = false;
    entry.cdText.textContent = cs.text;
    entry.fill.style.width = `${(cs.frac * 100).toFixed(1)}%`;
    entry.cd.classList.toggle("urgent", cs.urgent);
  }
}

// `GET /api/config`'s answer, which `refreshConfig` in app.js hands over on every good
// read; a failed one leaves these as they were.
export function receiveHoldConfig(c) {
  const t = Number(c.hold_timeout);
  // Validated rather than trusted: a zero or absent window would divide the
  // progress bar by zero and, worse, imply a deadline that isn't there. Anything
  // unusable leaves holdTimeout null, which just means no countdown.
  holdTimeout = Number.isFinite(t) && t > 0 ? t : null;
  updateCountdowns();
  // Validated the same way and left null when unusable, which `leaseLabel` reads as
  // "say no number". Relabelled rather than only stored, because cards drawn before
  // this first answer are already on screen with the placeholder wording on them.
  const ls = Number(c.lease_seconds);
  leaseSeconds = Number.isFinite(ls) && ls > 0 ? ls : null;
  relabelLeaseButtons();
  // Needs no relabelling: a pin panel reads it each time it renders.
  const ps = Number(c.pin_lease_seconds);
  pinLeaseSeconds = Number.isFinite(ps) && ps > 0 ? ps : null;
  // Read by the next allow; a card already waiting keeps the deadline it has.
  const ow = Number(c.tool_outcome_wait);
  toolOutcomeWait = Number.isFinite(ow) && ow > 0 ? ow : null;
}

export function mountHolds() {
  pendingEl = document.getElementById("pending");
  emptyEl = document.getElementById("pending-empty");
  pendingLive = document.getElementById("pending-live");
  // Sweeping is also driven by the operator leaving the list, so a stale card goes
  // as soon as removing it is safe rather than on the next tick.
  pendingEl.addEventListener("mouseleave", sweep);
  pendingEl.addEventListener("focusout", () => setTimeout(sweep, 0));
}
