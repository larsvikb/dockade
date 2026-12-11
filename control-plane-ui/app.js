// SPDX-License-Identifier: Apache-2.0
/* dockade control-plane UI — page behaviour.
 *
 * Split out of index.html rather than left inline for two substantive reasons:
 *   - it lets the Content-Security-Policy this app now sends say `script-src 'self'`
 *     instead of `'unsafe-inline'`, which is the difference between a CSP that
 *     constrains an injection and one that merely decorates the response headers;
 *   - it makes the logic testable. `tests/test_control_plane_ui_js.py` runs the pure
 *     helpers below under node; script inline in an HTML file cannot be reached at all.
 *
 * The structure follows that second point, and mirrors the split the Python side
 * already uses: everything that DECIDES something is a pure function at the top,
 * exported for the tests; everything that TOUCHES THE DOM runs from `start()`,
 * which only a browser calls. Importing this file under node must therefore have
 * no side effects — if DOM work ever migrates to import time, the node test fails
 * at `import`, which is the intended alarm.
 *
 * This is the entry module; a surface with its own file is imported below.
 */

import { mountAudit, refreshAudit } from "./audit.js";
import { markRulesSeen, mountRules, receiveClientClasses, refreshRules }
  from "./egress-rules.js";
import { leaseLabel, mountLeases, refreshLeases, updateLeaseCountdowns } from "./leases.js";
import {
  pinText,
  mountMcp, refreshServers, refreshToolRules, refreshInventory, refreshToolPins,
  updatePinCountdowns,
} from "./mcp.js";
import {
  renderableHolds, diffPending, shouldSweep, DWELL_MS,
  toolRemaining, toolOutcomeMessage, grantedStep, holdRemaining, countdownState,
  departure, conflictDeparture,
  COUNTDOWN_URGENT_S, persistPreview, pinPreview, requestsLabel,
  pendingAnnouncement, approvalNotices, shouldNotify, notifyButton,
} from "./holds.js";
import { payloadDisclosure, payloadHazards, payloadTokens, renderPayload,
         resultDisclosure }
  from "./payload.js";
import { mountPolicyExport } from "./policy-export.js";
import { saturationState, ackCount } from "./saturation.js";
import { fmtTime } from "./time.js";

// ── pure decision helpers (unit-tested) ─────────────────────────────────────

// Which traffic-light lamp is lit. RED is the stream being down, not a denial:
// being blind is worth more alarm than being busy, because a hold nobody sees
// default-denies when CONTROL_HOLD_TIMEOUT elapses.
function lampState(streamUp, pendingCount) {
  return !streamUp ? "red" : pendingCount ? "amber" : "green";
}

// Reconnect delay for the approvals stream: doubling from 1s, capped at 30s.
// No jitter on purpose — jitter exists to de-synchronise a fleet of clients, and
// this page has exactly one operator, so determinism is worth more than herd
// avoidance (and makes the delay assertable).
const RECONNECT_MIN_MS = 1000;
const RECONNECT_MAX_MS = 30000;
function backoffDelay(attempt) {
  return Math.min(RECONNECT_MIN_MS * 2 ** Math.max(0, attempt), RECONNECT_MAX_MS);
}

// The server's heartbeat interval: STREAM_TICK_S in api_approvals.py, held equal by a
// test. A healthy stream sends an event at least this often.
const HEARTBEAT_MS = 1000;
// How long the stream may be silent before the watchdog retires the connection. A
// slow legitimate tick is the sleep plus a payload build that takes holds._LOCK twice,
// each able to wait out the store's 5 s busy timeout: 11 s. Past this, holds are
// stalled too, so red is honest.
const STREAM_SILENT_MS = 15 * HEARTBEAT_MS;
// Whether the watchdog retires the current connection: one is outstanding (open, or
// the browser's own retry) and nothing was heard from it, or since connecting, for
// STREAM_SILENT_MS. With no connection outstanding a retry is already pending, and
// acting would postpone it. Times are monotonic milliseconds.
function shouldRetire(lastHeard, now, outstanding) {
  return outstanding && now - lastHeard >= STREAM_SILENT_MS;
}

// How long the stream may stay down before the page raises a desktop notice saying it
// cannot see approvals. Counted from a 502 (the relay while the backend restarts),
// backoffDelay retries at 1, 3, 7, 15 and 31 s and then at 61 s: a restart the 31 s
// retry rides out never notifies, and an outage still standing after it is reported
// 16 s before the 61 s retry could end it.
const STREAM_DOWN_DWELL_MS = 45 * 1000;
// The notice. Its tag is no approval id (those are hex), so it and a hold's notice
// never replace each other.
const STREAM_DOWN_NOTICE = {
  title: "Dockade cannot see approvals",
  body: "The approvals stream is down, so a hold raised meanwhile default-denies "
      + "unseen.",
  tag: "stream-down",
};
// Whether the stream-down notice is due: notifications granted, the stream down since
// `downSince` for the dwell, and none raised in this outage yet (`raised`), so a
// dismissed notice is not raised again until the stream has been heard. On any view,
// visible or not: a visible console can be an unwatched one, and an outage has no card
// on screen to spare it, as an arrival on the Approvals view has. Times are monotonic
// milliseconds.
function streamDownNoticeDue(permission, streamUp, downSince, now, raised) {
  return permission === "granted" && !streamUp && !raised
    && now - downSince >= STREAM_DOWN_DWELL_MS;
}

// ── the page ────────────────────────────────────────────────────────────────

function start() {
  // ── state the indicators read ─────────────────────────────────────────────
  let pendingCount = 0;      // approvals waiting on a human
  let streamUp = false;      // is the SSE feed actually delivering?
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

  // ── views ─────────────────────────────────────────────────────────────────
  const VIEWS = ["approvals", "audit", "policy", "tools"];
  const viewFromHash = () =>
    VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : "approvals";
  let current = viewFromHash();

  function showView(name) {
    current = VIEWS.includes(name) ? name : "approvals";
    for (const v of VIEWS) {
      document.getElementById("view-" + v).hidden = v !== current;
      const tab = document.getElementById("tab-" + v);
      tab.setAttribute("aria-selected", String(v === current));
      tab.tabIndex = v === current ? 0 : -1;
    }
    // Opening the policy view IS the acknowledgement that its change was seen.
    if (current === "policy") { markRulesSeen(); }
    // The inventory poll only runs while this view is up, so arriving here would
    // otherwise show whatever was last fetched — up to a poll interval old, and after
    // a long absence arbitrarily so. Asking on arrival is the same reasoning as the
    // refresh on `visibilitychange`: the stale moment to avoid is the one where
    // attention has just landed on the data.
    // The pins too: nothing polls them, and a card in the pending view is where one
    // will be written.
    if (current === "tools") { refreshInventory(); refreshToolPins(); }
    updateIndicators();
  }

  for (const v of VIEWS) {
    document.getElementById("tab-" + v).addEventListener("click", () => {
      // Drive through the hash so a reload, a bookmark and the back button all
      // land on the same view; hashchange calls showView.
      if (viewFromHash() === v) showView(v); else location.hash = v;
    });
  }
  window.addEventListener("hashchange", () => showView(viewFromHash()));

  // Arrow-key navigation between tabs, as the tablist role implies.
  document.querySelector("nav.tabs").addEventListener("keydown", e => {
    const i = VIEWS.indexOf(current);
    let next = null;
    if (e.key === "ArrowRight") next = VIEWS[(i + 1) % VIEWS.length];
    if (e.key === "ArrowLeft") next = VIEWS[(i - 1 + VIEWS.length) % VIEWS.length];
    if (e.key === "Home") next = VIEWS[0];
    if (e.key === "End") next = VIEWS[VIEWS.length - 1];
    if (!next) return;
    e.preventDefault();
    location.hash = next;
    document.getElementById("tab-" + next).focus();
  });

  // ── indicators (favicon + title + badges) ─────────────────────────────────
  // A traffic light whose three lamps map onto the three states that matter (see
  // lampState). All three keep their OWN colour at every state and only the
  // brightness moves: with the inactive lamps greyed out the icon is a dark
  // rectangle carrying one small coloured dot and stops reading as a traffic light
  // at 16px, which is the size that actually matters. The cost is honest —
  // dim-to-bright is a weaker peripheral signal than grey-to-colour, so the `(n)`
  // title prefix does most of the work of catching the eye in a background tab.
  const LAMP_DIM = 0.26;
  const LAMPS = [["red", 9, "#d1242f"], ["amber", 16, "#d29922"],
                 ["green", 23, "#2ea043"]];
  const favicon = document.getElementById("favicon");

  function faviconURI(state) {
    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">` +
      `<rect x="8" y="1" width="16" height="30" rx="5" fill="#0f1115"` +
      ` stroke="#39404e" stroke-width="1.5"/>` +
      LAMPS.map(([name, cy, colour]) =>
        `<circle cx="16" cy="${cy}" r="4" fill="${colour}"` +
        ` fill-opacity="${state === name ? 1 : LAMP_DIM}"/>`).join("") +
      `</svg>`;
    // encodeURIComponent, not raw: '#' in the colours would otherwise start a
    // fragment and truncate the SVG.
    return "data:image/svg+xml," + encodeURIComponent(svg);
  }

  let faviconState = null;

  function updateIndicators() {
    const state = lampState(streamUp, pendingCount);
    // Only touch the <link> when the state actually CHANGES. This runs on every
    // poll (~15x a minute, forever), and browsers treat each href assignment as a
    // fresh favicon load — which is wasted work at best and a visibly flickering
    // tab icon at worst.
    if (state !== faviconState) {
      faviconState = state;
      favicon.href = faviconURI(state);
    }
    // Title prefix so a BACKGROUND tab shows the count in the tab strip — the
    // case that matters, since nobody watches this page while working.
    document.title = (pendingCount ? `(${pendingCount}) ` : "") +
      "dockade control plane";

    const pa = document.getElementById("badge-approvals");
    pa.textContent = String(pendingCount);
    pa.classList.toggle("hot", pendingCount > 0);
  }

  // ── desktop notifications ─────────────────────────────────────────────────
  // The one indicator that reaches OUTSIDE the tab. Everything above it needs the
  // page to be looked at; see `approvalNotices` for why this one exists and
  // `shouldNotify` for when it fires, and `streamDownNoticeDue` for the second notice,
  // on the stream being down.
  const notifyEl = document.getElementById("notify");
  // tag (an approval id) -> the live Notification, so a hold that leaves the queue
  // takes its notice with it.
  const notices = new Map();
  let notifyPrimed = false;
  // Latched by a constructor that throws: some browsers expose `Notification` but
  // allow only the service-worker form, and a page that has no worker cannot get
  // there. One failure is enough to know the rest will fail the same way.
  let notifyBroken = false;

  function notifyState() {
    if (typeof Notification === "undefined" || !window.isSecureContext
        || notifyBroken) {
      return "unavailable";
    }
    return Notification.permission;
  }

  function syncNotifyButton() {
    const b = notifyButton(notifyState());
    notifyEl.hidden = b.hidden;
    notifyEl.disabled = b.disabled;
    notifyEl.textContent = b.text;
    notifyEl.title = b.title;
  }

  notifyEl.addEventListener("click", async () => {
    await Notification.requestPermission();
    syncNotifyButton();
  });

  // A notice raised, or null, with notifications latched off, if the constructor threw.
  function raiseNotice(n) {
    let note;
    try {
      // Deliberately NOT `requireInteraction`. Pinning the toast on screen until it is
      // dealt with reads like the right call for a hold with a ~120s fuse, but Chrome
      // answers a persistent notification with a Close button of its own — unlabelable
      // from here, and a second way to dismiss next to the one the toast already has.
      // An ordinary notification fades after a few seconds into the OS notification
      // centre, which is where an operator who was away from the desk looks anyway;
      // `closeNotice` and `heard` take it back out of there once what it says is over.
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

  function notifyArrivals(added, total) {
    if (!shouldNotify(notifyState(), notifyPrimed, visible(), current)) return;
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
  function closeNotice(id) {
    const note = notices.get(id);
    if (!note) return;
    notices.delete(id);
    note.close();
  }

  // The stream-down notice (`streamDownNoticeDue`), kept out of `notices` so that no
  // hold's leaving closes it. `downSince` is when the stream last went down, set on the
  // edge only, so an error repeated while down does not restart the dwell; the stream
  // starts down, so a page that never reaches it notifies too. `downRaised` holds until
  // the stream is heard: one notice per outage. A stream heard for a moment at least
  // once a dwell never notifies, each hearing ending the outage.
  let downSince = performance.now();
  let downNotice = null;
  let downRaised = false;

  function streamLost() {
    if (streamUp) downSince = performance.now();
    streamUp = false;
    updateIndicators();
  }

  function notifyStreamDown() {
    if (!streamDownNoticeDue(notifyState(), streamUp, downSince, performance.now(),
                             downRaised)) return;
    downRaised = true;
    downNotice = raiseNotice(STREAM_DOWN_NOTICE);
  }

  function closeStreamDownNotice() {
    downRaised = false;
    if (!downNotice) return;
    downNotice.close();
    downNotice = null;
  }

  // ── pending approvals, keyed by approval id ───────────────────────────────
  const pendingEl = document.getElementById("pending");
  const emptyEl = document.getElementById("pending-empty");
  const pendingLive = document.getElementById("pending-live");
  // id -> entry (see buildCard for the shape)
  //   state: pending → resolving → resolved
  //          pending → confirming → resolving → resolved   (the *_persist actions)
  //          any of the above → stale
  const cards = new Map();

  // The resolve ladder, in increasing order of how far the click reaches. `allow_lease`
  // carries a `null` label because its wording depends on the configured duration —
  // `leaseLabel` derives it, and `relabelLeaseButtons` fills it in again when
  // /api/config answers after a card was already drawn.
  const ACTIONS = [
    ["allow_once", "Allow once", "allow"],
    ["allow_lease", null, "allow"],
    ["allow_persist", "Allow + persist rule", "allow"],
    ["deny_once", "Deny once", "deny"],
    ["deny_persist", "Deny + persist rule", "deny"],
  ];

  // Built with createElement/textContent rather than an HTML string: the host, url
  // and client on an approval are AGENT-CONTROLLED, and a text node needs no
  // escaping to be safe, so the question of whether esc() covers every context
  // does not arise for this list at all. The persist patterns are derived from that
  // same host by the backend, so they get the same treatment.
  //: A tool ask's answers. Deliberately not ACTIONS above: the backend keeps
  //: per-surface action sets and refuses the egress vocabulary here, so a shared list
  //: would render buttons that 400. `allow_pinned` is the one that writes standing
  //: policy, so it opens a confirm panel, whose buttons send it or its timed twin
  //: `allow_pinned_lease`. "Allow this tool forever" is not here: it is promoting the
  //: rule in the MCP tab, not a rung anyone should reach by clicking twice.
  const TOOL_CARD_ACTIONS = [["allow", "Allow", "allow"],
                             ["allow_pinned", "Allow + pin…", "allow"],
                             ["deny", "Deny", "deny"]];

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
    // Measured, checked and escaped on the payload as sent, indented only for display:
    // the newlines indenting adds are control characters to payloadHazards.
    const disclosure = payloadDisclosure(a.args_json);
    const hazards = payloadHazards(a.args_json);
    const raw = payloadTokens(a.args_json, { breaks: true });
    const escaped = payloadTokens(hazards.escaped);
    const details = document.createElement("details");
    details.className = "payload";
    details.open = true;
    // A DANGEROUS payload is shown escaped first; a merely non-ASCII one gets the note
    // and nothing else (see payloadHazards for why the two differ).
    const danger = hazards.level === "danger";
    const summary = document.createElement("summary");
    summary.textContent = disclosure.summary;
    const pre = document.createElement("pre");
    renderPayload(pre, danger ? escaped : raw);
    details.append(summary);
    if (hazards.level !== "none") {
      details.append(hazardRow(hazards,
                               on => renderPayload(pre, on ? escaped : raw)));
    }
    details.append(pre);

    // The result, when the call ran before the card: what Allow releases.
    const held = buildHeldResult(a.result);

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

    const entry = {
      el, actions, msg, cd, cdText, fill,
      kind: "tool",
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
    el.append(title, meta, details, held, cd, actions, entry.confirm, msg);
    return entry;
  }

  // The note on a payload or a held result that carries characters the eye misses,
  // and the toggle between its escaped and raw forms: `show(true)` renders the escaped
  // one. Escaped FIRST when the level is `danger` — see payloadHazards for why not the
  // reverse.
  function hazardRow(hazards, show) {
    const danger = hazards.level === "danger";
    const hazard = document.createElement("div");
    hazard.className = danger ? "hazard" : "hazard quiet";
    const note = document.createElement("span");
    note.textContent = hazards.note;
    const toggle = document.createElement("label");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = danger;
    box.addEventListener("change", () => show(box.checked));
    toggle.append(box, document.createTextNode(" escaped"));
    hazard.append(note, toggle);
    return hazard;
  }

  // The result of a call run before its card (run then ask), or an empty hidden
  // element on a card whose call did not run first. A third party's text, which may
  // address the operator: set as text and never as markup, escaped first where a
  // hidden character could reorder it, and labelled as the server's reply. It adds
  // information, not trust (control-plane-ui/DESIGN.md, "Presenting a payload for
  // approval").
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
    const hazards = payloadHazards(view, { result: true });
    const summary = document.createElement("summary");
    summary.textContent = words.summary;
    const note = document.createElement("div");
    note.className = "resultnote";
    note.textContent = words.note;
    const pre = document.createElement("pre");
    const show = on => { pre.textContent = on ? hazards.escaped : view; };
    show(hazards.level === "danger");
    box.append(summary, note);
    if (hazards.level !== "none") box.append(hazardRow(hazards, show));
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
    // No boxes means nothing to pin. The button is disabled for that, but an error
    // path re-enables the whole action row (`disableActions`).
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

  function buildCard(a) {
    if (a.kind === "tool") return buildToolCard(a);
    const el = document.createElement("div");
    el.className = "card";
    el.dataset.id = a.id;

    const host = document.createElement("div");
    host.className = "host";
    host.textContent = a.host + (a.port ? ":" + a.port : "");

    const meta = document.createElement("div");
    meta.className = "meta";
    // The client class rides WITH the address rather than replacing it: the address
    // is what was observed and the class is what a persisted rule would be scoped to,
    // and an operator deciding a card needs both — "from 172.28.0.3 (mcp)" answers
    // both "who asked" and "who would this grant cover".
    meta.textContent = [a.proto || null, `requested ${fmtTime(a.ts)}`,
                        a.client
                          ? `from ${a.client}`
                            + (a.client_class ? ` (${a.client_class})` : "")
                          : null,
                        a.url || null]
      .filter(Boolean).join(" · ");

    // The hold countdown, hidden until /api/config has told us the window — the page
    // does not invent a deadline it cannot know.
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

    // Immediately above the buttons, not up with the host line: it qualifies what the
    // click does, so it belongs where the eye already is at the moment of clicking.
    const dup = document.createElement("div");
    dup.className = "dup";
    dup.hidden = true;

    const actions = document.createElement("div");
    actions.className = "actions";

    const msg = document.createElement("div");
    msg.className = "cardmsg";
    msg.hidden = true;

    const entry = {
      el, actions, msg, cd, cdText, fill, dup,
      state: "pending", staleAt: null, dwell: 0,
      ts: a.ts,
      // What a persist may write, as the BACKEND will accept it. A backend that has
      // not been restarted into this change sends no options; fall back to the exact
      // host, which is also what resolve() defaults to when no pattern is sent.
      options: (a.persist_options && a.persist_options.length)
        ? a.persist_options
        : [{ pattern: (a.host || "").toLowerCase(), scope: "exact host" }],
      action: null,            // which *_persist action the confirm panel is for
    };

    // Whether a standing rule can be written for this request at all. A rule is
    // scoped to a client class, and a client the backend could not place has none —
    // `resolve` refuses the persist with a 400. Offering the button anyway would put
    // the operator through the confirm panel to reach a refusal, so it is disabled
    // here with the reason on it, the same "say it before the click" the conflict
    // preview does. `!== false` so a backend that predates the field behaves exactly
    // as it did: absent means allowed.
    const persistable = a.persistable !== false;
    // Whether a LEASE can be granted for this request, which fails in exactly the same
    // case and for the same reason (`holds._classified`): a grant outliving the request
    // is scoped to a client class, and an unplaceable client has none. Read from its own
    // field rather than reusing `persistable`, so the page is not quietly relying on the
    // two preconditions staying identical. `!== false` so a backend that predates the
    // field behaves as it did: absent means allowed.
    const leasable = a.leasable !== false;
    for (const [action, label, kind] of ACTIONS) {
      const b = document.createElement("button");
      b.className = kind;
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
                + "written for an unclassified client — decide this request with a "
                + "once action, or map its network in CONTROL_CLIENT_CLASSES. Deny "
                + "requests from infra (the tool gateway, the llm) rather than mapping "
                + "its network; a sandbox outside sandbox-net's pool means that "
                + "network kept its old IPAM.";
        actions.append(b);
        continue;
      }
      // The two `*_persist` actions write standing policy, so they open the confirm
      // panel; the `*_once` actions decide this request only and stay a single click.
      //
      // `allow_lease` is a single click too, and that is a judgement rather than an
      // oversight. The confirm panel exists to name the PATTERN a persist would write,
      // because the choice is irreversible and nothing in this UI removes a rule; a
      // lease chooses nothing, expires on its own, and can be revoked from the table
      // below — so a second click would be friction with no question behind it.
      b.addEventListener("click", () => action.endsWith("persist")
        ? askPersist(a, action)
        : resolve(a, action));
      actions.append(b);
    }

    buildConfirm(entry, a);
    setRequests(entry, a.requests);
    el.append(host, meta, cd, dup, actions, entry.confirm, msg);
    return entry;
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
  // Justified by IRREVERSIBILITY rather than by risk. A persisted rule outlives the
  // session, is what makes every future request to that host skip the hold entirely,
  // and nothing in this UI removes it — undoing a mis-click means hand-editing SQLite
  // in a named volume. So the click that writes policy is now two clicks, and the
  // second one names the pattern and lets the operator narrow or widen it.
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
    // Narrowest first from the backend, so the default selection is the safest one.
    select.selectedIndex = 0;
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
    const p = persistPreview(entry.action, opt);
    // Rebuilt as nodes so the pattern (derived from an agent-chosen host) is text,
    // never markup — same reason as the card body above.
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
          ? `⚠ Wildcard: this covers ${p.pattern.slice(1)} and every subdomain of ` +
            "it, including hosts nothing has requested yet."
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
    entry.actions.querySelectorAll("button").forEach(b => { b.disabled = off; });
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
    entry.confirm.hidden = true;
    entry.cd.hidden = true;
    disableActions(entry, true);
    setMessage(entry, d.text, "bad");
  }

  // An allowed tool card follows its call (`grantedStep` in holds.js) until a final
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
    entry.confirm.hidden = true;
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
          // A pin is standing policy in the MCP tab's table, so it appears there now.
          if (d.pin) refreshToolPins();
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
        setMessage(entry,
          (d.outcome === "allow" ? "✓ allowed" : "✕ denied") +
          (d.persisted ? ` · standing rule written: ${d.pattern || a.host.toLowerCase()}`
            : d.already_present
              ? ` · standing rule already in place: ${d.pattern || a.host.toLowerCase()}`
              : d.leased
                ? ` · leased until ${fmtTime(d.lease_expires_at)}`
                : " · this request only"),
          d.outcome === "allow" ? "ok" : "bad");
      } else if (r.status === 409 && (d.conflict || d.pin_refused)) {
        // A persist that would contradict an existing rule, or a pin whose tool is no
        // longer ruled `ask`. NOT a stale card: the approval is deliberately left
        // pending so the operator can choose again, so the buttons come back — the
        // same treatment as a rejected pattern.
        entry.state = "pending";
        entry.el.classList.remove("busy");
        disableActions(entry, false);
        setMessage(entry, d.detail || "that rule already exists", "bad");
      } else if (r.status === 409) {
        // Backend says it is no longer pending, and for a tool ask says why.
        // Re-enabling the buttons would only invite a second failing click.
        markStale(entry, conflictDeparture(d.status));
      } else {
        entry.state = "pending";
        entry.el.classList.remove("busy");
        disableActions(entry, false);
        setMessage(entry, `could not resolve: ${d.detail || "HTTP " + r.status}`, "bad");
      }
    } catch (e) {
      if (entry.state === "granted") return;
      entry.state = "pending";
      entry.el.classList.remove("busy");
      disableActions(entry, false);
      setMessage(entry, `request failed: ${e}`, "bad");
    }
    refreshAudit();
    // A "+ persist" action just changed standing policy. Refresh it at once so the
    // Policy badge marks the change while you are still on the approvals view.
    refreshRules();
    // And a lease just changed what is in force RIGHT NOW, in a table on the view the
    // operator is looking at — so it appears with the click rather than up to a poll
    // interval later, which for a grant with a countdown on it would read as the table
    // having missed it.
    refreshLeases();
  }

  function listBusy() {
    return pendingEl.matches(":hover") ||
      (document.activeElement !== null && pendingEl.contains(document.activeElement));
  }

  function sweep() {
    const busy = listBusy();
    const now = Date.now();
    for (const [id, entry] of cards) {
      if (entry.staleAt === null) continue;
      if (shouldSweep(busy, now - entry.staleAt, entry.dwell)) {
        entry.el.remove();
        cards.delete(id);
      }
    }
    emptyEl.hidden = cards.size > 0;
  }

  // ── saturation banner ─────────────────────────────────────────────────────
  const satEl = document.getElementById("saturation");
  const satText = document.getElementById("sat-text");
  const satDetail = document.getElementById("sat-detail");
  const satDismiss = document.getElementById("sat-dismiss");
  let lastSaturation = null;
  // Optimistic acknowledgement, held only until the stream echoes the backend's own.
  // The POST plus the next push is up to a second, and a banner that lingers after the
  // click reads as a button that did not work.
  let localAck = 0;

  satDismiss.addEventListener("click", async () => {
    // One expression for both the optimistic hide and the POST body, so they cannot
    // disagree. Acknowledging a COUNT rather than sending a "dismiss" is what lets a
    // rejection that landed between the render and the click survive as unread.
    const n = ackCount(lastSaturation);
    localAck = n;
    renderSaturation();
    try {
      const r = await fetch("/api/saturation/ack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ count: n }),
      });
      if (!r.ok) throw new Error(String(r.status));
      // Take the acknowledgement the backend actually RECORDED, not the one we hoped
      // to send — the same reason a resolved card reports `d.pattern` from the
      // response. If this page ever sends the wrong count, the banner reappears
      // immediately instead of the dismissal quietly failing to persist.
      localAck = Number((await r.json()).acknowledged) || 0;
      renderSaturation();
    } catch (e) {
      // The POST is the whole point — it is what survives a reload. If it failed, put
      // the banner back rather than leaving the operator believing it stuck.
      localAck = 0;
      renderSaturation();
    }
  });

  function renderSaturation() {
    // Whichever acknowledgement is further along: the backend's, or the click we have
    // not had confirmed yet.
    const acked = Math.max(
      localAck, lastSaturation ? Number(lastSaturation.acknowledged) || 0 : 0);
    const s = saturationState(lastSaturation, Date.now(), acked);
    satEl.hidden = !s.show;
    if (!s.show) return;
    satEl.className = "saturation " + s.level;
    satText.textContent = s.text;
    // The time is formatted HERE rather than in the pure helper, which returns the raw
    // stamp: locale formatting is not something a unit test should have to pin down.
    satDetail.textContent = s.lastTs
      ? `${s.detail} at ${fmtTime(s.lastTs)} · counted since ${fmtTime(lastSaturation.since)}`
      : s.detail;
    // Only the acknowledgeable state offers the button; a load warning clears itself
    // when the holds drain, so dismissing it would mean nothing.
    satDismiss.hidden = s.level === "load";
  }

  // `withdrawn`: ids of tool asks the agent withdrew while pending, from the same push.
  // `grants`: the push's `granted`, how the tool asks allowed lately stand.
  function renderPending(list, withdrawn, grants) {
    granted = new Map(grants.map(g => [g.id, g]));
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
      // Tool cards are skipped rather than defaulted to 1: nothing blocks on an ask,
      // so a joiner adds no waiter and there is no count to keep current. A badge
      // saying "1 request" would be inventing a number the backend never sends.
      if (entry && entry.kind !== "tool"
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
    notifyPrimed = true;
  }

  // Every allowed tool card's words, on each push and each tick: a deadline passes
  // with no event, and the stream going quiet changes what a kept entry can be
  // trusted to say.
  function updateGranted() {
    const now = Date.now();
    for (const entry of cards.values()) {
      if (entry.state === "granted") applyGranted(entry, now);
    }
  }

  // Redrawn once a second for every live card. Cheap, and the only thing that makes a
  // deadline legible: the text for a reading, the bar for a glance.
  function updateCountdowns() {
    const now = Date.now();
    for (const entry of cards.values()) {
      if (entry.state === "resolved" || entry.state === "stale"
          || entry.state === "granted") continue;
      // A tool card carries its own absolute deadline, so it counts down whether or
      // not the config fetch ever succeeded. An egress card cannot — its window is
      // configuration — so it stays hidden rather than inventing a deadline.
      const tool = entry.kind === "tool";
      const remaining = tool ? toolRemaining(entry.deadline, now) : null;
      // Same rule on both surfaces: no countdown is shown for a deadline the page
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

  // Sweeping is also driven by the operator leaving the list, so a stale card goes
  // as soon as removing it is safe rather than on the next tick.
  pendingEl.addEventListener("mouseleave", sweep);
  pendingEl.addEventListener("focusout", () => setTimeout(sweep, 0));
  // renderSaturation rides this tick too, because its emphasis decays with time
  // rather than with events: a rejection that stops being "recent" must fade on its
  // own, and the stream is silent precisely when nothing is arriving.
  // The lease countdowns ride this tick for the same reason the saturation banner
  // does: what changes is the passage of time, not an event, so nothing is going to
  // push a redraw at the moment one is needed.
  setInterval(() => {
    updateCountdowns(); updateGranted(); sweep(); renderSaturation();
    updateLeaseCountdowns(); updatePinCountdowns();
  }, 1000);

  // ── config (the hold window behind the countdown) ─────────────────────────
  async function refreshConfig() {
    try {
      const c = await (await fetch("/api/config")).json();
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
      receiveClientClasses(true, c.client_classes);
    } catch (e) {
      // No countdown, and no rule form; the cards are otherwise unaffected.
      receiveClientClasses(false);
    }
  }

  // ── the decisions view: audit.js ──────────────────────────────────────────
  mountAudit();

  // ── the Policy view: egress-rules.js ──────────────────────────────────────
  mountRules();

  // ── the live leases: leases.js ────────────────────────────────────────────
  mountLeases();

  // ── the approvals feed, and the reconnect it used to lack ─────────────────
  const conn = document.getElementById("conn");
  let es = null;
  let attempt = 0;
  let retryTimer = null;
  // When the stream was last heard from, or when it was opened if not since: what the
  // watchdog measures silence from. performance.now(), not Date.now(), so a wall-clock
  // step cannot fake or hide a silence.
  let lastHeard = 0;

  function setConn(text, cls) { conn.textContent = text; conn.className = cls; }

  // An event arrived, a heartbeat or a pending payload. Green means delivering, not
  // open: a payload build stuck in its worker thread sends the headers and then
  // nothing. So the lamp, the "live" text and the backoff reset are here rather than in
  // onopen, and only on the edge, so a heartbeat a second does not redraw the page.
  function heard() {
    lastHeard = performance.now();
    if (!streamUp) {
      streamUp = true;
      attempt = 0;
      setConn("live", "up");
      updateIndicators();
      closeStreamDownNotice();
    }
  }

  // Close the connection and try again after the backoff: from CLOSED after an error,
  // and from a silence the watchdog caught.
  function retry(why) {
    es.close();
    // Defensive: connect() clears it too, and nothing arms one while one is pending.
    clearTimeout(retryTimer);
    const delay = backoffDelay(attempt++);
    setConn(`${why} — retrying in ${Math.round(delay / 1000)}s`, "down");
    retryTimer = setTimeout(connect, delay);
  }

  function connect() {
    clearTimeout(retryTimer);
    // Defensive: its callers find es null (first load) or closed (the retry).
    if (es) es.close();
    es = new EventSource("/approvals/stream");
    lastHeard = performance.now();
    es.onopen = () => {
      setConn("connecting…", "down");
      // Re-read the config on every (re)connect rather than once at load: a card can
      // only exist because this stream delivered it, so this is the earliest useful
      // moment — and a reconnect may be a restarted backend with a different window.
      refreshConfig();
    };
    es.addEventListener("heartbeat", heard);
    es.addEventListener("pending", e => {
      heard();
      const d = JSON.parse(e.data);
      lastSaturation = d.saturation || null;
      renderSaturation();
      // Empty from a backend that predates the key: those cards keep the hedge. The
      // same for `granted`, whose cards then read "waiting for its result" and point
      // at the record at their deadline.
      renderPending(renderableHolds(d.holds), new Set(d.withdrawn || []),
                    Array.isArray(d.granted) ? d.granted : []);
    });
    es.onerror = () => {
      // The feed is the only thing that tells us about pending approvals, so losing
      // it means we are blind, not idle — say so in the light rather than sitting on
      // a stale green.
      streamLost();
      // The distinction the old code missed: EventSource retries BY ITSELF only from
      // CONNECTING. A non-200 response or a wrong MIME type puts it in CLOSED for
      // good — and that is reachable in ordinary operation, because the relay answers
      // 502 while the backend restarts. The page then sat on "reconnecting…"
      // indefinitely: blind, and claiming otherwise. Reconnect by hand from CLOSED.
      if (es.readyState !== EventSource.CLOSED) {
        setConn("reconnecting…", "down");
        return;
      }
      retry("stream closed");
    };
  }

  // The watchdog. A half-open socket behind the relay never fires onerror, and a stuck
  // payload build sends nothing at all, so silence is the only sign of either; it gets
  // the same reconnect as an error. Not gated on visibility, as the stream is not.
  // Only a connection still outstanding is retired: a closed one has its retry
  // pending already. Its tick raises the stream-down notice too, ahead of that early
  // return, which an outage mostly takes, its connection closed with a retry pending.
  setInterval(() => {
    notifyStreamDown();
    const outstanding = es !== null && es.readyState !== EventSource.CLOSED;
    if (!shouldRetire(lastHeard, performance.now(), outstanding)) return;
    streamLost();
    retry("stream silent");
  }, HEARTBEAT_MS);

  // ── MCP servers, tool policy and pinned allows: mcp.js ────────────────────
  mountMcp();

  // ── whole-policy export: policy-export.js ─────────────────────────────────
  mountPolicyExport();

  // ── the tasks UI's address, for the header's link ─────────────────────────
  // Asked once: it is configuration (CONTROL_UI_TASKS_LINK), not state. Without an
  // answer the link stays hidden rather than pointing somewhere guessed.
  async function showTasksLink() {
    try {
      const res = await fetch("/tasks-link");
      if (!res.ok) return;
      const link = document.getElementById("tasks-link");
      link.href = (await res.json()).url;
      link.hidden = false;
    } catch (e) {
      // Stays hidden.
    }
  }

  // ── wiring ────────────────────────────────────────────────────────────────
  // `visibilityState` is absent in some non-browser hosts; treat unknown as
  // visible so a missing API degrades to the old always-poll behaviour rather
  // than to a page that silently stops updating.
  const visible = () => document.visibilityState !== "hidden";

  showView(current);
  syncNotifyButton();
  showTasksLink();
  connect();
  refreshAudit();
  refreshRules();
  refreshLeases();
  // Also here, not only on stream open: the rule form needs the client classes, and it
  // has to work while the SSE feed is down — which is exactly when an operator is most
  // likely to be writing policy by hand rather than clicking cards.
  refreshConfig();
  // Once, not polled, and not on the stream's open either: the MCP tab must load while
  // the feed is down, for the reason the line above gives. Server registration changes
  // when an operator changes it, and each action refreshes after itself. Another tab
  // can change it too, which is why a server write fetches it again first
  // (`freshServer`) rather than trusting this copy.
  //
  // Tool rules and pins are the same kind of state and get the same treatment. The
  // INVENTORY is not: it changes because the gateway pushed, which happens without
  // anyone touching this page, so it is the one thing in this view that is polled.
  refreshServers();
  refreshToolRules();
  refreshInventory();
  refreshToolPins();
  // Both keep polling regardless of which VIEW is showing — otherwise the badges
  // could not report a hidden view's state, which is the whole reason they exist.
  //
  // A hidden TAB is a different matter. Nobody is reading either list, the badges
  // are not on screen either, and the cost is real now that /api/audit counts the
  // table on every call: left ungated this is a COUNT(*) every four seconds for as
  // long as the page is open on a machine that never closes it. The SSE stream is
  // deliberately NOT gated — a hold has a ~120s fuse and default-denies, so arrivals
  // must keep landing whether or not the tab is in front, and the title prefix is
  // how they get noticed.
  setInterval(() => { if (visible()) refreshAudit(); }, 4000);
  setInterval(() => { if (visible()) refreshRules(); }, 4000);
  // Gated and paced like the other two. The COUNTDOWNS do not depend on this poll —
  // they tick from each row's own deadline on the one-second interval — so what four
  // seconds bounds is only how long a lease that was revoked elsewhere, or that has
  // just lapsed, stays listed.
  setInterval(() => { if (visible()) refreshLeases(); }, 4000);
  // Gated on the VIEW as well, which the three above deliberately are not. They feed
  // badges that have to report a hidden view's state; this feeds a picker and a column
  // nobody can see from anywhere else, so polling it while another view is up would be
  // work with no reader. Paced to the gateway's own roster tick (GATEWAY_ROSTER_INTERVAL,
  // 10s) rather than to the four seconds the others use: pushes cannot arrive faster
  // than that, so a shorter poll could only re-fetch what it already has.
  setInterval(() => {
    if (visible() && current === "tools") refreshInventory();
  }, 10000);
  // Refresh IMMEDIATELY on return, rather than leaving up to four seconds of
  // stale-but-unlabelled data on screen at the moment attention comes back to it.
  document.addEventListener("visibilitychange", () => {
    if (visible()) {
      refreshAudit();
      refreshRules();
      refreshLeases();
      if (current === "tools") refreshInventory();
    }
  });
}

// Browser: run the page. Node (the unit tests): import the pure helpers and touch
// nothing — see the header comment on why importing this file must be side-effect free.
if (typeof document !== "undefined") { start(); }
export { lampState, backoffDelay, RECONNECT_MIN_MS, RECONNECT_MAX_MS, shouldRetire,
         HEARTBEAT_MS, STREAM_SILENT_MS, streamDownNoticeDue, STREAM_DOWN_DWELL_MS,
         STREAM_DOWN_NOTICE };
