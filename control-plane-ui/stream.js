// SPDX-License-Identifier: Apache-2.0
/* The approvals SSE stream, its bounded reconnect, silence watchdog, outage notice,
 * and the traffic-light lamp and favicon they drive. Pure helpers sit at the top;
 * below them, the DOM and stream state, which `mountStream` wires when `start()`
 * calls it.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */

import { notifyState, raiseNotice } from "./holds.js";

// Which traffic-light lamp is lit. RED is the stream being down, not a denial:
// being blind is worth more alarm than being busy, because a hold nobody sees
// default-denies when CONTROL_HOLD_TIMEOUT elapses.
export function lampState(streamUp, pendingCount) {
  return !streamUp ? "red" : pendingCount ? "amber" : "green";
}

// Reconnect delay for the approvals stream: doubling from 1s, capped at 30s.
// No jitter on purpose — jitter exists to de-synchronise a fleet of clients, and
// this page has exactly one operator, so determinism is worth more than herd
// avoidance (and makes the delay assertable).
export const RECONNECT_MIN_MS = 1000;
export const RECONNECT_MAX_MS = 30000;
export function backoffDelay(attempt) {
  return Math.min(RECONNECT_MIN_MS * 2 ** Math.max(0, attempt), RECONNECT_MAX_MS);
}

// The server's heartbeat interval: STREAM_TICK_S in api_approvals.py, held equal by a
// test. A healthy stream sends an event at least this often.
export const HEARTBEAT_MS = 1000;
// How long the stream may be silent before the watchdog retires the connection. A
// slow legitimate tick is the sleep plus a payload build that takes holds._LOCK twice,
// each able to wait out the store's 5 s busy timeout: 11 s. Past this, holds are
// stalled too, so red is honest.
export const STREAM_SILENT_MS = 15 * HEARTBEAT_MS;
// Whether the watchdog retires the current connection: one is outstanding (open, or
// the browser's own retry) and nothing was heard from it, or since connecting, for
// STREAM_SILENT_MS. With no connection outstanding a retry is already pending, and
// acting would postpone it. Times are monotonic milliseconds.
export function shouldRetire(lastHeard, now, outstanding) {
  return outstanding && now - lastHeard >= STREAM_SILENT_MS;
}

// How long the stream may stay down before the page raises a desktop notice saying it
// cannot see approvals. Counted from a 502 (the relay while the backend restarts),
// backoffDelay retries at 1, 3, 7, 15 and 31 s and then at 61 s: a restart the 31 s
// retry rides out never notifies, and an outage still standing after it is reported
// 16 s before the 61 s retry could end it.
export const STREAM_DOWN_DWELL_MS = 45 * 1000;
// The notice. Its tag is no approval id (those are hex), so it and a hold's notice
// never replace each other.
export const STREAM_DOWN_NOTICE = {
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
export function streamDownNoticeDue(permission, streamUp, downSince, now, raised) {
  return permission === "granted" && !streamUp && !raised
    && now - downSince >= STREAM_DOWN_DWELL_MS;
}

// A traffic light whose three lamps map onto the three states that matter (see
// lampState). All three keep their OWN colour at every state and only the
// brightness moves: with the inactive lamps greyed out the icon is a dark
// rectangle carrying one small coloured dot and stops reading as a traffic light
// at 16px, which is the size that actually matters. The cost is honest —
// dim-to-bright is a weaker peripheral signal than grey-to-colour, so the `(n)`
// title prefix does most of the work of catching the eye in a background tab.
export const LAMP_DIM = 0.26;
export const LAMPS = [["red", 9, "#d1242f"], ["amber", 16, "#d29922"],
               ["green", 23, "#2ea043"]];

export function faviconURI(state) {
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

// ── stream state and indicators ───────────────────────────────────────────
let conn, favicon;
export let streamUp = false; // is the SSE feed actually delivering?
let pendingCount = 0;        // approvals waiting on a human
let faviconState = null;
let downSince = 0;
let downNotice = null;
let downRaised = false;
let es = null;
let attempt = 0;
let retryTimer = null;
// When the stream was last heard from, or when it was opened if not since: what the
// watchdog measures silence from. performance.now(), not Date.now(), so a wall-clock
// step cannot fake or hide a silence.
let lastHeard = 0;
let onOpenHandler = null;
let onPendingHandler = null;

export function setPendingCount(n) { pendingCount = n; }

export function updateIndicators() {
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

// The stream-down notice (`streamDownNoticeDue`), kept out of holds.js's `notices`
// so that no hold's leaving closes it. `downSince` is when the stream last went
// down, set on the edge only, so an error repeated while down does not restart the
// dwell; the stream starts down, so a page that never reaches it notifies too.
// `downRaised` holds until the stream is heard: one notice per outage. A stream
// heard for a moment at least once a dwell never notifies, each hearing ending the
// outage.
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
  // Defensive: connectStream() clears it too, and nothing arms one while one is pending.
  clearTimeout(retryTimer);
  const delay = backoffDelay(attempt++);
  setConn(`${why} — retrying in ${Math.round(delay / 1000)}s`, "down");
  retryTimer = setTimeout(connectStream, delay);
}

export function connectStream() {
  clearTimeout(retryTimer);
  // Defensive: its callers find es null (first load) or closed (the retry).
  if (es) es.close();
  es = new EventSource("/approvals/stream");
  lastHeard = performance.now();
  es.onopen = () => {
    setConn("connecting…", "down");
    onOpenHandler();
  };
  es.addEventListener("heartbeat", heard);
  es.addEventListener("pending", e => {
    heard();
    onPendingHandler(JSON.parse(e.data));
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

export function mountStream({ onOpen, onPending }) {
  conn = document.getElementById("conn");
  favicon = document.getElementById("favicon");
  onOpenHandler = onOpen;
  onPendingHandler = onPending;
  downSince = performance.now();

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
}
