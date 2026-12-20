// SPDX-License-Identifier: Apache-2.0
/* Live tool grants as the page shows them: allowed tool asks whose grant is still
 * claimable or whose call is still running, from every SSE push's `granted` list
 * (holds._list_granted_with_cut) rather than only in the browser tab that clicked Allow.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */

import { html, setHtml } from "./dom.js";
import { leaseCountdown, leaseRemaining } from "./leases.js";
import { fmtTime } from "./time.js";

const LIVE_STATES = new Set(["waiting", "refused", "running"]);

// Only entries whose grant stands or whose call is running. Finished entries stay in
// the push briefly for the allowing tab's card (grantedStep in holds.js) and do not
// belong in this strip.
export function liveGrants(list) {
  return (Array.isArray(list) ? list : []).filter(g => g && LIVE_STATES.has(g.state));
}

// What one live grant says about its state. `ran_first` marks an ask whose call ran
// before its card: a waiting grant's result sits in gateway memory until claimed or
// lost to a restart; a refused claim discards it on the gateway's terminal answer; a
// running claim releases it rather than running the tool again.
export function grantStateText(g) {
  if (!g) return "";
  if (g.state === "waiting") {
    return `claimable until ${fmtTime(g.ends_at)}`
      + (g.ran_first
          ? " · result held by the gateway when the call ran; a gateway restart loses it"
          : "");
  }
  if (g.state === "refused") {
    return "claim refused by policy; the agent was told it is final"
      + ` · the grant stands until ${fmtTime(g.ends_at)}`
      + (g.ran_first ? " · its held result was discarded" : "");
  }
  if (g.state === "running") {
    return `claimed ${fmtTime(g.claimed_at)}`
      + (g.ran_first ? " · releasing its result" : " · call running");
  }
  return "";
}

// The heading note: how many live grants the cap left out, and whether the rows are
// only as of the last push because the stream is not live (grantedStep's `live` rule).
export function grantsNote(cut, live) {
  const parts = [];
  const n = Number(cut);
  if (Number.isFinite(n) && n > 0) {
    const whole = Math.floor(n);
    parts.push(`${whole} live ${whole === 1 ? "grant" : "grants"} not shown`);
  }
  if (!live) {
    parts.push("as of the last push");
  }
  return parts.length ? `· ${parts.join(" · ")}` : "";
}

let grantsEl, grantsTableEl, grantsEmptyEl, grantsNoteEl;
let lastCut = 0;
let hasPush = false;

function grantRow(g, nowMs) {
  const cd = g.state === "waiting" || g.state === "refused"
    ? leaseCountdown(leaseRemaining(g.ends_at, nowMs))
    : null;
  const target = g.server
    ? html`<code>${g.tool || "(unnamed tool)"}</code> on <code>${g.server}</code>`
    : html`<code>${g.tool || "(unnamed tool)"}</code>`;
  const left = cd
    ? html`<td class="lease-left${cd.urgent ? " urgent" : ""}"
          data-expires="${String(g.ends_at)}">${cd.text}</td>`
    : html`<td></td>`;
  return html`<tr>
      <td>${target}</td>
      <td class="ts">${g.client || ""}</td>
      <td class="ts">${fmtTime(g.resolved_at)}</td>
      ${left}
      <td>${grantStateText(g)}</td></tr>`;
}

export function renderGrants(list, cut, live) {
  hasPush = true;
  lastCut = Number(cut) || 0;
  const rows = liveGrants(list);
  const now = Date.now();
  setHtml(grantsEl, html`${rows.map(g => grantRow(g, now))}`);
  grantsTableEl.hidden = rows.length === 0;
  grantsEmptyEl.hidden = rows.length > 0;
  grantsEmptyEl.textContent = "none";
  grantsNoteEl.textContent = grantsNote(lastCut, live);
}

// Only the countdown cells and the heading note — the rows stay put so ticking never
// disturbs text selection or scrolling on the strip.
export function updateGrantCountdowns(live) {
  if (!hasPush) return;
  const now = Date.now();
  for (const cell of grantsEl.querySelectorAll("td.lease-left")) {
    const cd = leaseCountdown(leaseRemaining(cell.dataset.expires, now));
    cell.textContent = cd.text;
    cell.classList.toggle("urgent", cd.urgent);
  }
  grantsNoteEl.textContent = grantsNote(lastCut, live);
}

export function mountGrants() {
  grantsEl = document.getElementById("grants");
  grantsTableEl = document.getElementById("grants-table");
  grantsEmptyEl = document.getElementById("grants-empty");
  grantsNoteEl = document.getElementById("grants-note");
}
