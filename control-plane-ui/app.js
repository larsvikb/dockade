// SPDX-License-Identifier: Apache-2.0
/* dockade control-plane UI — entry module.
 *
 * Split out of index.html rather than left inline so the Content-Security-Policy can
 * say `script-src 'self'` instead of `'unsafe-inline'`, which is the difference
 * between a CSP that constrains an injection and one that merely decorates the
 * response headers.
 *
 * Each surface's pure helpers and DOM wiring live in the modules imported below;
 * `start()` wires the remaining page shell and runs only in a browser. Importing this
 * file under node must still have no side effects — if DOM work ever migrates to
 * import time, the node test fails at `import`, which is the intended alarm.
 */

import { mountAudit, refreshAudit } from "./audit.js";
import { markRulesSeen, mountRules, receiveClientClasses, refreshRules }
  from "./egress-rules.js";
import { mountGit, receiveRepoClientClasses, refreshPushRules,
         refreshRepoLeases, refreshRepoRules,
         updateRepoLeaseCountdowns } from "./git.js";
import { mountGrants, updateGrantCountdowns } from "./grants.js";
import {
  mountHolds, mountNotify, receiveHoldConfig, renderPending, renderableHolds, sweep,
  syncNotifyButton, updateCountdowns, updateGranted,
} from "./holds.js";
import { mountLeases, refreshLeases, updateLeaseCountdowns } from "./leases.js";
import {
  mountMcp, refreshServers, refreshToolRules, refreshInventory, refreshToolPins,
  updatePinCountdowns,
} from "./mcp.js";
import { mountPolicyExport } from "./policy-export.js";
import { mountSaturation, receiveSaturation, renderSaturation } from "./saturation.js";
import { connectStream, mountStream, streamUp, updateIndicators } from "./stream.js";

// ── the page ────────────────────────────────────────────────────────────────

function start() {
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
    // The inventory poll runs while the Tools or Approvals view is up, so arriving
    // on either would otherwise show whatever was last fetched — up to a poll
    // interval old, and after a long absence arbitrarily so. Asking on arrival is the
    // same reasoning as the refresh on `visibilitychange`: the stale moment to avoid
    // is the one where attention has just landed on the data.
    // The pins too: nothing polls them, and a card in the pending view is where one
    // will be written.
    if (current === "tools") { refreshInventory(); refreshToolPins(); }
    else if (current === "approvals") { refreshInventory(); }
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

  // ── desktop notifications: holds.js ───────────────────────────────────────
  mountNotify();

  // ── the pending queue's cards: holds.js ───────────────────────────────────
  mountHolds();

  // ── saturation banner: saturation.js ──────────────────────────────────────
  mountSaturation();

  // renderSaturation rides this tick too, because its emphasis decays with time
  // rather than with events: a rejection that stops being "recent" must fade on its
  // own, and the stream is silent precisely when nothing is arriving.
  // The lease countdowns ride this tick for the same reason the saturation banner
  // does: what changes is the passage of time, not an event, so nothing is going to
  // push a redraw at the moment one is needed.
  setInterval(() => {
    updateCountdowns(); updateGranted(); sweep(); renderSaturation();
    updateLeaseCountdowns(); updateRepoLeaseCountdowns();
    updateGrantCountdowns(streamUp); updatePinCountdowns();
  }, 1000);

  // ── config (the hold window behind the countdown) ─────────────────────────
  async function refreshConfig() {
    try {
      const c = await (await fetch("/api/config")).json();
      receiveHoldConfig(c);
      receiveClientClasses(true, c.client_classes);
      receiveRepoClientClasses(true, c.client_classes);
    } catch (e) {
      // No countdown, and no rule form; the cards are otherwise unaffected.
      receiveClientClasses(false);
      receiveRepoClientClasses(false);
    }
  }

  // ── the decisions view: audit.js ──────────────────────────────────────────
  mountAudit();

  // ── the Policy view: egress-rules.js ──────────────────────────────────────
  mountRules();

  // ── the live leases: leases.js ────────────────────────────────────────────
  mountLeases();

  // ── the git surface: repo rules, push rules, live repo leases: git.js ────
  mountGit();

  // ── the live tool grants: grants.js ───────────────────────────────────────
  mountGrants();

  // ── the approvals feed, reconnect, watchdog and lamp: stream.js ───────────
  mountStream({
    onOpen: () => {
      // Re-read the config on every (re)connect rather than once at load: a card can
      // only exist because this stream delivered it, so this is the earliest useful
      // moment — and a reconnect may be a restarted backend with a different window.
      refreshConfig();
    },
    onPending: d => {
      receiveSaturation(d.saturation || null);
      // Empty from a backend that predates the key: those cards keep the hedge. The
      // same for `granted`, whose cards then read "waiting for its result" and point
      // at the record at their deadline.
      renderPending(renderableHolds(d.holds), new Set(d.withdrawn || []),
                    Array.isArray(d.granted) ? d.granted : [],
                    Number(d.granted_cut) || 0);
    },
  });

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
  connectStream();
  refreshAudit();
  refreshRules();
  refreshLeases();
  refreshRepoRules();
  refreshPushRules();
  refreshRepoLeases();
  // Also here, not only on stream open: the rule form needs the client classes, and it
  // has to work while the SSE feed is down — which is exactly when an operator is most
  // likely to be writing policy by hand rather than clicking cards.
  refreshConfig();
  // Once, not polled, and not on the stream's open either: the Tools tab must load while
  // the feed is down, for the reason the line above gives. Server registration changes
  // when an operator changes it, and each action refreshes after itself. Another tab
  // can change it too, so a save or a disable fetches it again first (`freshServer`),
  // and an enable sends the row as shown, for the backend to refuse if the server has
  // been reconfigured since.
  //
  // Tool rules and pins are the same kind of state and get the same treatment. The
  // INVENTORY is not: it changes because the gateway pushed, which happens without
  // anyone touching this page, so it is the one thing in this view that is polled.
  refreshServers();
  refreshToolRules();
  refreshInventory();
  refreshToolPins();
  // Both keep polling regardless of which VIEW is showing. The rules poll is the one
  // that has to: it feeds the Policy tab's badge, which exists to report a hidden
  // view's state. (The Approvals badge needs no poll; its pending count comes from
  // the event stream.)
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
  setInterval(() => { if (visible()) refreshRepoRules(); }, 4000);
  setInterval(() => { if (visible()) refreshPushRules(); }, 4000);
  setInterval(() => { if (visible()) refreshRepoLeases(); }, 4000);
  // Gated on the VIEW as well, which the polls above deliberately are not. Of those,
  // the rules poll feeds a badge that has to report a hidden view's state; this feeds
  // the Tools view (picker, column, credential expiry) and the Approvals view (the
  // expired-credential warning on tool cards), so polling it on Audit or Policy would
  // be work with no reader. Paced to the gateway's own roster tick
  // (GATEWAY_ROSTER_INTERVAL, 10s) rather than to the four seconds the others use:
  // pushes cannot arrive faster than that, so a shorter poll could only re-fetch what
  // it already has.
  setInterval(() => {
    if (visible() && (current === "tools" || current === "approvals")) refreshInventory();
  }, 10000);
  // Refresh IMMEDIATELY on return, rather than leaving up to four seconds of
  // stale-but-unlabelled data on screen at the moment attention comes back to it.
  document.addEventListener("visibilitychange", () => {
    if (visible()) {
      refreshAudit();
      refreshRules();
      refreshLeases();
      refreshRepoRules();
      refreshPushRules();
      refreshRepoLeases();
      if (current === "tools" || current === "approvals") refreshInventory();
    }
  });
}

// Browser: run the page. Node (the free-name check): import with no side effects —
// see the header comment on why DOM work stays inside `start()`.
if (typeof document !== "undefined") { start(); }
