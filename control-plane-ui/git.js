// SPDX-License-Identifier: Apache-2.0
/* The standing repo rules and live repo leases for the git surface: what creating or
 * revoking a repo rule is about to do, said before the click, and the DOM wiring for
 * the Repo rules section on the Policy tab and the Live repo leases strip on the
 * Approvals view. The backend owns pattern normalization and validation
 * (policy._normalize_repo_pattern); this page sends what the operator typed and
 * reports the stored pattern or the refusal detail verbatim.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */

import { refreshAudit } from "./audit.js";
import { html, setHtml } from "./dom.js";
import { addAnswerLost, allowDecidesNothing, markPolicyUnseen, maybeAddedNotice }
  from "./egress-rules.js";
import { leaseCountdown, leaseRemaining } from "./leases.js";
import { answerOrder, renderListStatus } from "./list-status.js";
import { shortActor } from "./provenance.js";
import { repoLeasesStatus, repoRulesStatus } from "./status.js";
import { fmtStamp } from "./time.js";

// What revoking a repo rule is about to do, for the confirm step — and whether it is
// the safe direction or the dangerous one. Repo rules have no seed file and no edit,
// so every rule here is revocable; revoking a block loosens policy (taking a denial
// away), hedged because another rule or a live lease may still decide the fetches.
export function repoRevokePreview(rule) {
  const pattern = (rule && rule.pattern) || "";
  const action = (rule && rule.action) || "";
  // Unknown action is treated as the dangerous direction, matching revokePreview.
  const loosening = action !== "allow";
  return {
    allowed: true,
    pattern,
    danger: loosening,
    text: loosening
      ? `Fetches of ${pattern} will no longer be blocked by this rule. Unless `
        + `another rule or a live lease decides them, they will be held for approval `
        + `— and can then be allowed.`
      : `Fetches of ${pattern} will no longer be allowed by this rule. Unless `
        + `another rule or a live lease decides them, they will be held for approval.`,
  };
}

// What "+ add repo rule" is about to send, for the live preview and confirm step.
// Deliberately does NOT mirror policy._normalize_repo_pattern: the backend normalizes
// and refuses bad patterns with its reason, and the create answer echoes the stored
// pattern. Only empty input, missing client class, and the `/*` wildcard warning are
// handled here.
export function repoRulePreview(pattern, action, clientClass) {
  const p = String(pattern === null || pattern === undefined ? "" : pattern).trim();
  const verb = action === "allow" ? "allow" : "block";
  const wild = p.endsWith("/*");
  const base = { ok: false, pattern: p, verb, clientClass, wild, danger: false,
                 text: "" };
  if (!p) return base;
  if (!clientClass) {
    return { ...base, text: "Pick the client class this rule decides for." };
  }
  const subject = wild
    ? `${p} — every repo under that owner, including ones that have never been `
      + `requested —`
    : p;
  return {
    ...base,
    ok: true,
    danger: verb === "allow",
    text: verb === "allow"
      ? `Fetches from ${clientClass} of ${subject} will be allowed immediately, `
        + `without being held for approval (unless a block covering them denies them `
        + `first — a block outranks an allow).`
      : `Fetches from ${clientClass} of ${subject} will be denied immediately, `
        + `without being held for approval.`,
  };
}

// The notice for a 201 from `POST /api/git/rules`, quoting the pattern the backend
// stored and its `landing` sentence. Marked bad, as `addedNotice`'s is, for an allow
// that a wider block leaves deciding nothing (`allowDecidesNothing`, egress-rules.js).
export function repoAddedNotice(body) {
  const b = body || {};
  return {
    bad: allowDecidesNothing(b),
    text: `Added the ${b.action} repo rule ${b.pattern} for ${b.client_class}.`
        + (b.landing ? ` Now, ${b.landing}.` : ""),
  };
}

// ── DOM state, wired by mountGit() ───────────────────────────────────────────
let repoRulesEl, repoRulesEmptyEl, repoRulesCountEl,
    repoRuleFormEl, repoRulePatternEl, repoRuleActionEl, repoRuleClassEl,
    repoRuleAddEl, repoRulePreviewEl,
    repoLeasesEl, repoLeasesTableEl, repoLeasesEmptyEl, repoLeasesCountEl;

let repoPolicySig = null;
let repoRulesLoaded = false;
let repoRulesFailed = false;
const askRepoRules = answerOrder();
let repoRulesById = new Map();
let repoRuleNotice = null;
let clientClasses = [];
let configState = "pending";

let repoLeasesLoaded = false;
let repoLeasesFailed = false;
const askRepoLeases = answerOrder();
let repoLeasesById = new Map();

function renderRepoRulesStatus(rowCount) {
  renderListStatus(repoRulesEmptyEl,
                   repoRulesStatus(rowCount, repoRulesFailed, repoRulesLoaded));
}

function renderRepoLeasesStatus(rowCount) {
  renderListStatus(repoLeasesEmptyEl,
                   repoLeasesStatus(rowCount, repoLeasesFailed, repoLeasesLoaded));
}

function renderRepoRulePreview() {
  if (!clientClasses.length) {
    repoRulePreviewEl.hidden = configState === "pending";
    repoRulePreviewEl.className = "empty";
    repoRulePreviewEl.textContent = configState === "failed"
      ? "Could not reach the control plane, so no repo rule can be scoped to a "
        + "client class yet."
      : "No client classes are configured (CONTROL_CLIENT_CLASSES), so a repo rule "
        + "written here could not decide for anyone.";
    return;
  }
  const p = repoRulePreview(repoRulePatternEl.value, repoRuleActionEl.value,
                            repoRuleClassEl.value);
  repoRuleAddEl.disabled = !p.ok;
  const text = repoRuleNotice ? repoRuleNotice.text : p.text;
  repoRulePreviewEl.hidden = !text;
  repoRulePreviewEl.className =
    "empty" + ((repoRuleNotice ? repoRuleNotice.bad : (p.danger || p.wild))
      ? " wild" : "");
  repoRulePreviewEl.textContent = text;
}

function renderRepoClassOptions() {
  const chosen = repoRuleClassEl.value;
  repoRuleClassEl.replaceChildren(...clientClasses.map(c => {
    const option = document.createElement("option");
    option.value = c;
    option.textContent = c;
    return option;
  }));
  if (chosen && clientClasses.includes(chosen)) repoRuleClassEl.value = chosen;
  const usable = clientClasses.length > 0;
  for (const el of [repoRulePatternEl, repoRuleActionEl, repoRuleClassEl,
                    repoRuleAddEl]) {
    el.disabled = !usable;
  }
  renderRepoRulePreview();
}

export function receiveRepoClientClasses(answered, classes) {
  if (answered) {
    clientClasses = (Array.isArray(classes) ? classes : [])
      .filter(x => typeof x === "string" && x);
    configState = "ok";
  } else {
    configState = "failed";
  }
  renderRepoClassOptions();
}

export async function refreshRepoRules() {
  let rows;
  const overtaken = askRepoRules();
  try {
    const res = await fetch("/api/git/rules");
    if (!res.ok) throw new Error(String(res.status));
    rows = await res.json();
    if (overtaken()) return;
    setHtml(repoRulesEl, html`${rows.map(r => {
      const wild = (r.pattern || "").endsWith("/*");
      return html`<tr>
          <td><span class="tag ${r.action}">${r.action}</span></td>
          <td><code>${r.pattern}</code></td>
          <td class="${wild ? "wild" : "ts"}">${r.scope}</td>
          <td class="ts">${r.client_class || ""}</td>
          <td class="ts">${r.source}</td>
          <td class="ts">${r.created_at ? fmtStamp(r.created_at) : ""}</td>
          <td><button type="button" class="revoke"
                data-repo-rule="${String(r.id)}">revoke</button></td></tr>`;
    })}`);
  } catch (e) {
    if (overtaken()) return;
    repoRulesFailed = true;
    renderRepoRulesStatus(repoRulesEl.rows.length);
    return;
  }
  repoRulesFailed = false;
  repoRulesLoaded = true;
  repoRulesById = new Map(rows.map(r => [String(r.id), r]));
  const sig = JSON.stringify(
    rows.map(r => r.action + " " + r.pattern + " " + (r.client_class || "")));
  if (repoPolicySig !== null && sig !== repoPolicySig) {
    markPolicyUnseen();
  }
  repoPolicySig = sig;
  repoRulesCountEl.textContent =
    rows.length ? `· ${rows.length} rule${rows.length === 1 ? "" : "s"}` : "· none";
  renderRepoRulesStatus(rows.length);
}

export async function refreshRepoLeases() {
  let rows;
  const overtaken = askRepoLeases();
  try {
    const res = await fetch("/api/git/leases");
    if (!res.ok) throw new Error(String(res.status));
    rows = await res.json();
    if (overtaken()) return;
    const now = Date.now();
    setHtml(repoLeasesEl, html`${rows.map(r => {
      const cd = leaseCountdown(leaseRemaining(r.expires_at, now));
      return html`<tr>
          <td><code>${r.repo}</code></td>
          <td class="ts">${r.client_class || ""}</td>
          <td class="lease-left${cd.urgent ? " urgent" : ""}"
              data-expires="${String(r.expires_at)}">${cd.text}</td>
          <td class="actor" title="${r.granted_by || ""}"
            >${shortActor(r.granted_by)}</td>
          <td><button type="button" class="revoke"
                data-repo-lease="${String(r.id)}">revoke</button></td></tr>`;
    })}`);
  } catch (e) {
    if (overtaken()) return;
    repoLeasesFailed = true;
    renderRepoLeasesStatus(repoLeasesEl.rows.length);
    return;
  }
  repoLeasesFailed = false;
  repoLeasesLoaded = true;
  repoLeasesById = new Map(rows.map(r => [String(r.id), r]));
  repoLeasesCountEl.textContent = rows.length ? `· ${rows.length} live` : "";
  repoLeasesTableEl.hidden = rows.length === 0;
  renderRepoLeasesStatus(rows.length);
}

export function updateRepoLeaseCountdowns() {
  const now = Date.now();
  for (const cell of repoLeasesEl.querySelectorAll("td.lease-left")) {
    const cd = leaseCountdown(leaseRemaining(cell.dataset.expires, now));
    cell.textContent = cd.text;
    cell.classList.toggle("urgent", cd.urgent);
  }
}

export function mountGit() {
  repoRulesEl = document.getElementById("repo-rules");
  repoRulesEmptyEl = document.getElementById("repo-rules-empty");
  repoRulesCountEl = document.getElementById("repo-rulecount");
  repoRuleFormEl = document.getElementById("repo-rule-form");
  repoRulePatternEl = document.getElementById("repo-rule-pattern");
  repoRuleActionEl = document.getElementById("repo-rule-action");
  repoRuleClassEl = document.getElementById("repo-rule-class");
  repoRuleAddEl = document.getElementById("repo-rule-add");
  repoRulePreviewEl = document.getElementById("repo-rule-preview");
  repoLeasesEl = document.getElementById("repo-leases");
  repoLeasesTableEl = document.getElementById("repo-leases-table");
  repoLeasesEmptyEl = document.getElementById("repo-leases-empty");
  repoLeasesCountEl = document.getElementById("repo-leasecount");

  // Revoke asks first, naming the direction as egress rule revoke does; no body is
  // sent because repo rules have no edit route.
  repoRulesEl.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button.revoke");
    if (!btn) return;
    const row = repoRulesById.get(btn.dataset.repoRule);
    if (!row) return;
    const p = repoRevokePreview(row);
    if (!p.allowed) return;
    if (!window.confirm(`${p.text}\n\nRevoke ${p.pattern}?`)) return;
    btn.disabled = true;
    try {
      const res = await fetch(
        `/api/git/rules/${encodeURIComponent(btn.dataset.repoRule)}/revoke`,
        { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        window.alert(`Could not revoke: ${body.detail || res.status}`);
        btn.disabled = false;
        return;
      }
    } catch (e) {
      window.alert("Could not revoke: the control plane is unreachable.");
      btn.disabled = false;
      return;
    }
    refreshRepoRules();
    refreshAudit();
  });

  // Live repo leases revoke with no confirm, matching egress leases.
  repoLeasesEl.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button.revoke");
    if (!btn) return;
    const row = repoLeasesById.get(btn.dataset.repoLease);
    if (!row) return;
    btn.disabled = true;
    try {
      const res = await fetch(
        `/api/git/leases/${encodeURIComponent(btn.dataset.repoLease)}/revoke`,
        { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        window.alert(res.status === 404
          ? "That lease is already gone — it expired or was revoked elsewhere."
          : `Could not revoke: ${body.detail || res.status}`);
        btn.disabled = false;
        refreshRepoLeases();
        return;
      }
    } catch (e) {
      window.alert("Could not revoke: the control plane is unreachable.");
      btn.disabled = false;
      return;
    }
    refreshRepoLeases();
    refreshAudit();
  });

  for (const el of [repoRulePatternEl, repoRuleActionEl, repoRuleClassEl]) {
    el.addEventListener("input", () => {
      repoRuleNotice = null;
      renderRepoRulePreview();
    });
    el.addEventListener("change", () => {
      repoRuleNotice = null;
      renderRepoRulePreview();
    });
  }

  repoRuleFormEl.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const p = repoRulePreview(repoRulePatternEl.value, repoRuleActionEl.value,
                              repoRuleClassEl.value);
    if (!p.ok) return;
    if (!window.confirm(
      `${p.text}\n\nAdd this ${p.verb} repo rule for ${p.pattern}?`)) return;
    repoRuleAddEl.disabled = true;
    const sentRule = `${p.verb} repo rule ${p.pattern} for ${p.clientClass}`;
    try {
      const res = await fetch("/api/git/rules", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ pattern: p.pattern, action: p.verb,
                               client_class: p.clientClass }),
      });
      const body = await res.json().catch(() => ({}));
      if (addAnswerLost(res, body)) {
        repoRuleNotice = maybeAddedNotice(sentRule);
      } else if (!res.ok) {
        repoRuleNotice = {
          bad: true,
          text: `Not added: ${body.detail || `the control plane answered ${res.status}`}`,
        };
      } else if (body.created === false) {
        repoRuleNotice = {
          bad: false,
          text: `${body.pattern} was already a standing ${body.action} repo rule `
              + `for ${body.client_class}; nothing was written.`,
        };
      } else {
        repoRuleNotice = repoAddedNotice(body);
        repoRulePatternEl.value = "";
      }
    } catch (e) {
      repoRuleNotice = maybeAddedNotice(sentRule);
    }
    repoRuleAddEl.disabled = false;
    renderRepoRulePreview();
    refreshRepoRules();
    refreshAudit();
  });
}
