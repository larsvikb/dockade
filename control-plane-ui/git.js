// SPDX-License-Identifier: Apache-2.0
/* The standing repo rules, push rules and live repo leases for the git surface: what
 * creating or revoking a rule is about to do, said before the click, and the DOM wiring
 * for the Repo rules and Push rules sections on the Policy tab and the Live repo leases
 * strip on the Approvals view. The backend owns pattern normalization and validation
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
import { pushRulesStatus, repoLeasesStatus, repoRulesStatus } from "./status.js";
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

// What the operator weighs before adding a push rule, since dockade can check none of it.
// One text, shown beside the form and again in the confirm.
export const PUSH_RULE_CONDITIONS = [
  "Check that every credential a workflow holds while it runs a branch's or a PR's "
  + "code is read-only: that code can read it.",
  "Check that the write token of the repo's owner lacks GitHub's Workflows permission, "
  + "so a pushed branch cannot edit a workflow file to choose its triggers, permissions "
  + "or secrets.",
  "On a public repo a push publishes: anything a sandbox of the class can read may end "
  + "up there with nobody asked.",
];

// What "add push rule" is about to send. As in `repoRulePreview`, the backend normalizes
// the repo and refuses a bad one, an owner wildcard included, with its reason.
export function pushRulePreview(repo, clientClass) {
  const r = String(repo === null || repo === undefined ? "" : repo).trim();
  const base = { ok: false, repo: r, clientClass, text: "" };
  if (!r) return base;
  if (!clientClass) {
    return { ...base, text: "Pick the client class this rule decides for." };
  }
  return {
    ...base,
    ok: true,
    text: `A push from ${clientClass} that creates a new task-… branch in ${r} will `
      + `raise no push card. It still needs a repo rule for ${clientClass}, and an egress `
      + `rule for github.com for class git, or it can wait on those cards. If PR creation is allowed at the gateway, you are next `
      + `asked at the merge. An update of a branch, or a branch of another name, still `
      + `waits on its card.`,
  };
}

export function pushRuleConfirm(p) {
  return [p.text, ...PUSH_RULE_CONDITIONS.map(c => `- ${c}`),
          `Add the push rule for ${p.repo} from ${p.clientClass}?`].join("\n\n");
}

// For a revoke, what `maybeAddedNotice` (egress-rules.js) is for an add.
const maybeRevokedText = rule =>
  `No clear answer came back, so the ${rule} may have been revoked. Check the list of `
  + `rules before relying on either.`;

export function pushRevokePreview(rule) {
  const { repo = "", client_class: clientClass = "" } = rule || {};
  return `A push from ${clientClass} that creates a new task-… branch in ${repo} will `
    + `wait on its card again. A push already allowed still lands.`;
}

// ── DOM state, wired by mountGit() ───────────────────────────────────────────
let repoRulesEl, repoRulesEmptyEl, repoRulesCountEl,
    repoRuleFormEl, repoRulePatternEl, repoRuleActionEl, repoRuleClassEl,
    repoRuleAddEl, repoRulePreviewEl,
    pushRulesEl, pushRulesEmptyEl, pushRulesCountEl,
    pushRuleFormEl, pushRuleRepoEl, pushRuleClassEl, pushRuleAddEl, pushRulePreviewEl,
    repoLeasesEl, repoLeasesTableEl, repoLeasesEmptyEl, repoLeasesCountEl;

let repoPolicySig = null;
let repoRulesLoaded = false;
let repoRulesFailed = false;
const askRepoRules = answerOrder();
let repoRulesById = new Map();
let repoRuleNotice = null;
let clientClasses = [];
let configState = "pending";

let pushPolicySig = null;
let pushRulesLoaded = false;
let pushRulesFailed = false;
const askPushRules = answerOrder();
let pushRulesById = new Map();
let pushRuleNotice = null;

let repoLeasesLoaded = false;
let repoLeasesFailed = false;
const askRepoLeases = answerOrder();
let repoLeasesById = new Map();

function renderRepoRulesStatus(rowCount) {
  renderListStatus(repoRulesEmptyEl,
                   repoRulesStatus(rowCount, repoRulesFailed, repoRulesLoaded));
}

function renderPushRulesStatus(rowCount) {
  renderListStatus(pushRulesEmptyEl,
                   pushRulesStatus(rowCount, pushRulesFailed, pushRulesLoaded));
}

function renderRepoLeasesStatus(rowCount) {
  renderListStatus(repoLeasesEmptyEl,
                   repoLeasesStatus(rowCount, repoLeasesFailed, repoLeasesLoaded));
}

// A form with no client class to offer says why, in its preview line.
function renderClassless(previewEl, rule) {
  previewEl.hidden = configState === "pending";
  previewEl.className = "empty";
  previewEl.textContent = configState === "failed"
    ? `Could not reach the control plane, so no ${rule} can be scoped to a client `
      + `class yet.`
    : `No client classes are configured (CONTROL_CLIENT_CLASSES), so a ${rule} `
      + `written here could not decide for anyone.`;
}

function renderRepoRulePreview() {
  if (!clientClasses.length) {
    renderClassless(repoRulePreviewEl, "repo rule");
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

function renderPushRulePreview() {
  if (!clientClasses.length) {
    renderClassless(pushRulePreviewEl, "push rule");
    return;
  }
  const p = pushRulePreview(pushRuleRepoEl.value, pushRuleClassEl.value);
  pushRuleAddEl.disabled = !p.ok;
  const text = pushRuleNotice ? pushRuleNotice.text : p.text;
  pushRulePreviewEl.hidden = !text;
  pushRulePreviewEl.className =
    "empty" + ((pushRuleNotice ? pushRuleNotice.bad : p.ok) ? " wild" : "");
  pushRulePreviewEl.textContent = text;
}

function renderClassOptions(selectEl, controls) {
  const chosen = selectEl.value;
  selectEl.replaceChildren(...clientClasses.map(c => {
    const option = document.createElement("option");
    option.value = c;
    option.textContent = c;
    return option;
  }));
  if (chosen && clientClasses.includes(chosen)) selectEl.value = chosen;
  for (const el of [selectEl, ...controls]) el.disabled = !clientClasses.length;
}

export function receiveRepoClientClasses(answered, classes) {
  if (answered) {
    clientClasses = (Array.isArray(classes) ? classes : [])
      .filter(x => typeof x === "string" && x);
    configState = "ok";
  } else {
    configState = "failed";
  }
  renderClassOptions(repoRuleClassEl,
                     [repoRulePatternEl, repoRuleActionEl, repoRuleAddEl]);
  renderRepoRulePreview();
  renderClassOptions(pushRuleClassEl, [pushRuleRepoEl, pushRuleAddEl]);
  renderPushRulePreview();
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

export async function refreshPushRules() {
  let rows;
  const overtaken = askPushRules();
  try {
    const res = await fetch("/api/git/push-rules");
    if (!res.ok) throw new Error(String(res.status));
    rows = await res.json();
    if (overtaken()) return;
    setHtml(pushRulesEl, html`${rows.map(r => html`<tr>
          <td><code>${r.repo}</code></td>
          <td class="ts">${r.client_class}</td>
          <td class="ts">${r.created_at ? fmtStamp(r.created_at) : ""}</td>
          <td><button type="button" class="revoke"
                data-push-rule="${String(r.id)}">revoke</button></td></tr>`)}`);
  } catch (e) {
    if (overtaken()) return;
    pushRulesFailed = true;
    renderPushRulesStatus(pushRulesEl.rows.length);
    return;
  }
  pushRulesFailed = false;
  pushRulesLoaded = true;
  pushRulesById = new Map(rows.map(r => [String(r.id), r]));
  const sig = JSON.stringify(rows.map(r => [r.repo, r.client_class]));
  if (pushPolicySig !== null && sig !== pushPolicySig) markPolicyUnseen();
  pushPolicySig = sig;
  pushRulesCountEl.textContent =
    rows.length ? `· ${rows.length} rule${rows.length === 1 ? "" : "s"}` : "· none";
  renderPushRulesStatus(rows.length);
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
  pushRulesEl = document.getElementById("push-rules");
  pushRulesEmptyEl = document.getElementById("push-rules-empty");
  pushRulesCountEl = document.getElementById("push-rulecount");
  pushRuleFormEl = document.getElementById("push-rule-form");
  pushRuleRepoEl = document.getElementById("push-rule-repo");
  pushRuleClassEl = document.getElementById("push-rule-class");
  pushRuleAddEl = document.getElementById("push-rule-add");
  pushRulePreviewEl = document.getElementById("push-rule-preview");
  setHtml(document.getElementById("push-rule-conditions"),
          html`${PUSH_RULE_CONDITIONS.map(c => html`<li>${c}</li>`)}`);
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

  pushRulesEl.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button.revoke");
    if (!btn) return;
    const row = pushRulesById.get(btn.dataset.pushRule);
    if (!row) return;
    const rule = `push rule for ${row.repo} from ${row.client_class}`;
    if (!window.confirm(`${pushRevokePreview(row)}\n\nRevoke the ${rule}?`)) return;
    btn.disabled = true;
    let failure = null;
    try {
      const res = await fetch(
        `/api/git/push-rules/${encodeURIComponent(btn.dataset.pushRule)}/revoke`,
        { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (addAnswerLost(res, body)) failure = maybeRevokedText(rule);
      else if (!res.ok) failure = `Could not revoke: ${body.detail || res.status}`;
    } catch (e) {
      failure = maybeRevokedText(rule);
    }
    if (failure) {
      window.alert(failure);
      btn.disabled = false;
    }
    refreshPushRules();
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

  for (const el of [pushRuleRepoEl, pushRuleClassEl]) {
    for (const change of ["input", "change"]) {
      el.addEventListener(change, () => {
        pushRuleNotice = null;
        renderPushRulePreview();
      });
    }
  }

  pushRuleFormEl.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const p = pushRulePreview(pushRuleRepoEl.value, pushRuleClassEl.value);
    if (!p.ok) return;
    if (!window.confirm(pushRuleConfirm(p))) return;
    pushRuleAddEl.disabled = true;
    const sentRule = `push rule for ${p.repo} from ${p.clientClass}`;
    try {
      const res = await fetch("/api/git/push-rules", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ repo: p.repo, client_class: p.clientClass }),
      });
      const body = await res.json().catch(() => ({}));
      if (addAnswerLost(res, body)) {
        pushRuleNotice = maybeAddedNotice(sentRule);
      } else if (!res.ok) {
        pushRuleNotice = {
          bad: true,
          text: `Not added: ${body.detail || `the control plane answered ${res.status}`}`,
        };
      } else if (body.created === false) {
        pushRuleNotice = {
          bad: false,
          text: `A push rule for ${body.repo} from ${body.client_class} already stood; `
              + `nothing was written.`,
        };
      } else {
        pushRuleNotice = {
          bad: false,
          text: `Added the push rule for ${body.repo} from ${body.client_class}.`,
        };
        pushRuleRepoEl.value = "";
      }
    } catch (e) {
      pushRuleNotice = maybeAddedNotice(sentRule);
    }
    pushRuleAddEl.disabled = false;
    renderPushRulePreview();
    refreshPushRules();
    refreshAudit();
  });
}
