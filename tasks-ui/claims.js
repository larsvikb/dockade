// SPDX-License-Identifier: Apache-2.0
/* The Claims view: what each agent holds now, and the claims a session left with
 * nothing after them, each with the session to resume (task-registry/DESIGN.md,
 * "Claims"). tasks.js imports this, reads the registry's claims (`refreshClaims`) while
 * it is the list's view, and hands it what it needs of the page (`claimHooks`): the read,
 * and its spelling of agent text. This imports nothing of tasks.js.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_tasks_ui_js.py).
 */
import { pollStatus, renderListStatus } from "./list-status.js";
import { fmtStamp } from "./time.js";

// How many days a claim nothing followed stays listed (`claims.LAPSED_SECONDS`; a test
// holds the two equal).
export const LAPSED_DAYS = 14;

// An agent id as the registry takes one, its kind and its session id
// (`taskdb._AGENT_RE`; a test holds the two to the same verdicts).
export const AGENT_ID_RE = /^([a-z][a-z0-9]{1,15})-([0-9A-Za-z][0-9A-Za-z_-]{5,63})$/;

// The command that resumes a session, by the kind of agent that held it: only a kind
// whose CLI resumes by the id the claim was held under. Claude Code keeps a session's
// transcript under its checkout (NOTES.md, "Claude Code puts its session id in every
// Bash call's environment"), so the command is run from there.
const RESUMES = { claude: id => `claude --resume ${id}` };

// How a lapsed claim's session is resumed, or why the page cannot say. A worker's
// claim is held under its briefing session's id, since subagents share it, so that is
// the session the command resumes. The holder is an agent's, so spelled where it is
// not an id; an id's characters are all visible.
export function resumeHint(holder, spell) {
  const id = typeof holder === "string" ? AGENT_ID_RE.exec(holder) : null;
  if (id === null) {
    return `${spell(holder).text} is not an agent id, so it names no session to resume.`;
  }
  const [, kind, session] = id;
  // Its own keys only: a kind such as `constructor` is an id the registry takes.
  const resume = Object.hasOwn(RESUMES, kind) ? RESUMES[kind] : null;
  if (resume === null) {
    return `Session ${session}, of kind ${kind}: no command to resume it is known here.`;
  }
  return `To resume it: ${resume(session)}, from the repo's checkout in the tier it `
    + "ran in. A worker's claim is held under the id of the session that briefed it, "
    + "so this resumes that session.";
}

const PHASES = { refine: "claim to refine", work: "claim to do the work" };

// The line atop a row's lines: where the task is and whose claim it was.
function whose(c, spell) {
  return [spell(c.repo).text, c.state,
          `${PHASES[c.phase] ?? "claim"} by ${spell(c.holder).text}`].join(" · ");
}

// A live claim's lines, stacked to fit a narrow window: who holds it, on which branch,
// how it goes, which paths, since and until when. Agent text spelled by `spell`.
export function liveLines(c, spell) {
  if (!c || typeof c !== "object") return [];
  const paths = (Array.isArray(c.footprint) ? c.footprint : []).map(p => spell(p).text);
  return [
    whose(c, spell),
    c.branch ? `on ${spell(c.branch).text}` : "",
    c.progress ? `progress: ${spell(c.progress).text}` : "no progress line yet",
    paths.length ? `footprint: ${paths.join(", ")}` : "",
    `taken ${fmtStamp(c.claimed_at)}, runs out ${fmtStamp(c.expires_at)}`,
  ].filter(Boolean);
}

// A lapsed claim's lines: whose it was and where, its last progress line, when it
// ended and how, and the session to resume.
export function lapsedLines(c, spell) {
  if (!c || typeof c !== "object") return [];
  const when = fmtStamp(c.lapsed_at);
  return [
    whose(c, spell),
    c.branch ? `on ${spell(c.branch).text}` : "",
    c.progress ? `last progress: ${spell(c.progress).text}` : "no progress line",
    c.ended === "broken" ? `broken by you ${when}` : `ran out ${when}`,
    resumeHint(c.holder, spell),
  ].filter(Boolean);
}

// The view's sections, each with its heading and what is in it.
export const CLAIM_SECTIONS = [
  ["live", "Live", "What each agent holds now, newest first.", liveLines],
  ["lapsed", "Lapsed",
   "Claims that ran out, or that you broke, with nothing after them: no claim since, "
   + "no hand-in, no change of state. Resuming the session that held one is often "
   + "cheaper than starting another, with the task and its own reasoning still in "
   + `context. Each stays here ${LAPSED_DAYS} days.`, lapsedLines],
];

const CLAIMS_STATUS_TEXT = {
  stale: "Could not refresh — these are the claims as last loaded and may be out of date.",
  cold: "Could not load the claims.",
  empty: `No claims here: nobody holds a task, and none ran out in the last `
    + `${LAPSED_DAYS} days with nothing after it.`,
};
export function claimsStatus(rowCount, failed, loaded) {
  return pollStatus(CLAIMS_STATUS_TEXT, rowCount, failed, loaded);
}

// ── the view ─────────────────────────────────────────────────────────────────

let claimsRepoEl, claimsEl, claimsEmpty;
let hooks = null;

// What the page hands this view: `read`, the claims read again, and `spell`, its
// spelling of agent text.
export function claimHooks(given) { hooks = given; }

// The repo the view lists, or "" for every repo.
export function claimsRepo() {
  return claimsRepoEl ? claimsRepoEl.value : "";
}

// The repo select, from the repo list's one read, as All tasks' is drawn: every repo
// first, then each by name, retired ones too, since their claims can still run out.
// The choice is kept while the repo is listed.
export function fillClaimsRepos(list) {
  const chosen = claimsRepoEl.value;
  const listed = (Array.isArray(list) ? list : []).filter(r => r && r.name);
  claimsRepoEl.replaceChildren();
  for (const r of [{ name: "" }, ...listed]) {
    const opt = document.createElement("option");
    opt.value = r.name;
    opt.textContent = r.name === "" ? "every repo"
      : r.retired ? `${r.name} (retired)` : r.name;
    claimsRepoEl.appendChild(opt);
  }
  claimsRepoEl.value = listed.some(r => r.name === chosen) ? chosen : "";
}

// Each section that has a claim in it, one row per claim: the task, opened on a click
// as a row of any list is, and the claim's lines under its title.
export function renderClaims(read, failed, loaded) {
  claimsEl.replaceChildren();
  let rows = 0;
  for (const [key, heading, about, lines] of CLAIM_SECTIONS) {
    const shown = read && Array.isArray(read[key]) ? read[key] : [];
    if (!shown.length) continue;
    rows += shown.length;
    const head = document.createElement("h2");
    const count = document.createElement("span");
    count.className = "note";
    count.textContent = `· ${shown.length}`;
    head.append(`${heading} `, count);
    const line = document.createElement("div");
    line.className = "empty";
    line.textContent = about;
    const table = document.createElement("table");
    const tbody = document.createElement("tbody");
    for (const c of shown) tbody.appendChild(claimRow(c, lines(c, hooks.spell)));
    table.appendChild(tbody);
    claimsEl.append(head, line, table);
  }
  renderListStatus(claimsEmpty, claimsStatus(rows, failed, loaded));
}

function claimRow(c, lines) {
  const tr = document.createElement("tr");
  const open = document.createElement("td");
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "group-toggle";
  btn.dataset.task = String(c.task);
  btn.textContent = `#${c.task}`;
  open.appendChild(btn);
  const td = document.createElement("td");
  const title = document.createElement("div");
  title.textContent = hooks.spell(c.title).text;
  td.appendChild(title);
  for (const text of lines) {
    const why = document.createElement("div");
    why.className = "why";
    why.textContent = text;
    td.appendChild(why);
  }
  tr.append(open, td);
  return tr;
}

export function mountClaims() {
  claimsRepoEl = document.getElementById("claims-repo");
  claimsEl = document.getElementById("claims");
  claimsEmpty = document.getElementById("claims-empty");
  claimsRepoEl.addEventListener("change", () => hooks.read());
}
