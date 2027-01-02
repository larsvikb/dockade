// SPDX-License-Identifier: Apache-2.0
// The tasks UI's upstream, faked: its own `/running` and the registry's operator API
// behind its relay (tasks-ui/app.py). As backend.js for the approval page, nothing here
// has to be what the registry would answer, only reach the branch it exists for. Agent
// text carries the characters the page must spell out: U+202E reverses what follows
// it, U+200B is nothing at all, U+FE0F rides after an emoji.

import { NOW_MS } from "./backend.js";

const NOW = NOW_MS / 1000;
const RLO = "\u202E";
const ZWSP = "\u200B";
// As `operator_moves.PAGE`: how many entries a page of a task's history holds.
const PAGE = 50;

// The repo list, sorted by name as `reads.repos` reads it, which the Repos view's writes
// change. The open tasks below are listed under whatever the first of them is named now
// (`home`), so a rename of it keeps its tasks.
let REPOS = [
  { name: "dockade", remote: null, retired: false },
  { name: "old-repo", remote: null, retired: true },
];
let home = "dockade";

const claim = {
  holder: "claude-3f2a9c1e-0000-4000-8000-000000000001", branch: "tasks-ui",
  expires_at: NOW + 3600, footprint: ["tasks-ui/app.py", `docs${ZWSP}/x.md`],
  progress: "Relay done.\nPage next.",
};

const TASKS = [
  { id: 3, title: `Split the UI ${RLO}gnp.exe`, state: "open", ready: true,
    severity: "medium", kind: "improvement", claim, notes_total: 2 },
  { id: 2, title: "Back up the store", state: "open", blocked: true, kind: "finding",
    notes_total: 0 },
  { id: 1, title: "Plain one", state: "open", notes_total: 0 },
];

const PLAN = {
  id: 2, task: 3, task_revision: 3, author: "claude-3f2a9c1e", at: NOW - 7200,
  approach: `Relay first, then the page.\nKeep ${RLO}it small.`,
  footprint: ["tasks-ui/app.py", `tasks-ui/tasks${ZWSP}.js`],
  tests: "The relay table; the page under node.", out_of_scope: "None.",
  risks: "A route the page calls and the relay refuses.", review_rounds: 2,
  review_verdict: "Passes.", decisions: [], superseded_at: null,
};
// Plans with decisions for the operator: a single-choice one and a multi-select one,
// an option of which hides a character. Task 9's and task 10's; plan 7 replaces task
// 10's once it is sent back, and plan 8 that.
function option(label, meaning, assumed) { return { label, meaning, assumed }; }
const HOLD = {
  question: `Hold infra traffic, or ${RLO}deny it?`,
  why: "The design names both and picks neither.", multi_select: false,
  options: [option("Hold", "The operator answers each request.", true),
            option("Deny", "Refused outright, nobody asked.", false)],
};
const LOGS = {
  question: "Which logs keep a rotation?", why: "A retention question.",
  multi_select: true,
  options: [option("Audit", "The audit log.", true),
            option("Access", "The access log.", true),
            option(`Debug${ZWSP}`, "The debug log, which is large.", false)],
};
const decidedPlan = (id, at, decisions) => ({
  ...PLAN, id, task_revision: 1, at, review_rounds: 3, decisions,
  approach: `Rotate the keys in place.\nPlan ${id}.`,
});
const DECIDED_PLANS = { 4: decidedPlan(4, NOW - 5000, [HOLD, LOGS]),
                        5: decidedPlan(5, NOW - 4500, [HOLD, LOGS]),
                        7: decidedPlan(7, NOW, [HOLD]),
                        8: decidedPlan(8, NOW, [LOGS]),
                        10: { ...decidedPlan(10, NOW - 8000, [HOLD]),
                              approved_at: NOW - 7800 },
                        11: { ...decidedPlan(11, NOW - 8000, [HOLD]),
                              approved_at: NOW - 7800 } };
// What plan 2 replaced: another approach, one path fewer, the risks spaced otherwise.
// Plan 2 as the open and landing tasks' reads show it, handed in and approved before
// task 3 opened; the refined tasks sharing it read it unapproved and later, so the
// scenario approves them.
const APPROVED = { ...PLAN, at: NOW - 86200, approved_at: NOW - 86000 };
const OLDER_PLAN = {
  ...PLAN, id: 1, task_revision: 1, at: NOW - 80000, review_rounds: 1,
  approach: "Everything in one change.", footprint: ["tasks-ui/app.py"],
  risks: "A route the page calls and  the relay refuses.", superseded_at: NOW - 76000,
};

// A task's notes as a read of it carries them: visible ones only, its latest few.
const STARTED = { id: 10, task: 3, author: "claude-3f2a9c1e", at: NOW - 3000,
                  text: "Started.", for_operator: true, handled: true, hidden: false,
                  move: null, reply_to: null };
const HIDDEN = { id: 11, task: 3, author: "operator", at: NOW - 2000,
                 text: `Hidden ${RLO}one`, for_operator: false, handled: false,
                 hidden: true, move: null, reply_to: 10 };
const ANSWER = { id: 12, task: 3, author: "operator", at: NOW - 900, text: "Seen.",
                 for_operator: false, handled: false, hidden: false, move: null,
                 reply_to: 10 };
// Notes flagged for the operator and not handled: two on task 3, one each on 6 and 8.
function flaggedNote(id, task, at, text) {
  return { id, task, author: "claude-3f2a9c1e", at, text, for_operator: true,
           handled: false, hidden: false, move: null, reply_to: null };
}
const ASKED = flaggedNote(13, 3, NOW - 500, `Is the relay ${RLO}right?`);
const BLOCKED = flaggedNote(14, 3, NOW - 400, `Blocked on the store${ZWSP}.`);
const ON_REFINED = flaggedNote(15, 6, NOW - 300, "Plan 2 or plan 1?");
const ON_SECOND = flaggedNote(16, 8, NOW - 200, "Ready when you are.");
// And one on task 7, which the operator deferred: it waits with it, out of the inbox.
const ON_PARKED = flaggedNote(17, 7, NOW - 100, "Still wanted later?");

const TASK = {
  ...TASKS[0], repo: "dockade", revision: 4, created_at: NOW - 86400,
  updated_at: NOW - 600,
  body: `Build the page.\nThen ${RLO}the rest${ZWSP}.\nAn emoji: \u2764\uFE0F`,
  parent: { id: 1, title: "Plain one", state: "proposed" },
  children: [{ id: 4, title: "Child", state: "closed" },
             { id: 5, title: `Landing ${RLO}one`, state: "landing" }],
  blockers: [{ id: 2, title: "Back up the store", state: "open" }],
  plan: APPROVED, answers: [], notes: [STARTED, ANSWER, ASKED, BLOCKED],
};

// Task 1 went back to proposed: its plan is the superseded one, and task 3 its child.
// Task 2 was opened with no plan. A parent, a child or a blocker is named with the title
// and state of its own record; task 4, a child of task 3, has none.
const SENT_BACK = { ...TASKS[2], state: "proposed", ready: false, repo: "dockade",
                    revision: 6, created_at: NOW - 90000,
                    updated_at: NOW - 76000, body: "Plain.",
                    children: [{ id: 3, title: TASKS[0].title, state: "open" }],
                    blockers: [], plan: OLDER_PLAN, notes: [] };
const UNPLANNED = { ...TASKS[1], repo: "dockade", revision: 1, created_at: NOW - 5000,
                    updated_at: NOW - 5000, body: "Back it up.", children: [],
                    blockers: [], plan: null, notes: [] };
const PARKED = { ...UNPLANNED, id: 7, title: "Parked one", state: "deferred",
                 ready: false, blocked: false, kind: null, revision: 3,
                 notes: [ON_PARKED] };

// Task 6 waits for triage with a plan that replaced another, and task 8 behind it with
// its first; task 5 to land, its claim ended.
const REFINED = { ...TASK, id: 6, title: "Refined one", state: "refined", ready: false,
                  claim: null, revision: 7, parent: null, children: [], blockers: [],
                  plan: PLAN, notes: [] };
const LANDING = { ...REFINED, id: 5, title: `Landing ${RLO}one`, state: "landing",
                  revision: 9, plan: APPROVED,
                  parent: { id: 3, title: TASKS[0].title, state: "open" } };
const SECOND = { ...REFINED, id: 8, title: "Second refined", revision: 2 };
// Tasks 9 and 10 wait for triage with decisions to answer.
const DECIDED = { ...REFINED, id: 9, title: "Decided one", revision: 3,
                  plan: DECIDED_PLANS[4] };
const SECOND_DECIDED = { ...REFINED, id: 10, title: "Second decided", revision: 3,
                         plan: DECIDED_PLANS[5] };
// The spec edit's: task 11 refined at its plan's revision, so an edit is what makes the
// plan lag; task 12 open and claimed, its body's line ends CR LF, as a write straight
// to the registry could store them.
const FRESH_PLAN = { ...PLAN, id: 9, task: 11, task_revision: 2, at: NOW - 1000 };
const FRESH = { ...REFINED, id: 11, title: "Fresh refined", revision: 2,
                severity: "low", kind: "question", body: "Rotate the keys.",
                plan: FRESH_PLAN };
const CRLF = { ...UNPLANNED, id: 12, title: "Line ends", state: "open", blocked: false,
               severity: "medium", kind: "finding", revision: 5, claim,
               body: "First line.\r\nSecond line.\r\n" };

// The task page's controls in the states the tasks above leave out, each opened only
// by its URL, in no list: task 14 closed and task 15 refined, each with a plan answered
// as assumed; tasks 16 and 17 deferred with a plan of no decisions, plan 12 approved and
// plan 13 handed in after an approve of plan 3 and never approved itself.
const answeredAsAssumed = plan => [{ plan: plan.id, decision: 0, question: HOLD.question,
                                     options: [{ position: 0, label: "Hold",
                                                 meaning: HOLD.options[0].meaning }],
                                     other: null, author: "operator", at: plan.at + 100 }];
const CLOSED_ANSWERED = { ...REFINED, id: 14, title: "Closed answered", state: "closed",
                          revision: 6, plan: DECIDED_PLANS[10],
                          answers: answeredAsAssumed(DECIDED_PLANS[10]), notes: [] };
const REFINED_ANSWERED = { ...REFINED, id: 15, title: "Refined answered", revision: 5,
                           plan: DECIDED_PLANS[11],
                           answers: answeredAsAssumed(DECIDED_PLANS[11]), notes: [] };
const APPROVED_PLAN = { ...PLAN, id: 12, task: 16, task_revision: 2, at: NOW - 7000,
                        approved_at: NOW - 6800 };
const UNAPPROVED_PLAN = { ...PLAN, id: 13, task: 17, task_revision: 5, at: NOW - 6000 };
const SHELVED_APPROVED = { ...REFINED, id: 16, title: "Shelved approved",
                           state: "deferred", revision: 4, plan: APPROVED_PLAN, notes: [] };
const SHELVED_UNAPPROVED = { ...REFINED, id: 17, title: "Shelved unapproved",
                             state: "deferred", revision: 7, plan: UNAPPROVED_PLAN,
                             notes: [] };

// Task 18, refined and opened only by its URL, is written in markdown in every field the
// detail draws as markdown: each construct of the subset carries a hidden character,
// beside a link, an image, an HTML tag and comment, an ASCII info string, closing
// hashes, a list numbered 1, 2, 5 and a CR LF, which are drawn as typed. Its plan 21
// replaced plan 20, so its plan opens whole, with what changed a toggle away; its
// note's headings are an h2 the
// page's own rule would capitalise and an h3 reading as the detail's "Plan", and its two
// items, a blank line apart, are two lists. An option's label holds a heading and an
// item, which a label, drawn inline, draws as typed.
export const MD_BODY = [
  `## Head${RLO}ing ##`,
  "",
  `A *em${ZWSP}* and **strong** and \`co${RLO}de\`, a [link](https://example.invalid/x).`,
  "![img](https://example.invalid/i.png) <img src=\"https://example.invalid/j.png\"> "
    + `<!-- a ${ZWSP}comment -->`,
  "",
  `- bul${ZWSP}let`,
  "  - nested",
  "1. one",
  "2. two",
  `5. five${RLO}`,
  "",
  `\`\`\`sh${ZWSP}`,
  `echo ${RLO}hi`,
  "```",
  "~~~ ascii-info",
  "plain",
  "~~~",
  "Line with CR LF\r",
  "end",
].join("\n");
const MD_DECISION = {
  question: `**Which** store${RLO}?`, why: "Because `x`.", multi_select: false,
  options: [option("`sqlite`", "*Small*.", true),
            option("# not a heading\n- nor a list", "- a\n- b", false)],
};
const MD_PLAN = {
  ...PLAN, id: 21, task: 18, task_revision: 2, at: NOW - 2500, review_rounds: 1,
  approach: `### Plan\nKeep \`x${ZWSP}\` and *y*.`, footprint: ["tasks-ui/*.js"],
  tests: "- one\n- two", out_of_scope: "None.", risks: "**None** known.",
  review_verdict: "Passes.", decisions: [MD_DECISION],
};
const MD_EARLIER = { ...MD_PLAN, id: 20, at: NOW - 2800, approach: "Keep it.",
                     superseded_at: NOW - 2500 };
export const MD_NOTE = "## lower_case\n### Plan\nSee *this*.\n- x\n\n- y";
const MD_TASK = { ...REFINED, id: 18, title: "Markdown one", revision: 2, body: MD_BODY,
                  plan: MD_PLAN, notes: [] };

// Task 20, refined, opened only by its URL, has a body as long as the spec the operator
// rewrote by hand: thousands of characters of numbered points with bold lead-ins,
// quoted notes and nested items, beside text that looks like HTML, a hidden character
// and a name far wider than a phone with nowhere to break. The spec editor's tests
// edit it.
const longPoint = n => [
  `${n}. **Point ${n}.** `
    + "The relay keeps what the page sends as it is, and the page says what it sent. "
      .repeat(4).trim(),
  "",
  `> Note ${n}: a quoted note, with **bold** that the detail draws as typed.`,
  "",
  "   - a nested item with `code` and *emphasis*",
  "",
].join("\n");
export const LONG_BODY = [
  "## What happened",
  "",
  "Text that looks like markup: <script>alert(1)</script> and "
    + `<img src=x onerror="alert(1)">, and a hidden${ZWSP} character.`,
  "",
  `See the ${"spec_editor_".repeat(24)}mirror setting, a name with nowhere to break.`,
  "",
  ...Array.from({ length: 12 }, (_, k) => longPoint(k + 1)),
  "**Done when** the operator can make an edit like this one in the page.",
].join("\n");
const LONG_PLAN = { ...PLAN, id: 22, task: 20, task_revision: 3, at: NOW - 1800 };
const LONG_TASK = { ...REFINED, id: 20, title: "Long spec", revision: 3, body: LONG_BODY,
                    plan: LONG_PLAN, notes: [] };

let PLANS = { 1: [OLDER_PLAN], 3: [APPROVED, OLDER_PLAN], 5: [APPROVED],
                6: [PLAN, OLDER_PLAN], 8: [PLAN], 9: [DECIDED_PLANS[4]],
                10: [DECIDED_PLANS[5]], 11: [FRESH_PLAN], 14: [DECIDED_PLANS[10]],
                15: [DECIDED_PLANS[11]], 16: [APPROVED_PLAN],
                17: [UNAPPROVED_PLAN, { ...PLAN, id: 3, task: 17, approved_at: NOW - 6600,
                                        superseded_at: NOW - 6500 }],
                18: [MD_PLAN, MD_EARLIER], 20: [LONG_PLAN] };

// Each task's history, oldest first, as `operator_moves.history` reads it: every write,
// with the note it posted as it is now.
let nextEntry = 1000;
function entry(author, action, ts, detail, note = null) {
  return { id: nextEntry++, ts, author, action, detail, note };
}
const PLAN_DETAIL = { approach: PLAN.approach, footprint: PLAN.footprint,
                      tests: PLAN.tests, review_rounds: PLAN.review_rounds };

// Task 3's runs past a page: a claim's progress checkpoints between its notes, one
// flagged and handled with a reply, and the operator's own, hidden.
function claimedHistory() {
  const rows = [
    entry("operator", "create", NOW - 86400, { title: TASKS[0].title, body: TASK.body,
                                               state: "proposed", actor: null }),
    entry("operator", "approve", NOW - 86000, { before: "refined", state: "open",
                                                revision: 3, plan: PLAN.id, answers: [],
                                                actor: null }),
    entry(claim.holder, "claim_work", NOW - 80000, { branch: "tasks-ui",
                                                     footprint: claim.footprint }),
  ];
  for (let i = 0; i < PAGE; i++) {
    rows.push(entry(claim.holder, "update", NOW - 70000 + i * 1000,
                    { progress: `Step ${i} of the relay.` }));
  }
  rows.push(
    entry(claim.holder, "note", STARTED.at,
          { note: STARTED.text, note_id: 10, for_operator: true }, STARTED),
    entry("operator", "note", HIDDEN.at, { note: HIDDEN.text, note_id: 11, actor: null },
          HIDDEN),
    entry("operator", "hide_note", NOW - 1000, { note_id: 11, hidden: true, actor: null }),
    entry("operator", "handle_note", ANSWER.at,
          { note_id: 10, handled: true, reply: ANSWER.text, reply_id: 12, actor: null },
          ANSWER),
    noteEntry(ASKED), noteEntry(BLOCKED));
  return rows;
}

// The entry an agent's flagged note was posted with.
function noteEntry(note) {
  return entry(note.author, "note", note.at,
               { note: note.text, note_id: note.id, for_operator: true }, note);
}

function refinedHistory(created, plan = PLAN) {
  const planned = { id: 30, author: plan.author, at: plan.at, text: "Planned.",
                    for_operator: false, handled: false, hidden: false,
                    move: "submit_plan", reply_to: null };
  return [
    entry("claude-3f2a9c1e", "propose", created, { title: "Refined one", body: "B" }),
    entry("claude-3f2a9c1e", "submit_plan", plan.at,
          { revision: 7, note: planned.text, note_id: planned.id, plan: plan.id,
            ...PLAN_DETAIL }, planned),
  ];
}

let HISTORIES = {
  1: [entry("operator", "create", NOW - 90000, { title: "Plain one", state: "proposed" }),
      entry("claude-3f2a9c1e", "send_back", NOW - 76000,
            { revision: 6, note: null, note_id: null })],
  2: [entry("operator", "create", NOW - 5000, { title: "Back up the store",
                                                state: "open" })],
  3: claimedHistory(),
  5: [entry("claude-3f2a9c1e", "submit_work", NOW - 9000,
            { revision: 9, note: null, note_id: null, branch: `land${ZWSP}-it` })],
  6: [...refinedHistory(NOW - 9000), noteEntry(ON_REFINED)],
  8: [...refinedHistory(NOW - 4000), noteEntry(ON_SECOND)],
  7: [entry("operator", "create", NOW - 6000, { title: "Parked one", state: "deferred" }),
      noteEntry(ON_PARKED)],
  9: refinedHistory(NOW - 6000, DECIDED_PLANS[4]),
  10: refinedHistory(NOW - 5500, DECIDED_PLANS[5]),
  11: refinedHistory(NOW - 1500, FRESH_PLAN),
  12: [entry("operator", "create", NOW - 5000, { title: "Line ends", state: "open" })],
  14: [...refinedHistory(NOW - 9000, DECIDED_PLANS[10]),
       entry("operator", "approve", NOW - 7800, { revision: 4, before: "refined",
                                                  state: "open", plan: 10, actor: null }),
       entry("operator", "move", NOW - 7000, { before: "open", state: "closed",
                                               revision: 6, actor: null })],
  15: [...refinedHistory(NOW - 9000, DECIDED_PLANS[11]),
       entry("operator", "approve", NOW - 7800, { revision: 4, before: "refined",
                                                  state: "open", plan: 11, actor: null }),
       entry("operator", "move", NOW - 7000, { before: "open", state: "refined",
                                               revision: 5, actor: null })],
  16: [...refinedHistory(NOW - 8000, APPROVED_PLAN),
       entry("operator", "approve", NOW - 6800, { revision: 3, before: "refined",
                                                  state: "open", plan: 12, actor: null }),
       entry("operator", "move", NOW - 6000, { before: "open", state: "deferred",
                                               revision: 4, actor: null })],
  17: [entry("operator", "approve", NOW - 6600, { revision: 3, before: "refined",
                                                  state: "open", plan: 3, actor: null }),
       ...refinedHistory(NOW - 8000, UNAPPROVED_PLAN).slice(1),
       entry("operator", "move", NOW - 5000, { before: "refined", state: "deferred",
                                               revision: 7, actor: null })],
  18: [...refinedHistory(NOW - 3000, MD_PLAN),
       entry("claude-3f2a9c1e", "note", NOW - 2000,
             { note: MD_NOTE, note_id: 40, for_operator: false },
             { id: 40, task: 18, author: "claude-3f2a9c1e", at: NOW - 2000, text: MD_NOTE,
               for_operator: false, handled: false, hidden: false, move: null,
               reply_to: null })],
  20: refinedHistory(NOW - 2000, LONG_PLAN),
};

function historyPage(id, params) {
  const all = HISTORIES[id];
  const before = Number(params.get("before") || Infinity);
  const older = all.filter(h => h.id < before);
  return { history: older.slice(-PAGE), total: all.length };
}

// Every section, every reason: task 3 has a note for the operator, task 5 waits to
// land, task 6 is refined, task 1's claim ran out and task 2
// went quiet. Drifting shows the oldest few of more.
const INBOX = {
  waiting: {
    tasks: [
      { task: 5, repo: "dockade", title: `Landing ${RLO}one`, state: "landing",
        since: NOW - 9000,
        reasons: [{ why: "landing", since: NOW - 9000, branch: `land${ZWSP}-it` }] },
      { task: 3, repo: "dockade", title: TASKS[0].title, state: "open", since: NOW - 100,
        reasons: [{ why: "flagged", since: NOW - 100, notes: 2 }] },
    ],
    total: 2,
  },
  triage: {
    tasks: [{ task: 6, repo: "old-repo", title: "Refined one", state: "refined",
              since: NOW - 7200,
              reasons: [{ why: "refined", since: NOW - 7200, plan: 2, decisions: 0,
                          review_rounds: 2 }] },
            { task: 9, repo: "dockade", title: "Decided one", state: "refined",
              since: NOW - 5000,
              reasons: [{ why: "refined", since: NOW - 5000, plan: 4, decisions: 2,
                          review_rounds: 3 }] },
            { task: 10, repo: "dockade", title: "Second decided", state: "refined",
              since: NOW - 4500,
              reasons: [{ why: "refined", since: NOW - 4500, plan: 5, decisions: 2,
                          review_rounds: 3 }] },
            { task: 8, repo: "dockade", title: "Second refined", state: "refined",
              since: NOW - 3600,
              reasons: [{ why: "refined", since: NOW - 3600, plan: 2, decisions: 0,
                          review_rounds: 2 }] }],
    total: 4,
  },
  drifting: {
    tasks: [
      { task: 2, repo: "dockade", title: "Back up the store", state: "open",
        since: NOW - 20 * 86400, reasons: [{ why: "quiet", since: NOW - 20 * 86400 }] },
      { task: 1, repo: "dockade", title: "Plain one", state: "proposed",
        since: NOW - 4000, reasons: [{ why: "lapsed", since: NOW - 4000,
                                       holder: `claude-${RLO}x`, branch: null }] },
    ],
    total: 7,
  },
};

let registryUp = true;
// A step stops the registry: from then on the relay answers as it does for a registry
// that does not answer, and `/running` says so. Another starts it again.
export function stopRegistry() { registryUp = false; }
export function startRegistry() { registryUp = true; }

const UNREACHABLE = { ok: false, current: null,
                      detail: "the task registry did not answer (ConnectError)" };

// The tasks the steps write to: copies, moved as the operator API would move them
// (task-registry/operator_moves.py), each write recorded in their history, so a read
// after a write shows it.
let WRITTEN = { 3: { ...TASK, notes: [...TASK.notes] },
                  6: { ...REFINED, notes: [ON_REFINED] },
                  8: { ...SECOND, notes: [ON_SECOND] },
                  9: { ...DECIDED, notes: [] },
                  10: { ...SECOND_DECIDED, notes: [] },
                  11: { ...FRESH, notes: [] }, 12: { ...CRLF, notes: [] },
                  20: { ...LONG_TASK, notes: [] },
                  5: { ...LANDING, notes: [] },
                  7: { ...PARKED, notes: [...PARKED.notes] } };
let nextNote = 20;

// Every note a move can name, by id: the ones the timelines carry, so a hide or a
// handle shows wherever the note is drawn.
let NOTES = new Map([STARTED, HIDDEN, ANSWER, ASKED, BLOCKED, ON_REFINED, ON_SECOND,
                       ON_PARKED].map(n => [n.id, n]));

// The flagged list, as `operator_moves.notes_for_operator` reads it: visible notes for
// the operator and not handled, newest first, a page at a time past `before`, each
// with its task's state as it is now.
function flaggedPage(params) {
  const before = Number(params.get("before") || Infinity);
  const all = [...NOTES.values()].filter(n => n.for_operator && !n.handled && !n.hidden)
    .sort((a, b) => b.id - a.id);
  return { notes: all.filter(n => n.id < before).slice(0, PAGE)
             .map(n => ({ ...n, task_state: (WRITTEN[n.task] || READ[n.task]).state })),
           total: all.length };
}

// A step changes the flagged list behind the page's back, as an agent and another tab
// would: a note flagged on task 8, and task 8's other one handled.
export function flagElsewhere() {
  const id = nextNote++;
  const note = flaggedNote(id, 8, NOW, "One more thing.");
  NOTES.set(id, note);
  WRITTEN[8].notes.push(note);
  HISTORIES[8].push(noteEntry(note));
  NOTES.get(ON_SECOND.id).handled = true;
  HISTORIES[8].push(entry("operator", "handle_note", NOW,
                          { note_id: ON_SECOND.id, handled: true, reply: null,
                            reply_id: null, actor: null }));
}

// A step changes a task behind the page's back, as another session would: the page's
// next move on it names a revision that is no longer the task's.
export function editElsewhere(id) {
  const t = WRITTEN[id];
  t.revision += 1;
  t.body = `${t.body}\nEdited elsewhere.`;
  HISTORIES[id].push(entry("operator", "edit", NOW, { revision: t.revision,
                                                      body: t.body, actor: null }));
}
// A step gives a task's flagged note every mark `noteMarks` can give, and its plan an
// author with nowhere to break past its kind: the part after it is 64 characters, the
// most the registry takes there.
export function widenElsewhere(id) {
  const t = WRITTEN[id];
  const note = NOTES.get(t.notes.find(n => n.for_operator).id);
  Object.assign(note, { handled: true, hidden: true, move: "submit_plan", reply_to: 10 });
  t.plan = { ...t.plan, author: `claude-${"3f2a9c1e".repeat(8)}` };
  return note.id;
}
// A step defers a task behind the page's back, as another tab would.
export function deferElsewhere(id) {
  const t = WRITTEN[id];
  const before = t.state;
  t.state = "deferred";
  t.revision += 1;
  HISTORIES[id].push(entry("operator", "move", NOW, { before, state: t.state,
                                                      revision: t.revision, actor: null }));
}
// A step has an agent hand in another plan for a task, as `submit_plan` would: the one
// it had is superseded, and the task is refined at a new revision, which the plan
// records as the one it was written against.
export function replanElsewhere(id, plan) {
  const t = WRITTEN[id];
  t.revision += 1;
  const next = { ...DECIDED_PLANS[plan], task_revision: t.revision };
  PLANS[id] = [next, ...PLANS[id].map(p => ({ ...p,
                                              superseded_at: p.superseded_at ?? NOW }))];
  t.plan = next;
  t.state = "refined";
  HISTORIES[id].push(entry("claude-3f2a9c1e", "submit_plan", NOW,
                           { revision: t.revision, plan: next.id, ...PLAN_DETAIL }));
}
// A step loses the next write's answer after the write lands: the relay's 504.
let loseNext = false;
export function loseNextAnswer() { loseNext = true; }
// A test loses the next write itself: the same 504, and nothing applied.
let dropNext = false;
export function dropNextWrite() { dropNext = true; }
const NO_ANSWER = { status: 504, json: { ok: false, current: null,
  detail: "the task registry did not answer a write it was sent (ReadTimeout): "
          + "it may have landed" } };

function changed(t) {
  return { status: 409, json: { ok: false, current: t,
    detail: `task ${t.id} changed since it was read: it is at revision ${t.revision}` } };
}

// A move on notes, as `operator_moves` makes it: all of a bulk or none, each recorded
// on its note's task. A handle with a reply posts the reply as the operator's note.
function noteWrite(path, body) {
  const one = path.match(/^\/api\/notes\/(\d+)\/handle$/);
  const ids = one ? [Number(one[1])] : body.notes;
  const notes = ids.map(id => NOTES.get(id));
  if (notes.some(n => !n)) {
    return { status: 404, json: { ok: false, current: null, detail: "no such note" } };
  }
  const hide = path === "/api/notes/hide";
  if (!hide && notes.some(n => !n.for_operator)) {
    return { status: 400, json: { ok: false, current: null,
                                  detail: "a note not marked for the operator" } };
  }
  let reply = null;
  for (const n of notes) {
    const history = HISTORIES[n.task];
    if (hide) {
      n.hidden = body.hidden;
      history.push(entry("operator", "hide_note", NOW,
                         { note_id: n.id, hidden: body.hidden, actor: null }));
      continue;
    }
    n.handled = body.handled;
    if (one && body.reply !== null) {
      reply = { id: nextNote++, task: n.task, author: "operator", text: body.reply,
                at: NOW, for_operator: false, move: null, reply_to: n.id, handled: false,
                hidden: false };
      NOTES.set(reply.id, reply);
      if (WRITTEN[n.task]) WRITTEN[n.task].notes.push(reply);
    }
    history.push(entry("operator", "handle_note", NOW,
                       { note_id: n.id, handled: body.handled, reply: one ? body.reply : null,
                         reply_id: reply && reply.id, actor: null }, reply));
  }
  return { status: 200, json: one
    ? { ok: true, task: notes[0].task, note: notes[0].id, reply: reply && reply.id }
    : { ok: true, notes: ids } };
}

// An approve, as `operator_moves.approve` makes it: answers that are each exactly the
// options the plan assumes open the task; any others send it back, its plan superseded.
// Either way the answers are kept, newest plan first, in the text the operator saw, and
// one that opens leaves its plan approved, which a second approve is refused.
function approve(t, body, history) {
  const refuse = detail => ({ status: 400, json: { ok: false, current: null, detail } });
  const plan = t.plan;
  if (t.state !== "refined") return refuse(`task ${t.id} is ${t.state}`);
  if (t.answers.some(a => a.plan === plan.id)) {
    return refuse(`plan ${plan.id} of task ${t.id} was answered already`);
  }
  if (plan.approved_at) {
    return refuse(`plan ${plan.id} of task ${t.id} was approved already`);
  }
  const decisions = plan.decisions || [];
  if (body.answers.length !== decisions.length) {
    return refuse(`answers is a list of ${decisions.length}`);
  }
  const given = decisions.map((d, i) => {
    const a = body.answers[i];
    return { plan: plan.id, decision: i, question: d.question,
             options: [...a.options].sort((x, y) => x - y)
               .map(j => ({ position: j, ...d.options[j] }))
               .map(({ assumed, ...o }) => o),
             other: a.other ?? null, author: "operator", at: NOW };
  });
  const opens = given.every((a, i) => a.other === null
    && a.options.map(o => o.position).join() === decisions[i].options
      .flatMap((o, j) => (o.assumed ? [j] : [])).join());
  const state = opens ? "open" : "proposed";
  t.answers = [...given, ...t.answers];
  t.state = state;
  t.revision += 1;
  t.plan = opens ? { ...plan, approved_at: NOW } : { ...plan, superseded_at: NOW };
  PLANS[t.id] = PLANS[t.id].map(p => (p.id === plan.id ? t.plan : p));
  history.push(entry("operator", "approve", NOW,
                     { revision: t.revision, before: "refined", state, plan: plan.id,
                       answers: given.map(({ question, options, other }) =>
                         ({ question, options, other })), actor: null }));
  return { status: 200, json: { ok: true, task: t.id, revision: t.revision, state,
                                plan: plan.id } };
}

// A spec edit, as `operator_moves.edit` makes it: each field given set, each named in
// `clear` emptied, the blockers replaced, and the claim left as it is.
function edit(t, body, history) {
  const given = ["title", "body", "severity", "kind"]
    .filter(f => body[f] !== undefined && body[f] !== null);
  const clear = body.clear || [];
  if (!given.length && !clear.length && !body.blocked_by) {
    return { status: 400, json: { ok: false, current: null,
                                  detail: `nothing to change on task ${t.id}` } };
  }
  const changes = {};
  for (const f of given) changes[f] = body[f];
  for (const f of clear) changes[f] = null;
  Object.assign(t, changes);
  if (body.blocked_by) {
    t.blockers = body.blocked_by.map(id => {
      const b = WRITTEN[id] || READ[id];
      return { id, title: b ? b.title : `Task ${id}`, state: b ? b.state : "open" };
    });
  }
  t.revision += 1;
  history.push(entry("operator", "edit", NOW, { revision: t.revision, ...changes,
                                                blocked_by: body.blocked_by ?? null,
                                                actor: null }));
  return { status: 200, json: { ok: true, task: t.id, revision: t.revision } };
}

// A step holds the next create: its answer is the relay's 504 and it lands only when
// another step says, so the page's check after the send does not find it.
let holdNext = false;
let heldCreate = null;
export function holdNextCreate() { holdNext = true; }
export function landHeldCreate() {
  const body = heldCreate;
  heldCreate = null;
  if (body) create(body);
}

function refused(detail) {
  return { status: 400, json: { ok: false, current: null, detail } };
}

// A task by id, as the store has it, in whichever map holds it.
function known(id) {
  return WRITTEN[id] || READ[id] || null;
}
function brief(t) {
  return { id: t.id, title: t.title, state: t.state };
}

// A parent's check, as `tasks.check_parent`: a task in the same repo, never `task`
// itself nor one below it.
function parentRefusal(repo, parent, task = null) {
  if (parent === null) return null;
  const p = known(parent);
  if (!p || p.repo !== repo) return `no task ${parent} in this repo to be a parent`;
  for (let up = p; up; up = up.parent ? known(up.parent.id) : null) {
    if (task !== null && up.id === task) {
      return `task ${parent} descends from task ${task}, so cannot be its parent`;
    }
  }
  return null;
}

// A new task, as `operator_moves.create` makes it, at the next id, in the store and with
// a history of its own.
let nextTask = 40;
function create(body) {
  const id = nextTask++;
  const blockers = body.blocked_by.map(b => brief(known(b) || { id: b, title: `Task ${b}`,
                                                                  state: "open" }));
  WRITTEN[id] = {
    id, repo: body.repo, title: body.title, body: body.body, state: body.state,
    severity: body.severity, kind: body.kind, revision: 1, created_at: NOW,
    updated_at: NOW, ready: false, blocked: blockers.length > 0, claim: null,
    notes_total: 0, parent: body.parent === null ? null : brief(known(body.parent)),
    children: [], blockers, plan: null, answers: [], notes: [],
  };
  HISTORIES[id] = [entry("operator", "create", NOW, { ...body, actor: null })];
  return { status: 200, json: { ok: true, task: id, revision: 1 } };
}

function createWrite(body) {
  if (!REPOS.some(r => r.name === body.repo && !r.retired)) {
    return refused(`no repo ${body.repo} to file a task in`);
  }
  if (body.state === "refined") {
    return refused("a new task has no plan, so cannot start refined");
  }
  const problem = parentRefusal(body.repo, body.parent);
  if (problem) return refused(problem);
  if (holdNext) {
    holdNext = false;
    heldCreate = body;
    return NO_ANSWER;
  }
  return lost(create(body));
}

// A reparent, as `operator_moves.reparent` makes it.
function reparent(t, body, history) {
  const problem = parentRefusal(t.repo, body.parent, t.id);
  if (problem) return refused(problem);
  const before = t.parent ? t.parent.id : null;
  t.parent = body.parent === null ? null : brief(known(body.parent));
  t.revision += 1;
  history.push(entry("operator", "reparent", NOW, { revision: t.revision, before,
                                                    parent: body.parent, actor: null }));
  return { status: 200, json: { ok: true, task: t.id, revision: t.revision } };
}

// The tasks `keep` keeps, newest first, a page of them with the total, each as a
// listing summarizes it.
function summaries(keep) {
  const all = Object.values({ ...READ, ...WRITTEN }).filter(keep)
    .sort((a, b) => b.id - a.id);
  return { tasks: all.slice(0, PAGE).map(t => ({
             id: t.id, repo: t.repo, title: t.title, state: t.state,
             severity: t.severity ?? null, kind: t.kind ?? null, claim: t.claim ?? null,
             ready: Boolean(t.ready), blocked: Boolean(t.blocked),
             notes_total: t.notes_total ?? 0 })),
           total: all.length };
}

// A repo's tasks in every state, as `reads.list_tasks`.
function everyState(repo) {
  return summaries(t => t.repo === repo);
}

// The tasks whose title holds the text, ignoring case, in the repo and the state if
// sent, as `reads.search_tasks` finds them; bodies and notes are not searched here.
function search(params) {
  const text = (params.get("text") || "").toLowerCase();
  const repo = params.get("repo");
  const state = params.get("state");
  return summaries(t => t.title.toLowerCase().includes(text)
                        && (repo === null || t.repo === repo)
                        && (state === null || t.state === state));
}

// A repo write, as `operator_moves` makes it: an add, a rename, a remote set or removed,
// a retire or a bring-back, each refused as the registry refuses it where a step needs.
function repoWrite(path, body) {
  const done = { status: 200, json: { ok: true } };
  if (path === "/api/repos") {
    if (REPOS.some(r => r.name === body.name)) {
      return refused(`repo '${body.name}' already exists`);
    }
    REPOS = [...REPOS, { name: body.name, remote: body.remote ?? null, retired: false }]
      .sort((a, b) => (a.name < b.name ? -1 : 1));
    return lost(done);
  }
  const [, name, what] = path.match(/^\/api\/repos\/([^/]+)\/(rename|remote|retire)$/)
    || [];
  if (!name) return null;
  const repo = REPOS.find(r => r.name === name);
  if (!repo) {
    return { status: 404, json: { ok: false, current: null, detail: `no repo '${name}'` } };
  }
  if (what === "rename") {
    if (REPOS.some(r => r.name === body.new_name)) {
      return refused(`repo '${body.new_name}' already exists`);
    }
    if (home === repo.name) home = body.new_name;
    repo.name = body.new_name;
    REPOS.sort((a, b) => (a.name < b.name ? -1 : 1));
  } else if (what === "remote") {
    repo.remote = body.remote;
  } else {
    repo.retired = body.retired;
  }
  return lost(done);
}

function write(path, body) {
  if (dropNext) {
    dropNext = false;
    return NO_ANSWER;
  }
  if (path.startsWith("/api/repos")) return repoWrite(path, body);
  if (path.startsWith("/api/notes/")) return lost(noteWrite(path, body));
  if (path === "/api/tasks") return createWrite(body);
  const m = path
    .match(/^\/api\/tasks\/(\d+)\/(move|approve|break-claim|edit|reparent|notes)$/);
  const t = m && WRITTEN[m[1]];
  if (!t) return null;
  const history = HISTORIES[m[1]];
  let answer;
  if (m[2] === "notes") {
    const id = nextNote++;
    const note = { id, task: t.id, author: "operator", text: body.text, at: NOW,
                   for_operator: false, move: null, reply_to: null, handled: false,
                   hidden: false };
    t.notes.push(note);
    t.notes_total += 1;
    history.push(entry("operator", "note", NOW, { note: body.text, note_id: id,
                                                  actor: null }, note));
    answer = { status: 200, json: { ok: true, task: t.id, note: id } };
  } else if (body.revision !== t.revision) {
    return changed(t);
  } else if (m[2] === "approve") {
    answer = approve(t, body, history);
  } else if (m[2] === "edit") {
    answer = edit(t, body, history);
  } else if (m[2] === "reparent") {
    answer = reparent(t, body, history);
  } else if (m[2] === "break-claim") {
    if (!t.claim) {
      return { status: 400, json: { ok: false, current: null,
                                    detail: `task ${t.id} has no live claim to break` } };
    }
    t.claim = null;
    t.revision += 1;
    history.push(entry("operator", "break_claim", NOW, { revision: t.revision,
                                                         actor: null }));
    answer = { status: 200, json: { ok: true, task: t.id, revision: t.revision } };
  } else {
    const before = t.state;
    if (body.state !== t.state) t.claim = null;
    t.state = body.state;
    t.revision += 1;
    history.push(entry("operator", "move", NOW, { before, state: t.state,
                                                  revision: t.revision, actor: null }));
    answer = { status: 200, json: { ok: true, task: t.id, revision: t.revision } };
  }
  return lost(answer);
}

// The answer, or the relay's 504 in its place when a step asked to lose it: the write
// has landed either way.
function lost(answer) {
  if (!loseNext || answer.status !== 200) return answer;
  loseNext = false;
  return NO_ANSWER;
}

let READ = { 1: SENT_BACK, 2: UNPLANNED, 7: PARKED, 14: CLOSED_ANSWERED,
               15: REFINED_ANSWERED, 16: SHELVED_APPROVED, 17: SHELVED_UNAPPROVED,
               18: MD_TASK,
               // In another repo: a parent no dockade task can take.
               19: { ...UNPLANNED, id: 19, repo: "old-repo", title: "Elsewhere" } };
// A task whose read the registry fails, as an error it did not mean would.
const FAILING = "13";
// A test makes another task's read the one that fails.
let failingRead = FAILING;
export function failReadsOf(id) { failingRead = String(id); }

// The claims, as `operator_moves.all_claims` reads them: task 3's claim live, task 1's
// a claim to refine that ran out, and task 6's, in another repo, broken. A path and a
// branch longer than a phone's width with no place a browser would break them, no
// hyphen or space, so only the view's own rule keeps them in the window at 390 px.
const LONG_BRANCH = "task_1_a_branch_name_long_enough_to_run_past_a_phone_screen_unbroken";
const LONG_PATH = "tests/test_task_registry_agent_api_lapsed_claims_through_the_wire.py";
let CLAIMS = {
  live: [{ task: 3, repo: "dockade", title: TASKS[0].title, state: "open",
           holder: claim.holder, phase: "work", branch: claim.branch,
           progress: claim.progress, footprint: [...claim.footprint, LONG_PATH],
           claimed_at: NOW - 600, expires_at: claim.expires_at }],
  lapsed: [{ task: 1, repo: "dockade", title: "Plain one", state: "proposed",
             holder: "claude-3f2a9c1e-0000-4000-8000-000000000002", phase: "refine",
             branch: null, progress: `Half ${RLO}done`, lapsed_at: NOW - 4000,
             ended: "lapsed" },
           { task: 6, repo: "old-repo", title: "Refined one", state: "open",
             holder: "agy-5d0c8e2f4b19", phase: "work", branch: LONG_BRANCH,
             progress: null, lapsed_at: NOW - 9000, ended: "broken" }],
};
// How many times the page read the claims: only while theirs is the list's view.
let claimsReads = 0;
export function claimsReadCount() { return claimsReads; }

// Another session claims task 2, as a poll would next see it.
export function claimElsewhere() {
  CLAIMS = { ...CLAIMS, live: [{ task: 2, repo: "dockade", title: "Back up the store",
                                 state: "open", holder: claim.holder, phase: "work",
                                 branch: "backups", progress: null, footprint: ["."],
                                 claimed_at: NOW, expires_at: NOW + 14400 },
                               ...CLAIMS.live] };
}

// A step makes the claims of one repo fail to read, as an internal error would.
let failingClaims = null;
export function failClaimsOf(repo) { failingClaims = repo; }

// A step makes the list reads (`/api/tasks` and `/api/search`) of one repo fail, as an
// internal error would.
let failingTasks = null;
export function failTasksOf(repo) { failingTasks = repo; }

// A test gives the `n`th inbox read answered from now `answer` in place of the inbox as
// it is, once: an older inbox, or an error.
let inboxAnswer = null;
export function answerInboxRead(n, answer) { inboxAnswer = { n, answer }; }

function inboxRead() {
  if (inboxAnswer !== null && --inboxAnswer.n === 0) {
    const { answer } = inboxAnswer;
    inboxAnswer = null;
    return answer;
  }
  return { status: 200, json: inboxNow() };
}

// A step makes one repo's open list `count` tasks (by default a full page and one
// more), ids descending from `1000 + PAGE`, so Older shows.
let fullOpenRepo = null;
let extraOpen = [];
export function fillOpenOf(repo, count = PAGE + 1) {
  fullOpenRepo = repo;
  extraOpen = Array.from({ length: count }, (_, i) => ({
    id: 1000 + PAGE - i,
    title: `Open task ${count - i}`,
    state: "open",
    notes_total: 0,
  }));
}

// A step renames a repo in `REPOS`, its tasks in `WRITTEN` and `READ`, `home` and
// `fullOpenRepo` behind the page's back, keeping `REPOS` sorted as `reads.repos` does.
export function renameRepoBehind(name, newName) {
  const repo = REPOS.find(r => r.name === name);
  if (!repo) return;
  repo.name = newName;
  REPOS.sort((a, b) => (a.name < b.name ? -1 : 1));
  for (const t of [...Object.values(WRITTEN), ...Object.values(READ)]) {
    if (t.repo === name) t.repo = newName;
  }
  if (home === name) home = newName;
  if (fullOpenRepo === name) fullOpenRepo = newName;
}

function tasksFail(params) {
  const repo = params.get("repo");
  return repo !== null && repo === failingTasks
    ? { status: 500, json: { ok: false, current: null, detail: "internal error" } }
    : null;
}

function claimsNow(params) {
  claimsReads++;
  const repo = params.get("repo");
  if (repo !== null && repo === failingClaims) {
    return { status: 500, json: { ok: false, current: null, detail: "internal error" } };
  }
  const mine = c => !repo || c.repo === repo;
  return { status: 200,
           json: { live: CLAIMS.live.filter(mine), lapsed: CLAIMS.lapsed.filter(mine) } };
}

// The inbox as `operator_moves.inbox` has it after a step moved a task: a deferred or
// closed task is nobody's turn, so it is in no section.
function inboxNow() {
  const out = {};
  for (const [key, section] of Object.entries(INBOX)) {
    const kept = section.tasks.filter(t => {
      const now = WRITTEN[t.task] || READ[t.task];
      return !now || !["deferred", "closed"].includes(now.state);
    });
    out[key] = { tasks: kept, total: section.total - (section.tasks.length - kept.length) };
  }
  return out;
}

export function respond(method, path, body, params) {
  if (method === "GET" && path === "/running") {
    return { status: 200, json: { running: registryUp } };
  }
  if (!path.startsWith("/api/")) return null;
  if (!registryUp) return { status: 502, json: UNREACHABLE };
  if (method === "POST") return write(path, body);
  if (method !== "GET") return null;
  const [, id, what] = path.match(/^\/api\/tasks\/(\d+)(?:\/(history|plans))?$/) || [];
  if (id === failingRead && !what) {
    return { status: 500, json: { ok: false, current: null, detail: "internal error" } };
  }
  if (id && !what && (WRITTEN[id] || READ[id])) {
    return { status: 200, json: WRITTEN[id] || READ[id] };
  }
  // A task the registry has not got, in the operator API's shape for it.
  if (id && !what) {
    return { status: 404, json: { ok: false, current: null, detail: `no task ${id}` } };
  }
  if (what === "history" && HISTORIES[id]) {
    return { status: 200, json: historyPage(id, params) };
  }
  if (what === "plans" && PLANS[id]) return { status: 200, json: PLANS[id] };
  if (path === "/api/repos") return { status: 200, json: REPOS };
  if (path === "/api/tasks") {
    const fail = tasksFail(params);
    if (fail) return fail;
    const repo = params.get("repo");
    const state = params.get("state");
    if (state === "all") return { status: 200, json: everyState(repo) };
    if (state === "open" && repo === fullOpenRepo) {
      const before = Number(params.get("before") || Infinity);
      const older = extraOpen.filter(t => t.id < before);
      return { status: 200, json: { tasks: older.slice(0, PAGE), total: extraOpen.length } };
    }
    const rows = repo === home && state === "open" ? TASKS : [];
    return { status: 200, json: { tasks: rows, total: rows.length } };
  }
  if (path === "/api/search") {
    return tasksFail(params) || { status: 200, json: search(params) };
  }
  if (path === "/api/inbox") return inboxRead();
  if (path === "/api/claims") return claimsNow(params);
  if (path === "/api/notes/flagged") return { status: 200, json: flaggedPage(params) };
  return null;
}

// tasks.test.js's, never the scenario's: each test starts from `reset()`, the tasks,
// histories, notes, plans and repos as this module first built them, the registry up and no
// answer to lose. One clone of them all, so a note a task, a history and the flagged
// list share stays one note. ui-diff never calls it, so a step's writes still carry to
// the next there.
const START = structuredClone({ WRITTEN, HISTORIES, NOTES, PLANS, READ, REPOS, home,
                                nextNote, nextEntry, nextTask, CLAIMS });
export function reset() {
  ({ WRITTEN, HISTORIES, NOTES, PLANS, READ, REPOS, home, nextNote, nextEntry, nextTask,
     CLAIMS } = structuredClone(START));
  claimsReads = 0;
  failingClaims = null;
  failingTasks = null;
  inboxAnswer = null;
  fullOpenRepo = null;
  extraOpen = [];
  registryUp = true;
  loseNext = false;
  dropNext = false;
  failingRead = FAILING;
  holdNext = false;
  heldCreate = null;
}
