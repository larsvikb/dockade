// SPDX-License-Identifier: Apache-2.0
// The tasks page against values written down in advance, as approval.test.js holds the
// approval page: every expected value below is worked out by hand from the fixture in
// tasks-backend.js and the page's comments, none copied from a run. Unlike the approval
// page's, some of these read layout boxes and scroll offsets, since what they hold is
// where things are: the list or one task, never both, and the list's place kept.
//
//   node tasks.test.js <served dir>
//
// `make ui-test` assembles the served dir as ui-diff does and runs this. Each test opens
// a fresh browser context on a reset backend. A later task's tests go in a section of
// their own below, on the helpers here.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import * as backend from "./tasks-backend.js";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { BROWSER, ORIGIN, launch, openPage } from "./page.js";

const uiDir = process.argv[2];
if (!uiDir) {
  console.error("usage: node tasks.test.js <served dir>");
  process.exit(2);
}
// `make ui-test` SKIPs before it gets here; run by hand, this says why rather than
// failing every test at launch.
if (!existsSync(BROWSER)) {
  console.error(`no browser at ${BROWSER}; point UI_HARNESS_BROWSER at one`);
  process.exit(2);
}

const TIMEOUT = { timeout: 60000 };
const DESKTOP = { width: 1920, height: 1080 };
const PHONE = { width: 390, height: 844 };
// Wide and short, so the inbox scrolls by hundreds of pixels, not the few tens it
// scrolls at 1080 high, which a shell drawing it slightly shorter could take away.
const SHORT = { width: 1920, height: 700 };
// main's padding, either side: what an open task's width is short of the window's.
const MARGIN = 20;
// The task-registry's ID_MAX plus one, as digits.
const PAST_ID_MAX = "9223372036854775808";

let browser;
before(async () => { browser = await launch(); });
after(async () => { await browser?.close(); });

// ── helpers ─────────────────────────────────────────────────────────────────

// The page loaded at `hash` on a reset backend and settled. `reads` is the id of every
// task read it sent (`GET /api/tasks/<id>`), `writes` the path of every write it sent,
// `dialogs` the type of every dialog it raised, `errors` every uncaught error, all in
// order. Dialogs are dismissed unless
// `helpers.accept()` was called (page.js). A task whose id is added to `failing` has its
// read answered with an error.
async function tasksPage(t, { viewport = DESKTOP, hash = "", last = () => false } = {}) {
  backend.reset();
  const reads = [];
  const writes = [];
  const failing = new Set();
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      const read = method === "GET" && path.match(/^\/api\/tasks\/(\d+)$/);
      if (read) reads.push(read[1]);
      if (read && failing.has(read[1])) return INTERNAL_ERROR;
      if (method === "POST") writes.push(path);
      return backend.respond(method, path, body, query);
    },
    // Which requests are answered after every other one held (page.js), asked once as
    // each arrives.
    answeredLast: last,
  }, { viewport, hash });
  t.after(() => run.close());
  const { page, helpers } = run;
  const dialogs = [];
  const errors = [];
  page.on("dialog", d => dialogs.push(d.type()));
  page.on("pageerror", e => errors.push(e.message));
  await helpers.load();
  await helpers.settle();

  const settle = () => helpers.settle();
  const click = async (selector, options) => {
    await page.click(selector, options);
    await settle();
  };
  const press = async key => {
    await page.keyboard.press(key);
    await settle();
  };
  const go = async how => {
    await helpers.navigate(() => (how === "back" ? page.goBack() : page.goForward()));
    await settle();
  };
  // A poll interval passed, and the page done with what it read.
  const poll = async () => {
    await helpers.clock(16000);
    await settle();
  };
  const setHash = async hash => {
    await page.evaluate(h => { location.hash = h; }, hash);
    await settle();
  };
  // Scrolled as far as asked or as the page goes, and the offset it reached.
  const scrollTo = y => page.evaluate(to => { window.scrollTo(0, to); return window.scrollY; },
                                      y);
  const state = () => page.evaluate(() => ({
    hash: location.hash,
    list: !document.getElementById("list-view").hidden,
    task: !document.getElementById("task-view").hidden,
    y: window.scrollY,
  }));
  // A task's row in a list, by the cell named: a cell with no control in it.
  const row = (list, id) => `${list} tr:has(button[data-task="${id}"])`;
  return { page, queue: run.queue, helpers, reads, writes, failing, dialogs, errors, settle,
           click, press, go, poll, setHash, scrollTo, state, row };
}

const text = async locator => (await locator.textContent()).trim();

// What is on screen, as boxes: each view's, and the window's width without a scrollbar.
async function boxes(page) {
  return page.evaluate(() => {
    const box = id => {
      const el = document.getElementById(id);
      const r = el.getBoundingClientRect();
      return { shown: el.getClientRects().length > 0, left: r.left, width: r.width };
    };
    return { list: box("list-view"), task: box("task-view"),
             window: document.documentElement.clientWidth };
  });
}

// Where the focus is: a row's `#id` button by its list, the task's heading by its words
// before its controls, else the element by its id, its `data-` names or its tag.
async function focus(page) {
  return page.evaluate(() => {
    const el = document.activeElement;
    const list = el.closest("#flagged-notes, #inbox, #claims, #tasks");
    if (list && el.dataset.task) return `${list.id} ${el.textContent}`;
    if (el.tagName === "H3") return `heading ${el.firstChild.textContent}`;
    return el.id || Object.keys(el.dataset).join(" ") || el.tagName.toLowerCase();
  });
}

// The task view alone, the window's width less the page's margin either side.
async function assertTaskAlone(page) {
  const b = await boxes(page);
  assert.equal(b.list.shown, false, "the list is not drawn beside the task");
  assert.equal(b.task.shown, true);
  assert.equal(b.task.left, MARGIN);
  assert.equal(b.task.width, b.window - 2 * MARGIN);
}

// ── opening a task ──────────────────────────────────────────────────────────

for (const [name, viewport] of [["desktop", DESKTOP], ["narrow", PHONE]]) {
  test(`${name}: a click on a row's title opens the task alone, in the inbox`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { viewport });
    await p.click(`${p.row("#inbox", 6)} td:nth-child(2)`);
    await assertTaskAlone(p.page);
    assert.equal((await p.state()).hash, "#task=6");
    assert.deepEqual(p.reads, ["6"]);
    assert.equal(await text(p.page.locator("#task-detail h3").first()),
                 "#6 Refined one show source edit spec");
  });

  test(`${name}: a click on a row opens the task alone, in All tasks`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { viewport });
    await p.click("#view-all");
    await p.page.selectOption("#tasks-repo", "dockade");
    await p.settle();
    await p.page.selectOption("#tasks-state", "open");
    await p.settle();
    await p.click(`${p.row("#tasks", 2)} td:nth-child(4)`);
    await assertTaskAlone(p.page);
    assert.equal((await p.state()).hash, "#view=all&task=2");
    assert.deepEqual(p.reads, ["2"]);
  });

  test(`${name}: a click on a note's text opens its task alone, in Notes for you`,
       TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport });
    await p.click('#flagged-notes tr:has(input[data-flagged-note="15"]) .prose');
    await assertTaskAlone(p.page);
    assert.equal((await p.state()).hash, "#task=6");
    assert.deepEqual(p.reads, ["6"]);
  });
}

test("a task opened from the scrolled inbox, or from another scrolled task, starts at "
     + "the top", TIMEOUT, async t => {
  const p = await tasksPage(t, { viewport: SHORT });
  assert.ok(await p.scrollTo(10000) > 200, "the inbox is well taller than the window");
  // Task 3 is taller than the inbox, so a page that kept the list's offset would show.
  await p.click(`${p.row("#inbox", 3)} td:nth-child(2)`);
  assert.deepEqual(await p.state(), { hash: "#task=3", list: false, task: true, y: 0 });
  assert.equal(await p.scrollTo(900), 900);
  await p.setHash("#task=6");
  assert.deepEqual(await p.state(), { hash: "#task=6", list: false, task: true, y: 0 });
});

test("a click on a flagged note's box, on its cell's padding, or ending a drag that "
     + "selected text, opens nothing", TIMEOUT, async t => {
  const p = await tasksPage(t);
  const box = '#flagged-notes input[data-flagged-note="15"]';
  await p.click(box);
  assert.equal(await p.page.isChecked(box), true);
  await p.click('#flagged-notes tr:has(input[data-flagged-note="15"]) td.pick',
                { position: { x: 1, y: 1 } });
  const prose = p.page.locator('#flagged-notes tr:has(input[data-flagged-note="16"]) .prose');
  const r = await prose.boundingBox();
  await p.page.mouse.move(r.x + 1, r.y + r.height / 2);
  await p.page.mouse.down();
  await p.page.mouse.move(r.x + r.width - 1, r.y + r.height / 2, { steps: 5 });
  await p.page.mouse.up();
  await p.settle();
  assert.notEqual(await p.page.evaluate(() => String(window.getSelection())), "");
  assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
  assert.deepEqual(p.reads, []);
});

for (const [name, viewport] of [["desktop", DESKTOP], ["narrow", PHONE]]) {
  test(`${name}: the strip and the changed line stay in view on a scrolled task, and `
       + "read it again keeps the scroll", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=3" });
    const y = await p.scrollTo(1500);
    assert.equal(y, 1500);
    backend.editElsewhere(3);
    await p.poll();
    const at = await p.page.evaluate(() => {
      const rect = sel => document.querySelector(sel).getBoundingClientRect();
      return { strip: rect(".task-strip"), slot: rect(".notice-slot"),
               back: rect("#task-back"), moves: rect("#task-moves"), height: innerHeight };
    });
    assert.equal(at.strip.top, 0);
    assert.ok(at.back.top >= 0 && at.back.bottom <= at.strip.bottom);
    assert.deepEqual([at.moves.top, at.moves.bottom], [at.back.top, at.back.bottom],
                     "the strip's two controls are one line");
    assert.ok(at.moves.left > at.back.right);
    assert.ok(at.slot.top >= at.strip.bottom, "the line sits under the strip");
    assert.ok(at.slot.bottom <= at.height);
    assert.match(await text(p.page.locator(".notice-slot")), /^read it again/);
    await p.click("#task-detail button[data-show]");
    assert.equal((await p.state()).y, y);
    assert.deepEqual(p.reads, ["3", "3", "3"]);
  });
}

// ── back to the list ────────────────────────────────────────────────────────

// Each way back from task 2, which is shorter than the window: the list at the offset it
// was left at, which the page restores, since a short task holds no scroll to keep.
const BACK = {
  control: p => p.click("#task-back"),
  Esc: p => p.press("Escape"),
  "the browser's back": p => p.go("back"),
};

for (const [how, back] of Object.entries(BACK)) {
  test(`${how} returns to the inbox where it was, the row last read marked`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { viewport: SHORT });
    const y = await p.scrollTo(10000);
    assert.ok(y > 200, `the inbox scrolls only ${y} px`);
    await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
    assert.deepEqual(await p.state(), { hash: "#task=2", list: false, task: true, y: 0 });
    await back(p);
    assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y });
    const marked = () => p.page.locator("#list-view tr[aria-current]").evaluateAll(
      rows => rows.map(r => r.querySelector("button[data-task]").dataset.task));
    assert.deepEqual(await marked(), ["2"]);
    assert.equal(await focus(p.page), "inbox #2");
    // A poll redraws the inbox, and the mark and the focus with it.
    await p.poll();
    assert.deepEqual(await marked(), ["2"]);
    assert.equal(await focus(p.page), "inbox #2");
    assert.equal((await p.state()).y, y);
    // And scrolls nothing to a focused row out of the window.
    await p.scrollTo(0);
    const top = await p.page.evaluate(
      () => document.activeElement.getBoundingClientRect().top - window.innerHeight);
    assert.ok(top > 0, "the focused row is below the window");
    await p.poll();
    assert.equal(await focus(p.page), "inbox #2");
    assert.equal((await p.state()).y, 0);
    assert.deepEqual(p.dialogs, []);
  });

  test(`${how} returns to All tasks with its filters and search as they were`, TIMEOUT,
       async t => {
    const p = await tasksPage(t);
    await p.click("#view-all");
    await p.page.selectOption("#tasks-repo", "dockade");
    await p.settle();
    await p.page.selectOption("#tasks-state", "open");
    await p.settle();
    await p.page.fill("#tasks-search", "store");
    await p.page.press("#tasks-search", "Enter");
    await p.settle();
    await p.click(`${p.row("#tasks", 2)} td:nth-child(2)`);
    assert.equal((await p.state()).hash, "#view=all&task=2");
    await back(p);
    assert.deepEqual(await p.state(), { hash: "#view=all", list: true, task: false, y: 0 });
    assert.equal(await p.page.inputValue("#tasks-repo"), "dockade");
    assert.equal(await p.page.inputValue("#tasks-state"), "open");
    assert.equal(await p.page.inputValue("#tasks-search"), "store");
    assert.deepEqual(await p.page.locator("#tasks button[data-task]").evaluateAll(
      bs => bs.map(b => b.dataset.task)), ["2"]);
    assert.equal(await text(p.page.locator("#task-back")), "← All tasks");
  });
}

test("forward after the browser's back opens the task again", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
  await p.go("back");
  await p.go("forward");
  await assertTaskAlone(p.page);
  assert.equal((await p.state()).hash, "#task=2");
  assert.deepEqual(p.reads, ["2", "2"]);
});

test("Esc in a text field stays on the task", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  await p.page.click("#task-detail textarea[data-note]");
  await p.press("Escape");
  const { hash, list, task } = await p.state();
  assert.deepEqual({ hash, list, task }, { hash: "#task=3", list: false, task: true });
});

// Narrow, where the inbox scrolls far enough that the task's offset, clamped to the
// list's height, would not land on the list's own.
test("the list's offset is the one it was left at, not the last task's", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { viewport: PHONE });
  const y = await p.scrollTo(300);
  assert.equal(y, 300);
  await p.click(`${p.row("#inbox", 3)} td:nth-child(2)`);
  await p.scrollTo(1200);
  await p.setHash("#task=6");
  await p.click("#task-back");
  assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y });
});

test("a reload on a task's URL shows that task alone", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 3)} td:nth-child(2)`);
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  await assertTaskAlone(p.page);
  assert.equal((await p.state()).hash, "#task=3");
  assert.equal(await text(p.page.locator("#task-back")), "← Inbox");
});

// ── where the focus goes ────────────────────────────────────────────────────

test("a task opened by the keyboard has the focus on its heading, with no ring, and the "
     + "next Tab on its first control", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.page.focus('#inbox button[data-task="6"]');
  await p.press("Enter");
  assert.equal(await focus(p.page), "heading #6 Refined one");
  assert.equal(await p.page.evaluate(
    () => getComputedStyle(document.activeElement).outlineStyle), "none");
  await p.press("Tab");
  assert.equal(await focus(p.page), "sourceToggle");
  // The heading is no stop of the Tab key's: before its control comes the strip's.
  await p.press("Shift+Tab");
  assert.equal(await focus(p.page), "task-moves");
});

test("a task loaded by its URL, or gone back to from another, has the focus on its heading",
     TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=6" });
  assert.equal(await focus(p.page), "heading #6 Refined one");
  await p.setHash("#task=2");
  assert.equal(await focus(p.page), "heading #2 Back up the store");
  await p.go("back");
  assert.equal(await focus(p.page), "heading #6 Refined one");
});

test("the back control keeps the focus while another task opens", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=6" });
  await p.page.focus("#task-back");
  await p.setHash("#task=2");
  assert.equal(await text(p.page.locator("#task-detail h3").first()),
               "#2 Back up the store show source edit spec");
  assert.equal(await focus(p.page), "task-back");
});

test("the open task read again does not move the focus to its heading", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  backend.editElsewhere(3);
  await p.poll();
  await p.click("#task-detail button[data-show]");
  assert.deepEqual(p.reads, ["3", "3", "3"]);
  assert.equal(await focus(p.page), "body");
});

test("a task asked for twice while it loads has the focus on its heading", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const parent = parentLine(p).locator("button[data-task]");
  const id = await parent.getAttribute("data-task");
  await parent.focus();
  // No read is answered until both presses have sent theirs.
  await p.queue.navigate(async () => {
    for (let i = 0; i < 2; i++) {
      await p.page.keyboard.press("Enter");
      await p.queue.allHeld();
    }
  });
  await p.settle();
  assert.deepEqual(p.reads, ["3", id, id]);
  assert.match(await focus(p.page), new RegExp(`^heading #${id} `));
});

test("a scroll made while a task loads is kept when its heading gets the focus", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { viewport: SHORT, hash: "#task=3" });
  // After the page's own listener, which starts the task at the top and reads it.
  await p.page.evaluate(() => window.addEventListener(
    "hashchange", () => window.scrollTo(0, 300), { once: true }));
  await p.setHash("#task=6");
  assert.equal(await focus(p.page), "heading #6 Refined one");
  assert.equal((await p.state()).y, 300);
});

// Task 6 has a flagged note, so a row in Notes for you above its row in the inbox.
for (const list of ["inbox", "flagged-notes"]) {
  test(`back from a task with two rows returns the focus to the one in ${list}, where it `
       + "was opened", TIMEOUT, async t => {
    const p = await tasksPage(t);
    await p.click(`#${list} button[data-task="6"]`);
    await p.click("#task-back");
    assert.equal(await focus(p.page), `${list} #6`);
    await p.poll();
    assert.equal(await focus(p.page), `${list} #6`);
  });
}

test("back from a task whose read failed returns the focus to its row", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
  await p.click("#task-back");
  p.failing.add("6");
  await p.click(`${p.row("#inbox", 6)} td:nth-child(2)`);
  assert.equal(await text(p.page.locator("#task-detail")), "Could not load task #6.");
  await p.click("#task-back");
  assert.equal(await focus(p.page), "inbox #6");
});

test("back from a read the stopped registry failed returns the focus to the row last read",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
  await p.click("#task-back");
  backend.stopRegistry();
  await p.click(`${p.row("#inbox", 6)} td:nth-child(2)`);
  await p.go("back");
  backend.startRegistry();
  await p.poll();
  assert.equal((await p.state()).list, true);
  assert.equal(await focus(p.page), "inbox #2");
});

test("back to All tasks and to Claims returns the focus to the row, over a poll too",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "dockade");
  await p.settle();
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  for (const [list, id] of [["tasks", 2], ["claims", 1]]) {
    if (list === "claims") await p.click("#view-claims");
    await p.click(`${p.row(`#${list}`, id)} td:nth-child(2)`);
    await p.click("#task-back");
    assert.equal(await focus(p.page), `${list} #${id}`);
    await p.poll();
    assert.equal(await focus(p.page), `${list} #${id}`);
  }
});

test("a note's row keeps the focus when coming back to the inbox draws the notes again",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click('#flagged-notes button[data-task="8"]');
  await p.click("#task-back");
  await p.setHash("#view=all&task=8");
  await p.go("back");
  assert.equal((await p.state()).hash, "");
  assert.equal(await focus(p.page), "flagged-notes #8");
});

test("the focus goes to a row on screen, not to one in the view it was last opened from",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-claims");
  await p.click('#claims button[data-task="1"]');
  await p.click("#task-back");
  await p.click("#view-inbox");
  await p.setHash("#task=1");
  await p.click("#task-back");
  assert.equal(await focus(p.page), "inbox #1");
});

test("back from a task opened by its URL returns the focus to its first row", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { hash: "#task=6" });
  await p.press("Escape");
  assert.equal(await focus(p.page), "flagged-notes #6");
});

test("back from a task with no row puts the focus on the pressed view button, and the list "
     + "where it was", TIMEOUT, async t => {
  const p = await tasksPage(t, { viewport: SHORT });
  const y = await p.scrollTo(10000);
  assert.ok(y > 200, `the inbox scrolls only ${y} px`);
  await p.setHash("#task=12");
  await p.click("#task-back");
  assert.equal(await focus(p.page), "view-inbox");
  assert.equal((await p.state()).y, y);
  await p.setHash("#view=all&task=12");
  await p.click("#task-back");
  assert.equal(await focus(p.page), "view-all");
});

test("the pressed view button, clicked, and the search field over a poll keep the focus",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
  await p.click("#task-back");
  await p.click("#view-inbox");
  assert.equal(await focus(p.page), "view-inbox");
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "dockade");
  await p.settle();
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  await p.click(`${p.row("#tasks", 2)} td:nth-child(2)`);
  await p.click("#task-back");
  await p.page.focus("#tasks-search");
  await p.poll();
  assert.equal(await focus(p.page), "tasks-search");
});

// ── a task the page cannot open ─────────────────────────────────────────────

// Each loaded as a link would, the list's URL in its place after. Only the one that is
// an id is read; the registry has no task 999.
const NO_TASK = [
  ["999", "The registry has no task #999.", ["999"]],
  ["abc", 'The link names no task: "abc" is not a task id.', []],
  ["0", 'The link names no task: "0" is not a task id.', []],
  [PAST_ID_MAX, `The link names no task: "${PAST_ID_MAX}" is not a task id.`, []],
];

for (const [given, said, reads] of NO_TASK) {
  test(`#task=${given} shows the list, saying so, under the list's URL`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { hash: `#task=${given}` });
    assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
    assert.equal(p.page.url(), `${ORIGIN}/`);
    assert.equal(await text(p.page.locator("#list-notice")), said);
    assert.deepEqual(p.reads, reads);
    assert.deepEqual(p.errors, []);
  });

  test(`#task=${given} reached from task 2: back returns to task 2`, TIMEOUT, async t => {
    const p = await tasksPage(t, { hash: "#task=2" });
    await p.setHash(`#task=${given}`);
    assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
    assert.equal(await text(p.page.locator("#list-notice")), said);
    await p.go("back");
    assert.deepEqual(await p.state(), { hash: "#task=2", list: false, task: true, y: 0 });
    assert.deepEqual(p.errors, []);
  });
}

test("the notice is in view on a list that comes back scrolled", TIMEOUT, async t => {
  const p = await tasksPage(t, { viewport: PHONE });
  assert.equal(await p.scrollTo(300), 300);
  await p.setHash("#task=2");
  await p.setHash("#task=abc");
  const at = await p.page.evaluate(() => ({
    y: window.scrollY, top: document.getElementById("list-notice").getBoundingClientRect().top,
  }));
  // The list where it was left; past it by the notice's height when the browser's
  // scroll anchoring keeps the rows still as the notice appears above them.
  assert.ok(at.y >= 300, `the list came back at ${at.y}`);
  assert.equal(at.top, 0);
});

test("the notice is gone, back on the list, after the next open", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=abc" });
  assert.equal(await p.page.isVisible("#list-notice"), true);
  await p.click(`${p.row("#inbox", 2)} td:nth-child(2)`);
  await p.click("#task-back");
  assert.equal(await p.page.isVisible("#list-notice"), false);
});

test("a read that fails otherwise says it could not load the task", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=13" });
  assert.deepEqual(await p.state(), { hash: "#task=13", list: false, task: true, y: 0 });
  assert.equal(await text(p.page.locator("#task-detail")), "Could not load task #13.");
  await p.click("#task-back");
  assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
});

// A read the stopped registry failed leaves the task view up with no task open; back
// while it is stopped, the page follows the list's hash once the registry answers.
test("back from a read the stopped registry failed shows the list once it answers",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  backend.stopRegistry();
  await p.setHash("#task=2");
  await p.go("back");
  backend.startRegistry();
  await p.poll();
  const { hash, list, task } = await p.state();
  assert.deepEqual({ hash, list, task }, { hash: "", list: true, task: false });
  assert.equal(await p.page.isVisible("#list-view"), true);
});

// ── leaving with a spec edit open ───────────────────────────────────────────

// Task 3 opened, its spec edit opened and its body changed by real key input, as
// Chromium counts a gesture before it shows beforeunload; then scrolled to an offset
// the list does not have. The list was left at its own offset, and task 6 opened from
// task 3 and gone back from first, so forward has a task to go to.
async function editing(t) {
  const p = await tasksPage(t, { viewport: SHORT });
  const listY = await p.scrollTo(10000);
  assert.ok(listY > 200, `the inbox scrolls only ${listY} px`);
  await p.click(`${p.row("#inbox", 3)} td:nth-child(2)`);
  await p.setHash("#task=6");
  await p.go("back");
  assert.equal((await p.state()).hash, "#task=3");
  await p.click("#task-detail button[data-spec-open]");
  const body = p.page.locator('#task-detail textarea[data-spec="body"]');
  await body.click();
  await p.page.keyboard.press("End");
  await p.page.keyboard.type(" More.");
  await p.settle();
  // Esc goes back only outside a text field.
  await p.page.evaluate(() => document.activeElement.blur());
  const y = await p.scrollTo(700);
  assert.equal(y, 700);
  assert.notEqual(y, listY);
  const draft = () => body.inputValue();
  const written = await draft();
  assert.match(written, / More\.$/);
  return { ...p, y, listY, draft, written };
}

const LEAVE = {
  "the back control": p => p.click("#task-back"),
  Esc: p => p.press("Escape"),
  "the browser's back": p => p.go("back"),
  "the browser's forward, to a task": p => p.go("forward"),
  "a hash naming another task": p => p.setHash("#task=6"),
};

for (const [how, leave] of Object.entries(LEAVE)) {
  test(`${how} with an edit's changes unsaved asks once; dismissed, nothing moves`,
       TIMEOUT, async t => {
    const p = await editing(t);
    const reads = p.reads.length;
    await leave(p);
    // A declined back or forward is undone by a traversal of its own, which may land
    // after the page went quiet. It asks nothing more and reads nothing.
    await p.page.waitForFunction(() => location.hash === "#task=3");
    await p.settle();
    assert.equal(p.reads.length, reads);
    assert.deepEqual(p.dialogs, ["confirm"]);
    assert.deepEqual(await p.state(), { hash: "#task=3", list: false, task: true, y: p.y });
    assert.equal(await p.draft(), p.written);
    // History reads as it did before: once the edit is discarded, one back from the
    // task reaches the list it was opened from.
    await p.click("#task-detail button[data-spec-discard]");
    await p.go("back");
    assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: p.listY });
    assert.deepEqual(p.dialogs, ["confirm"]);
  });

  test(`${how} with an edit's changes unsaved asks once; accepted, it is gone`, TIMEOUT,
       async t => {
    const p = await editing(t);
    p.helpers.accept();
    await leave(p);
    assert.deepEqual(p.dialogs, ["confirm"]);
    const now = await p.state();
    assert.notEqual(now.hash, "#task=3");
    await p.setHash("#task=3");
    assert.equal(await p.page.locator('#task-detail textarea[data-spec="body"]').count(), 0);
    assert.deepEqual(p.dialogs, ["confirm"]);
  });
}

// Two entries at once: the undo goes as far, not one step, and leaves every entry as
// it was: back from task 3 is task 6, and back from that the list.
test("a declined history.go(-2) asks once and leaves every entry as it was", TIMEOUT,
     async t => {
  const p = await tasksPage(t);
  await p.click(`${p.row("#inbox", 6)} td:nth-child(2)`);
  await p.setHash("#task=3");
  await p.click("#task-detail button[data-spec-open]");
  await p.page.locator('#task-detail textarea[data-spec="body"]').click();
  await p.page.keyboard.type(" More.");
  await p.settle();
  const reads = p.reads.length;
  await p.helpers.navigate(() => p.page.evaluate(() => window.history.go(-2)));
  await p.page.waitForFunction(() => location.hash === "#task=3");
  await p.settle();
  assert.deepEqual(p.dialogs, ["confirm"]);
  assert.equal(p.reads.length, reads);
  const { hash, list, task } = await p.state();
  assert.deepEqual({ hash, list, task }, { hash: "#task=3", list: false, task: true });
  await p.click("#task-detail button[data-spec-discard]");
  await p.go("back");
  assert.equal((await p.state()).hash, "#task=6");
  await p.go("back");
  assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
  assert.deepEqual(p.dialogs, ["confirm"]);
});

test("an edit with no changes is left unasked", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  await p.click("#task-detail button[data-spec-open]");
  await p.click("#task-back");
  assert.deepEqual(p.dialogs, []);
  assert.deepEqual(await p.state(), { hash: "", list: true, task: false, y: 0 });
});

test("closing the page with an edit's changes unsaved asks", TIMEOUT, async t => {
  const p = await editing(t);
  const asked = p.page.waitForEvent("dialog");
  await p.page.close({ runBeforeUnload: true });
  assert.equal((await asked).type(), "beforeunload");
});

test("closing the page with no edit, or one with no changes, asks nothing", TIMEOUT,
     async t => {
  for (const open of [false, true]) {
    const p = await tasksPage(t, { hash: "#task=3" });
    if (open) await p.click("#task-detail button[data-spec-open]");
    // A gesture, so a page that would ask could.
    await p.page.click("#task-detail h3");
    const closed = p.page.waitForEvent("close");
    await p.page.close({ runBeforeUnload: true });
    await closed;
    assert.deepEqual(p.dialogs, []);
  }
});

// ── the moves' labels, primary and caution ─────────────────────────────────

// The detail's action controls, in order: approve's row, then the moves and the break,
// each as [main, second, marks], its marks "primary" and "caution" as drawn; with the
// line naming the holder above them and the line approve's row holds without one.
async function controls(page) {
  return page.evaluate(() => {
    const text = el => (el ? el.textContent.trim() : "");
    const buttons = [...document.querySelectorAll(
      '#task-detail button[data-write="approve"], #task-detail button[data-write="move"], '
      + '#task-detail button[data-write="break"]')];
    return {
      holder: text(document.querySelector("#task-detail [data-holder]")),
      incomplete: text(document.querySelector("#task-detail [data-approve-row] > span")),
      buttons: buttons.map(b => [text(b.querySelector(".main")),
                                 text(b.querySelector(".second")),
                                 ["primary", "caution"].filter(c => b.classList.contains(c))
                                   .join(" ")]),
    };
  });
}

const HOLDER = "claude-3f2a9c1e-0000-4000-8000-000000000001 holds this task: a state "
  + "move or a break ends the claim; an edit or a note leaves it.";
const SUPERSEDES = n => `supersedes plan ${n}; no move restores it`;
const ENDS = "ends the claim";
// The moves every state shares, by the state they reach.
const TO = {
  landing: ["mark ready to land", "", ""],
  deferred: ["defer", "", ""],
  closed: ["close the task", "", ""],
  refined: ["move to refined", "", ""],
};

// Each state's controls, worked out by hand from tasks-backend.js's tasks and the
// scheme (tasks-ui/DESIGN.md, "One scheme of labels"). `act` brings the choices to the
// case named.
const STATES = [
  ["proposed, its plan superseded", 1, null, {
    holder: "", incomplete: "", buttons: [
      ["open without a plan", "", ""], TO.landing, TO.deferred, TO.closed] }],
  ["refined with no decisions", 6, null, {
    holder: "", incomplete: "", buttons: [
      ["approve and open", "revision 7 · plan 2", "primary"],
      ["send back for a new plan", SUPERSEDES(2), "caution"],
      TO.landing, TO.deferred, TO.closed] }],
  ["refined with its decisions as assumed", 9, null, {
    holder: "", incomplete: "", buttons: [
      ["approve and open", "revision 3 · plan 4", "primary"],
      ["send back for a new plan", SUPERSEDES(4), "caution"],
      TO.landing, TO.deferred, TO.closed] }],
  ["refined with a choice that differs", 10,
   p => p.page.check('#task-detail input[data-decision="0"][data-option="1"]'), {
     holder: "", incomplete: "", buttons: [
       ["approve with these answers, sending it back",
        `revision 3 · ${SUPERSEDES(5)}`, "primary"],
       ["send back without answering", SUPERSEDES(5), "caution"],
       TO.landing, TO.deferred, TO.closed] }],
  ["refined with an answer incomplete", 10, async p => {
    await p.page.uncheck('#task-detail input[data-decision="1"][data-option="0"]');
    await p.page.uncheck('#task-detail input[data-decision="1"][data-option="1"]');
  }, {
    holder: "",
    incomplete: "No approve until every decision is answered: decision 2 not yet. A "
      + 'picked "other" needs its text.',
    buttons: [["send back without answering", SUPERSEDES(5), "caution"],
              TO.landing, TO.deferred, TO.closed] }],
  ["refined with its plan answered", 15, null, {
    holder: "", incomplete: "", buttons: [
      ["send back for a new plan", SUPERSEDES(11), "caution"],
      ["reopen", "plan 11 as approved · revision 5", "primary"],
      TO.landing, TO.deferred, TO.closed] }],
  ["open and claimed", 3, null, {
    holder: HOLDER, incomplete: "", buttons: [
      ["move to proposed", `${SUPERSEDES(2)} · ${ENDS}`, "caution"],
      ["move to refined", ENDS, "caution"], ["mark ready to land", ENDS, "caution"],
      ["defer", ENDS, "caution"], ["close the task", ENDS, "caution"],
      ["break the claim", ENDS, "caution"]] }],
  ["open, not claimed, with no plan", 2, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", "", ""], TO.landing, TO.deferred, TO.closed] }],
  ["landing", 5, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", SUPERSEDES(2), "caution"], TO.refined,
      ["move to open", "", ""], TO.deferred, ["close the task", "", "primary"]] }],
  ["deferred with no plan", 7, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", "", ""], ["open without a plan", "", ""], TO.landing,
      TO.closed] }],
  ["deferred with a plan approved", 16, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", SUPERSEDES(12), "caution"], TO.refined,
      ["reopen", "plan 12 as approved · revision 4", ""], TO.landing, TO.closed] }],
  ["deferred with a plan no approve names", 17, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", SUPERSEDES(13), "caution"], TO.refined,
      ["open with plan 13",
       "no approve of plan 13 found: move it to refined to approve it", ""],
      TO.landing, TO.closed] }],
  ["closed with its plan answered", 14, null, {
    holder: "", incomplete: "", buttons: [
      ["move to proposed", SUPERSEDES(10), "caution"], TO.refined,
      ["reopen", "plan 10 as approved · revision 6", ""], TO.landing, TO.deferred] }],
];

for (const [name, id, act, expected] of STATES) {
  test(`${name}: each control's words, primary and caution`, TIMEOUT, async t => {
    const p = await tasksPage(t, { hash: `#task=${id}` });
    if (act) {
      await act(p);
      await p.settle();
    }
    assert.deepEqual(await controls(p.page), expected);
  });
}

// What the classes draw, as the browser computes it: the warning colour's border on a
// caution, as drawn and under the pointer, and the accent's fill on the primary. Task 5,
// landing, has both.
test("a caution is bordered in the warning colour, hovered too, and the primary filled",
     TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=5" });
  const HOLD = "rgb(210, 153, 34)";
  const ACCENT = "rgb(59, 130, 246)";
  const caution = p.page.locator('#task-detail button.caution[data-value="proposed"]');
  const primary = p.page.locator('#task-detail button.primary[data-value="closed"]');
  const style = (loc, prop) => loc.evaluate((el, name) => getComputedStyle(el)[name], prop);
  assert.equal(await style(caution, "borderTopColor"), HOLD);
  await caution.hover();
  assert.equal(await style(caution, "borderTopColor"), HOLD, "hovered");
  assert.equal(await style(primary, "backgroundColor"), ACCENT);
});

test("no control on any task reads a bare close", TIMEOUT, async t => {
  const p = await tasksPage(t);
  for (const [, id] of STATES) {
    await p.setHash(`#task=${id}`);
    const words = await p.page.locator("#task-detail button").evaluateAll(
      bs => bs.map(b => (b.querySelector(".main") || b).textContent.trim()));
    assert.ok(words.length > 0);
    assert.ok(!words.includes("close"), `task ${id}: ${words.join(", ")}`);
  }
});

// A move or an approve whose words are not its verb is named in its outcome as its
// button named it.
test("an outcome names its write by the words on its button", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=7" });
  await p.click('#task-detail button[data-write="move"][data-value="open"]');
  const outcome = () => p.page.evaluate(() => {
    const head = [...document.querySelectorAll("#task-detail h3")]
      .find(h => h.textContent === "Moves");
    return head.nextElementSibling.textContent.trim();
  });
  assert.equal(await outcome(), "Open without a plan: done.");
  await p.setHash("#task=6");
  await p.click('#task-detail button[data-verb="approve"]');
  assert.equal(await outcome(), "Approve and open: done. The task is open.");
});

// An approve that opens leaves its plan approved (`approved_at`), so moved back to
// refined it is reopened, never approved again, and the registry refuses a second one.
test("a plan approved and moved back to refined offers reopen, not approve", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { hash: "#task=8" });
  await p.click('#task-detail button[data-verb="approve"]');
  await p.click('#task-detail button[data-write="move"][data-value="refined"]');
  assert.deepEqual(await controls(p.page), {
    holder: "", incomplete: "", buttons: [
      ["send back for a new plan", SUPERSEDES(2), "caution"],
      ["reopen", "plan 2 as approved · revision 4", "primary"],
      TO.landing, TO.deferred, TO.closed] });
  assert.equal(await p.page.locator("#task-detail [data-approve-row]").count(), 0);
  assert.match(await text(p.page.locator("#task-detail div.plan > div.qual")),
               / · approved \d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  const again = backend.respond("POST", "/api/tasks/8/approve",
                                { revision: 4, answers: [] });
  assert.equal(again.status, 400);
  assert.match(again.json.detail, /approved already/);
});

test("a hidden note is unhidden, and a note's writes say they stay", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  // Note 11 is hidden on the timeline's first page.
  const unhide = p.page.locator('#task-detail button[data-write="hide"][data-note="11"]');
  assert.equal(await text(unhide.locator(".main")), "unhide");
  assert.equal(await text(unhide.locator(".second")), "agents read it again");
  const stays = "agents read it; it can be hidden, never removed";
  assert.equal(await text(p.page.locator(
    '#task-detail button[data-write="note"] .second')), stays);
  await p.click('#task-detail button[data-reply-open="14"]');
  assert.equal(await text(p.page.locator(
    '#task-detail button[data-write="handle"][data-value="reply"][data-note="14"] .second')),
               stays);
  await p.click('#task-detail button[data-write="hide"][data-note="11"]');
  const said = await p.page.evaluate(() => {
    const timeline = [...document.querySelectorAll("#task-detail h3")]
      .find(h => h.textContent.startsWith("Timeline"));
    return timeline.previousElementSibling.textContent.trim();
  });
  assert.match(said, /^Unhide note #11: done\./);
});

test("the slot's way to the newer read says read it again", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=6" });
  backend.editElsewhere(6);
  await p.poll();
  assert.equal(await text(p.page.locator("#task-detail button[data-show]")),
               "read it again");
});

test("the save says the revision, and that the claim stays on a claimed task", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { hash: "#task=12" });
  await p.click("#task-detail button[data-spec-open]");
  const save = p.page.locator('#task-detail button[data-write="edit"]');
  assert.equal(await text(save.locator(".main")), "save the edit");
  assert.equal(await text(save.locator(".second")), "revision 5 · the claim stays");
  assert.equal(await text(p.page.locator("#task-detail button[data-spec-discard]")),
               "discard the edit");
  await p.setHash("#task=11");
  await p.click("#task-detail button[data-spec-open]");
  assert.equal(await text(save.locator(".second")), "revision 2");
});

// The page no wider than the window, every state's moves, the note's add and the
// timeline's note controls inside it, and no write control in the detail clipping its
// words, at a desktop width and a phone's. A button not drawn has an empty box, which
// would always count as inside, so those are skipped.
for (const [name, viewport] of [["1280", { width: 1280, height: 900 }], ["390", PHONE]]) {
  test(`${name} px: every move lies in the window and no control clips its label`,
       TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport });
    for (const [state, id, act] of STATES) {
      await p.setHash(`#task=${id}`);
      if (act) {
        await act(p);
        await p.settle();
      }
      const bad = await p.page.evaluate(() => {
        const width = document.documentElement.clientWidth;
        const outside = [...document.querySelectorAll(
          '#task-detail button[data-write="approve"], #task-detail button[data-write="move"], '
          + '#task-detail button[data-write="break"], #task-detail button[data-write="note"], '
          + '#task-detail button[data-write="hide"], #task-detail button[data-write="handle"], '
          + "#task-detail button[data-reply-open]")]
          .filter(b => b.getClientRects().length)
          .filter(b => {
            const r = b.getBoundingClientRect();
            return r.left < 0 || r.right > width;
          });
        const clipped = [...document.querySelectorAll("#task-detail button[data-write]")]
          .filter(b => b.getClientRects().length)
          .filter(b => b.scrollWidth > b.clientWidth
                  || [...b.children].some(c => c.scrollWidth > c.clientWidth));
        // Approve's two lines inside its row, whose height is fixed.
        const row = document.querySelector("#task-detail [data-approve-row]");
        const approve = row && row.querySelector("button");
        const spills = approve && (approve.getBoundingClientRect().top
                                   < row.getBoundingClientRect().top
                                   || approve.getBoundingClientRect().bottom
                                   > row.getBoundingClientRect().bottom);
        const wide = document.documentElement.scrollWidth;
        return [...(wide > width ? [`the page is ${wide} px wide`] : []),
                ...outside.map(b => `outside: ${b.textContent.trim()}`),
                ...clipped.map(b => `clipped: ${b.textContent.trim()}`),
                ...(spills ? [`spills from its row: ${approve.textContent.trim()}`] : [])];
      });
      assert.deepEqual(bad, [], `${state}, task ${id}`);
    }
  });
}

// Below 960 px a timeline row stacks, its note the full width under the rest and its
// action wrapped where it must; from 960 px up it is a table row, its action on one
// line. Either way one line divides it from the next.
test("a timeline row stacks below 960 px, and the page fits the window either side",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  const note = backend.widenElsewhere(6);
  await p.setHash("#task=6");
  const drawn = async width => {
    await p.page.setViewportSize({ width, height: 900 });
    return p.page.evaluate(id => {
      const row = document.querySelector(
        `#task-detail button[data-write="hide"][data-note="${id}"]`).closest("tr");
      const cells = [...row.cells];
      const boxes = cells.map(c => c.getBoundingClientRect());
      const last = boxes.at(-1);
      const words = document.createRange();
      words.selectNodeContents(cells[2]);
      const ruled = el => getComputedStyle(el).borderBottomWidth !== "0px";
      return {
        action: cells[2].textContent,
        lines: words.getClientRects().length,
        sideBySide: boxes.slice(0, 3).every(b => b.top === boxes[0].top),
        note: last.top >= Math.max(...boxes.slice(0, 3).map(b => b.bottom)) ? "under"
          : last.left >= boxes[2].right ? "beside" : "neither",
        noteFills: last.width === row.getBoundingClientRect().width,
        ruled: [ruled(row), ...cells.map(ruled)],
        over: document.documentElement.scrollWidth
          - document.documentElement.clientWidth,
      };
    }, String(note));
  };
  const action = `note · #${note} · for you · handled · hidden from agents · submit_plan`
    + " · reply to #10";
  const stacked = { action, note: "under", noteFills: true,
                    ruled: [true, false, false, false, false], over: 0 };
  const { lines, sideBySide, ...phone } = await drawn(390);
  assert.deepEqual(phone, stacked);
  assert.ok(lines > 1, `the action takes ${lines} line at 390 px`);
  assert.deepEqual(await drawn(959), { ...stacked, lines: 1, sideBySide: true });
  assert.deepEqual(await drawn(960), {
    action, lines: 1, sideBySide: true, note: "beside", noteFills: false,
    ruled: [false, true, true, true, true], over: 0 });
});

// The boxes of every move, the break and every heading in the detail, in the page's
// coordinates, so a scroll that brings a choice into view moves none: what must stay
// put while approve is relabelled.
async function stillBoxes(page) {
  return page.evaluate(() => {
    const els = [...document.querySelectorAll(
      '#task-detail button[data-write="move"], #task-detail button[data-write="break"], '
      + "#task-detail h3")];
    return els.map(el => {
      const r = el.getBoundingClientRect();
      return [el.textContent.startsWith("Timeline") ? "Timeline" : el.dataset.value ?? "",
              r.left + window.scrollX, r.top + window.scrollY,
              el.matches("h3") ? 0 : r.width, r.height];
    });
  });
}

test("relabelling approve and send back, or an answer going incomplete and back, moves "
     + "no other box", TIMEOUT, async t => {
  for (const viewport of [DESKTOP, PHONE]) {
    const p = await tasksPage(t, { viewport, hash: "#task=10" });
    const before = await stillBoxes(p.page);
    const steps = [
      () => p.page.check('#task-detail input[data-decision="0"][data-option="1"]'),
      () => p.page.uncheck('#task-detail input[data-decision="1"][data-option="0"]'),
      () => p.page.uncheck('#task-detail input[data-decision="1"][data-option="1"]'),
      () => p.page.check('#task-detail input[data-decision="1"][data-option="0"]'),
      () => p.page.check('#task-detail input[data-decision="0"][data-option="0"]'),
    ];
    for (const [i, step] of steps.entries()) {
      await step();
      await p.settle();
      assert.deepEqual(await stillBoxes(p.page), before, `${viewport.width} px, step ${i}`);
    }
  }
});

test("the edit holding the moves moves no box", TIMEOUT, async t => {
  for (const viewport of [DESKTOP, PHONE]) {
    const p = await tasksPage(t, { viewport, hash: "#task=11" });
    await p.click("#task-detail button[data-spec-open]");
    const before = await stillBoxes(p.page);
    await p.page.fill('#task-detail input[data-spec="title"]', "Rotate");
    await p.settle();
    assert.equal(await p.page.locator('#task-detail button[data-verb="approve"]')
      .isDisabled(), true);
    assert.deepEqual(await stillBoxes(p.page), before, `${viewport.width} px`);
  }
});

// ── the way to the moves ────────────────────────────────────────────────────

const NARROW_AND_WIDE = [["1280", { width: 1280, height: 900 }], ["390", PHONE]];

// What of the moves block is out of reach where the page is scrolled now: a control or
// a line outside the window, under the notice line's place atop it, or behind another
// element. Empty, all of it can be read and pressed.
const outOfReach = page => page.evaluate(() => {
  const block = document.querySelector("[data-moves-head]").parentElement;
  const parts = [...block.querySelectorAll(
    "h3, button, input, .holder-line, .held-line, .empty")]
    .filter(el => el.getClientRects().length);
  return parts.filter(el => {
    const r = el.getBoundingClientRect();
    const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
    return r.top < 72 || r.bottom > innerHeight || r.left < 0
      || r.right > document.documentElement.clientWidth || !el.contains(hit);
  }).map(el => el.textContent.trim() || el.tagName);
});

for (const [name, viewport] of NARROW_AND_WIDE) {
  test(`${name} px: one click brings every move into the window, from any scroll`,
       { timeout: 180000 }, async t => {
    const p = await tasksPage(t, { viewport });
    const reach = async why => {
      const end = await p.scrollTo(1e6);
      for (const from of [0, Math.round(end / 2), end]) {
        await p.scrollTo(from);
        await p.page.click("#task-moves");
        assert.deepEqual(await outOfReach(p.page), [], `${why}, from ${from} of ${end}`);
      }
      return end;
    };
    for (const [state, id, act] of [...STATES, ["in markdown", 18, null]]) {
      await p.setHash(`#task=${id}`);
      if (act) {
        await act(p);
        await p.settle();
      }
      await reach(`${state}, task ${id}`);
    }
    // An edit that holds the moves, on the longest body and on a claimed task's block.
    for (const id of [20, 3]) {
      await p.setHash(`#task=${id}`);
      await p.click("#task-detail button[data-spec-open]");
      await p.page.fill('#task-detail input[data-spec="title"]', "Another title");
      await p.settle();
      assert.notEqual(await text(p.page.locator("[data-spec-held]")), "");
      assert.ok(await reach(`an edit open, task ${id}`) > viewport.height);
      p.helpers.accept();
    }
  });

  test(`${name} px: from the control by the keyboard, Tab goes to the first move`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=3" });
    await p.page.focus("#task-moves");
    await p.page.keyboard.press("Enter");
    const { y } = await p.state();
    assert.ok(y > 0);
    await p.page.keyboard.press("Tab");
    assert.equal(await p.page.evaluate(
      () => document.activeElement.querySelector(".main")?.textContent), "move to proposed");
    assert.equal((await p.state()).y, y);
  });

  // Short, so the page scrolls far and does not end first.
  test(`${name} px: no control comes under the pointer that went to the moves, and a `
       + "second click there scrolls nothing", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport: { ...viewport, height: 500 },
                                   hash: "#task=10" });
    const was = await p.page.locator("#task-moves").boundingBox();
    const at = [was.x + was.width / 2, was.y + was.height / 2];
    await p.page.mouse.click(...at);
    const { y } = await p.state();
    assert.ok(y > 0);
    const under = await p.page.evaluate(b => [...document.querySelectorAll(
      "#task-detail :is(button, input, textarea, select, summary)")].filter(el => {
      const r = el.getBoundingClientRect();
      return r.width && r.left < b.x + b.width && r.right > b.x
        && r.top < b.y + b.height && r.bottom > b.y;
    }).map(el => el.textContent.trim()), was);
    assert.deepEqual(under, []);
    await p.page.mouse.click(...at);
    assert.equal((await p.state()).y, y);
  });

  test(`${name} px: a double-click on the control leaves the focus on the moves' heading `
       + "and selects no text", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport: { ...viewport, height: 500 },
                                   hash: "#task=10" });
    await p.page.dblclick("#task-moves");
    assert.deepEqual(await p.page.evaluate(
      () => [document.activeElement.textContent, String(window.getSelection())]),
                     ["Moves", ""]);
  });

  // Scrolled so that the control, clicked before the strip sticks, was where the strip's
  // blank lower edge is once it does.
  test(`${name} px: a double-click whose second click lands on the strip's edge leaves `
       + "the focus on the heading", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport: { ...viewport, height: 500 },
                                   hash: "#task=10" });
    const top = await p.page.locator("#task-moves").boundingBox();
    await p.scrollTo(top.y + top.height / 2 - 41);
    const now = await p.page.locator("#task-moves").boundingBox();
    const at = [now.x + now.width / 2, now.y + now.height / 2];
    await p.page.mouse.dblclick(...at);
    assert.equal(await p.page.evaluate(
      ([x, y]) => document.elementFromPoint(x, y).className, at), "task-strip");
    assert.equal(await p.page.evaluate(() => document.activeElement.textContent), "Moves");
    await p.page.keyboard.press("Tab");
    assert.equal(await p.page.evaluate(
      () => document.activeElement.dataset.verb), "approve");
  });

  test(`${name} px: no control the keyboard moves up to is behind the bands atop the page`,
       TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=3" });
    backend.editElsewhere(3);
    await p.poll();
    await p.page.focus("#task-detail textarea[data-note]");
    const behind = [];
    let steps = 0;
    for (let id = ""; id !== "task-back"; steps++) {
      assert.ok(steps < 300, "Shift+Tab never reached the strip");
      await p.page.keyboard.press("Shift+Tab");
      const now = await p.page.evaluate(() => {
        const el = document.activeElement;
        const r = el.getClientRects()[0];
        const hit = document.elementFromPoint((r.left + r.right) / 2, r.top + 2);
        return { id: el.id, seen: el.contains(hit), says: el.textContent.trim() };
      });
      id = now.id;
      assert.notEqual(now.says, "Moves", "the heading is no stop of the Tab key's");
      if (!now.seen) behind.push(now.says);
    }
    assert.ok(steps > 50, `only ${steps} controls: the timeline's folds are among them`);
    assert.deepEqual(behind, []);
  });

  // At five decisions, the most a plan holds, the line is at its longest.
  test(`${name} px: the line in approve's place lies in its row and the window`, TIMEOUT,
       async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=10" });
    const spills = () => p.page.evaluate(() => {
      const row = document.querySelector("[data-approve-row]");
      const box = row.getBoundingClientRect();
      const said = document.createRange();
      said.selectNodeContents(row.firstElementChild);
      return [row.firstElementChild, said].map(el => el.getBoundingClientRect())
        .filter(r => r.top < box.top || r.bottom > box.bottom || r.left < box.left
                || r.right > Math.min(box.right, document.documentElement.clientWidth))
        .length;
    });
    await p.page.uncheck('#task-detail input[data-decision="1"][data-option="0"]');
    await p.page.uncheck('#task-detail input[data-decision="1"][data-option="1"]');
    await p.settle();
    assert.equal(await spills(), 0);
    await p.page.evaluate(async () => {
      const { incompleteText } = await import("/tasks.js");
      document.querySelector("[data-approve-row] > span").textContent
        = incompleteText([0, 1, 2, 3, 4]);
    });
    assert.match(await text(p.page.locator("[data-approve-row]")), /decisions 1, 2, 3, 4, 5 /);
    assert.equal(await spills(), 0);
  });

  test(`${name} px: typing a parent and clearing it moves no move`, TIMEOUT, async t => {
    for (const id of [3, 10]) {
      const p = await tasksPage(t, { viewport, hash: `#task=${id}` });
      const boxesNow = () => p.page.locator(
        '#task-detail :is([data-write="move"], [data-write="break"], [data-write="approve"])')
        .evaluateAll(bs => bs.map(b => {
          const r = b.getBoundingClientRect();
          return [r.left, r.top + window.scrollY, r.width, r.height];
        }));
      const before = await boxesNow();
      const reparent = p.page.locator('#task-detail button[data-write="reparent"]');
      await p.page.fill("#task-detail input[data-parent]", "#2");
      assert.equal(await reparent.count(), 1);
      assert.deepEqual(await boxesNow(), before, `task ${id}, typed`);
      await p.page.fill("#task-detail input[data-parent]", "");
      assert.deepEqual(await boxesNow(), before, `task ${id}, cleared`);
    }
  });
}

// ── the control just pressed stays where it was ─────────────────────────────

const SEND_BACK = '#task-detail button[data-verb="send back"]';

// The detail's write control under a point of the window, as "<write> <value>", or null.
const controlAt = (page, at) => page.evaluate(([x, y]) => {
  const btn = document.elementFromPoint(x, y)?.closest("#task-detail button[data-write]");
  return btn ? `${btn.dataset.write} ${btn.dataset.value}`.trim() : null;
}, at);

// Gone to the moves, the control clicked at its middle, and the page settled: the point,
// what was there, and the page's offset when it was clicked.
async function pressAtMoves(p, selector) {
  await p.page.click("#task-moves");
  const r = await p.page.locator(selector).boundingBox();
  const at = [r.x + r.width / 2, r.y + r.height / 2];
  const was = await controlAt(p.page, at);
  const { y } = await p.state();
  await p.page.mouse.click(...at);
  await p.settle();
  return { at, was, y };
}

// The line saying what the last move came to can be read: in the window, below the bands
// atop it, and behind nothing.
const outcomeInView = page => page.evaluate(() => {
  const block = document.querySelector("[data-moves-head]").parentElement;
  const el = block.querySelector(":scope > .empty:not([hidden])");
  const r = el.getBoundingClientRect();
  const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
  return r.top >= 72 && r.bottom <= innerHeight && el.contains(hit);
});

// The two ways a send back leaves the task refined and the page with more above its
// buttons: lost before it lands, and refused after another session's edit.
const NOT_LANDED = {
  "lost before it lands": () => backend.dropNextWrite(),
  "refused after an edit elsewhere": id => backend.editElsewhere(id),
};

for (const [name, viewport] of [...NARROW_AND_WIDE,
                                ["1280 by 1800", { width: 1280, height: 1800 }]]) {
  for (const [how, fail] of Object.entries(NOT_LANDED)) {
    test(`${name} px: a send back ${how} stays under the pointer, and a second click `
         + "there is another send back", TIMEOUT, async t => {
      // Task 6's plan already lagged its task, so an edit adds no line to it.
      for (const id of how.startsWith("lost") ? [6, 11] : [11]) {
        const p = await tasksPage(t, { viewport, hash: `#task=${id}` });
        fail(id);
        const { at, was } = await pressAtMoves(p, SEND_BACK);
        assert.equal(was, "move proposed");
        if (how.startsWith("lost")) {
          assert.equal(await outcomeInView(p.page), true, `task ${id}'s outcome`);
        }
        assert.equal(await controlAt(p.page, at), was, `task ${id}`);
        await p.page.mouse.click(...at);
        await p.settle();
        assert.deepEqual(p.writes, [`/api/tasks/${id}/move`, `/api/tasks/${id}/move`]);
        assert.deepEqual(p.errors, []);
      }
    });
  }
}

for (const [name, viewport] of NARROW_AND_WIDE) {
  test(`${name} px: a reparent and a break lost before they land stay under the pointer`,
       TIMEOUT, async t => {
    for (const [kind, path] of [["reparent", "reparent"], ["break", "break-claim"]]) {
      const p = await tasksPage(t, { viewport, hash: "#task=3" });
      if (kind === "reparent") await p.page.fill("#task-detail input[data-parent]", "#2");
      backend.dropNextWrite();
      const { at, was } = await pressAtMoves(p, `#task-detail button[data-write="${kind}"]`);
      assert.equal(was, kind);
      assert.equal(await controlAt(p.page, at), kind);
      await p.page.mouse.click(...at);
      await p.settle();
      assert.deepEqual(p.writes, [`/api/tasks/3/${path}`, `/api/tasks/3/${path}`]);
    }
  });

  // On task 11, whose plan was current: an edit elsewhere adds a line above its moves.
  test(`${name} px: an approve is not held: a refused one leaves none under the pointer, `
       + "a landed one scrolls nothing", TIMEOUT, async t => {
    const approve = '#task-detail button[data-write="approve"]';
    let p = await tasksPage(t, { viewport, hash: "#task=11" });
    backend.editElsewhere(11);
    const refused = await pressAtMoves(p, approve);
    assert.equal(refused.was, "approve");
    assert.notEqual(await controlAt(p.page, refused.at), "approve");
    assert.equal((await p.state()).y, refused.y);
    // Short, so that the page does not end first.
    p = await tasksPage(t, { viewport: { ...viewport, height: 500 }, hash: "#task=6" });
    const landed = await pressAtMoves(p, approve);
    assert.equal(await p.page.locator(approve).count(), 0);
    assert.equal((await p.state()).y, landed.y);
  });
}

// A write that lands takes its control away, and no other is held in its place. A note and
// an edit are outside the moves, left where the redraw puts them.
test("a move that landed, and a note or an edit that did not, scroll nothing", TIMEOUT,
     async t => {
  // Short, so that the page does not end first.
  const viewport = { width: 1280, height: 500 };
  for (const [id, which] of [[6, '[data-verb="send back"]'], [6, '[data-verb="defer"]'],
                             [3, '[data-write="break"]'], [6, '[data-write="reparent"]']]) {
    const p = await tasksPage(t, { viewport, hash: `#task=${id}` });
    if (which.includes("reparent")) {
      await p.page.fill("#task-detail input[data-parent]", "#2");
    }
    const { y } = await pressAtMoves(p, `#task-detail button${which}`);
    assert.ok(y > 0);
    assert.equal(await p.page.locator(`#task-detail button${which}`).count(), 0);
    assert.equal((await p.state()).y, y, which);
  }
  for (const kind of ["note", "edit"]) {
    const p = await tasksPage(t, { viewport, hash: "#task=6" });
    if (kind === "note") await p.page.fill("#task-detail textarea[data-note]", "Seen.");
    else {
      await p.click("#task-detail button[data-spec-open]");
      await p.page.fill('#task-detail input[data-spec="title"]', "Another title");
    }
    const send = p.page.locator(`#task-detail button[data-write="${kind}"]`);
    await send.scrollIntoViewIfNeeded();
    const { y } = await p.state();
    // An edit's save is above the moves: a longer body elsewhere is what shifts it.
    if (kind === "note") backend.dropNextWrite();
    else backend.editElsewhere(6);
    await send.click();
    await p.settle();
    assert.equal(p.writes.length, 1);
    assert.equal(await send.count(), 1);
    assert.equal((await p.state()).y, y, kind);
  }
});

test("the height that let a short page scroll goes with the next draw", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { viewport: { width: 1280, height: 1800 },
                                 hash: "#task=11" });
  const height = () => p.page.locator("#task-detail").evaluate(el => el.offsetHeight);
  backend.editElsewhere(11);
  await pressAtMoves(p, SEND_BACK);
  const kept = await height();
  const short = await p.page.evaluate(() => innerHeight
    - document.getElementById("task-detail").getBoundingClientRect().bottom);
  assert.ok(Math.abs(short) < 1, `the detail ends ${short} px above the window's bottom`);
  await p.click("#task-detail button[data-show]");
  const redrawn = await height();
  assert.ok(redrawn < kept, `${redrawn} px redrawn, ${kept} px before`);
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  assert.equal(redrawn, await height());
});

test("the height goes too when the next task cannot be read", TIMEOUT, async t => {
  const p = await tasksPage(t, { viewport: NARROW_AND_WIDE[0][1], hash: "#task=6" });
  const height = () => p.page.locator("#task-detail").evaluate(el => el.offsetHeight);
  backend.dropNextWrite();
  await pressAtMoves(p, SEND_BACK);
  await p.setHash("#task=13");
  assert.equal(await text(p.page.locator("#task-detail")), "Could not load task #13.");
  const failed = await height();
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  assert.equal(failed, await height());
});

// The task is then drawn as it was, with its controls: the one pressed is held.
test("a send back that landed while the read after it failed stays under the pointer",
     TIMEOUT, async t => {
  const p = await tasksPage(t, { viewport: NARROW_AND_WIDE[0][1], hash: "#task=6" });
  backend.failReadsOf(6);
  const { at, was } = await pressAtMoves(p, SEND_BACK);
  assert.equal(was, "move proposed");
  assert.equal(await controlAt(p.page, at), was);
});

// The registry stopped under a move: the page hides the task, where nothing has a place.
test("a move not sent leaves the page no higher once the registry answers", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { viewport: { width: 1280, height: 1800 },
                                 hash: "#task=11" });
  backend.stopRegistry();
  await pressAtMoves(p, SEND_BACK);
  backend.startRegistry();
  await p.poll();
  assert.equal(await p.page.isVisible(SEND_BACK), true);
  const bottoms = await p.page.evaluate(() => {
    const detail = document.getElementById("task-detail");
    return [detail, detail.lastElementChild].map(el => el.getBoundingClientRect().bottom);
  });
  assert.ok(bottoms[0] - bottoms[1] < 40, `blank below the detail: ${bottoms}`);
});

// Sent on task 6, left for task 11, and back on 6 before its read is answered: the
// refusal draws 6 while 11 is still drawn, whose send back is not the one pressed.
test("a move refused while another task is drawn leaves its task at the top", TIMEOUT,
     async t => {
  let hold = false;
  const p = await tasksPage(t, { viewport: NARROW_AND_WIDE[0][1], hash: "#task=6",
                                 last: (method, path) => hold && (method === "POST"
                                   || path === "/api/tasks/6") });
  hold = true;
  backend.editElsewhere(6);
  await p.page.evaluate(() => {
    const detail = document.getElementById("task-detail");
    window.topsSeen = [];
    new MutationObserver(() => {
      const head = detail.querySelector("h3")?.textContent.slice(0, 3);
      const back = detail.querySelector('button[data-verb="send back"]');
      window.topsSeen.push([head, back && back.getBoundingClientRect().top]);
      if (head === "#11") location.hash = "#task=6";
    }).observe(detail, { childList: true });
  });
  // In one turn of the page, so the refusal cannot be let through before task 11's read.
  await p.page.evaluate(sel => {
    document.querySelector(sel).click();
    location.hash = "#task=11";
  }, SEND_BACK);
  await p.settle();
  const seen = await p.page.evaluate(() => window.topsSeen);
  assert.deepEqual(seen.map(([head]) => head), ["#11", "#6 ", "#6 "]);
  assert.ok(seen[1][1] > seen[0][1], "the send back drawn next is the lower one");
  assert.deepEqual(await p.state(), { hash: "#task=6", list: false, task: true, y: 0 });
});

// ── the way to the moves: its double-click ──────────────────────────────────

// The second click by its `detail`, on a button the detail's handler works, on a fold the
// browser does, and on the strip's back control. A click of its own, and a double-click after one, work as ever.
test("a double-click on the control works nothing on the page with its second click",
     TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const clickWith = (selector, detail) => p.page.locator(selector).first().evaluate(
    (el, n) => el.dispatchEvent(new MouseEvent("click",
                                               { bubbles: true, cancelable: true, detail: n })),
    detail);
  const source = "#task-detail button[data-source-toggle]";
  const fold = "#task-detail details:has(button[data-task]) > summary";
  const shown = () => p.page.evaluate(([s, f]) => [
    document.querySelector(s).textContent, document.querySelector(f).parentElement.open],
                                      [source, fold]);
  const first = await shown();
  const other = ["show rendered", !first[1]];
  assert.equal(first[0], "show source");
  for (const selector of [source, fold]) {
    await p.page.click("#task-moves");
    await clickWith(selector, 2);
    assert.deepEqual(await shown(), first, `${selector}, a second click`);
  }
  await p.page.click("#task-moves");
  await clickWith("#task-back", 2);
  assert.equal((await p.state()).hash, "#task=3");
  await clickWith(source, 1);
  await clickWith(fold, 1);
  assert.deepEqual(await shown(), other);
  await clickWith(source, 2);
  await clickWith(fold, 2);
  assert.deepEqual(await shown(), first);
});

// Enter's click has a `detail` of 0: it is no second click, on a control or on back.
test("after a click on the control, Enter works a control in the detail and in the strip",
     TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const source = p.page.locator("#task-detail button[data-source-toggle]");
  await p.page.click("#task-moves");
  await source.focus();
  await p.page.keyboard.press("Enter");
  assert.equal(await text(source), "show rendered");
  await p.page.click("#task-moves");
  await p.page.focus("#task-back");
  await p.press("Enter");
  assert.equal((await p.state()).list, true);
});

// The strip's own controls, under the same guard as the detail.
test("back goes back on a click and on a double-click, after the way to the moves too",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  for (const press of ["click", "dblclick"]) {
    for (const jump of [false, true]) {
      await p.setHash("#task=3");
      if (jump) await p.page.click("#task-moves");
      // By the mouse, since the first click takes the control off the page.
      const b = await p.page.locator("#task-back").boundingBox();
      await p.page.mouse[press](b.x + b.width / 2, b.y + b.height / 2);
      await p.settle();
      const { list, task } = await p.state();
      assert.deepEqual({ list, task }, { list: true, task: false }, `${press}, ${jump}`);
    }
  }
  assert.deepEqual(p.writes, []);
});

test("the way to the moves is shown only while the task named is drawn", TIMEOUT,
     async t => {
  const p = await tasksPage(t, { hash: "#task=13" });
  const shown = () => p.page.isVisible("#task-moves");
  assert.equal(await text(p.page.locator("#task-detail")), "Could not load task #13.");
  assert.equal(await shown(), false, "a failed first read");
  await p.setHash("#task=3");
  assert.equal(await shown(), true);
  // As the page has just followed the hash to another task, its read not answered.
  const loading = await p.page.evaluate(() => new Promise(done => {
    window.addEventListener("hashchange",
                            () => done(document.getElementById("task-moves").hidden),
                            { once: true });
    location.hash = "#task=6";
  }));
  assert.equal(loading, true, "another task loading");
  await p.settle();
  assert.equal(await shown(), true);
  // The same task read again, and the read failed: the relay's own error, since a
  // registry that stopped takes the whole task view off the screen.
  backend.editElsewhere(6);
  await p.poll();
  await p.page.route("**/api/tasks/6", route => route.fulfill(
    { status: 500, contentType: "application/json", body: "{}" }));
  await p.click("#task-detail button[data-show]");
  assert.equal(await text(p.page.locator("#task-detail")), "Could not load task #6.");
  assert.equal(await shown(), false, "a failed read again");
});

// ── agent markdown ──────────────────────────────────────────────────────────

// Task 18's fields drawn as markdown, in the order the detail draws them, each as its
// drawn form's textContent and its count of hidden characters: the spelled source less
// exactly the delimiters markdownBlock drops (a heading's hashes and the space after
// them, a bullet and the space after it, emphasis and backtick delimiters, a fence's
// backticks or tildes), worked out by hand from tasks-backend.js.
const DRAWN = [
  ["the body", "Head\\u202eing ##\n"
    + "\n"
    + "A em\\u200b and strong and co\\u202ede, a [link](https://example.invalid/x).\n"
    + "![img](https://example.invalid/i.png) <img src=\"https://example.invalid/j.png\"> "
    + "<!-- a \\u200bcomment -->\n"
    + "\n"
    + "bul\\u200blet\n"
    + "  nested\n"
    + "1. one\n2. two\n5. five\\u202e\n"
    + "\n"
    + "sh\\u200b\n"
    + "echo \\u202ehi\n"
    + "\n"
    + " ascii-info\n"
    + "plain\n"
    + "\n"
    + "Line with CR LF\\u000d\n"
    + "end", 9],
  ["the question", "Which store\\u202e?", 1],
  ["why", "Because x.", 0],
  ["option 1", "sqlite", 0],
  ["its meaning", "Small.", 0],
  // A label is drawn inline only: a heading or an item in it is drawn as typed.
  ["option 2", "# not a heading\n- nor a list", 0],
  ["its meaning", "a\nb", 0],
  ["approach", "Plan\nKeep x\\u200b and y.", 1],
  ["tests", "one\ntwo", 0],
  ["out of scope", "None.", 0],
  ["risks", "None known.", 0],
  ["review verdict", "Passes.", 0],
  ["the plan's note", "Planned.", 0],
  ["the note", "lower_case\nPlan\nSee this.\nx\n\ny", 0],
];

// Every markdown field in the detail, read on its drawn form's own element, not the
// field's, which holds the source form and the note too: its textContent, its innerText
// with runs of line breaks made one (innerText adds breaks around blocks, and is what
// CSS shows, a text-transform included), the count its note gives, and whether the
// field and each form are drawn.
async function mdFields(page) {
  return page.evaluate(() => [...document.querySelectorAll("#task-detail .md-field")]
    .map(field => {
      const drawn = field.querySelector(":scope > .md");
      const source = field.querySelector(":scope > .md-source");
      const note = field.querySelector(":scope > .empty.warn");
      return { text: drawn.textContent,
               inner: drawn.innerText.replace(/\n+/g, "\n").replace(/^\n|\n$/g, ""),
               hidden: note ? Number(note.textContent.split(" ")[0]) : 0,
               shown: field.getClientRects().length > 0,
               drawn: drawn.getClientRects().length > 0,
               source: source.getClientRects().length > 0 };
    }));
}

test("each markdown field draws its spelled source less exactly its delimiters, "
     + "and counts what it spells", TIMEOUT, async t => {
  const offOrigin = [];
  const p = await tasksPage(t, { hash: "#task=18" });
  p.page.on("request", r => {
    if (!r.url().startsWith(ORIGIN) && !r.url().startsWith("data:")) offOrigin.push(r.url());
  });
  const fields = await mdFields(p.page);
  assert.deepEqual(fields.map(f => [f.text, f.hidden]),
                   DRAWN.map(([, drawn, hidden]) => [drawn, hidden]));
  assert.deepEqual(fields.map(f => f.inner),
                   DRAWN.map(([, drawn]) => drawn.replace(/\n+/g, "\n").replace(/\n$/, "")));
  assert.ok(fields.every(f => f.drawn && !f.source), "the drawn form shows, the source not");
  // Built of the subset's elements, and of nothing that shows or fetches anything else.
  const made = await p.page.evaluate(() => {
    const detail = document.getElementById("task-detail");
    const body = detail.querySelector(".task-body > .md");
    const comments = document.createTreeWalker(detail, NodeFilter.SHOW_COMMENT);
    return {
      missing: ["h2", "p", "ul", "ol", "li", "em", "strong", "code", "pre"]
        .filter(tag => !body.querySelector(tag)),
      foreign: [...detail.querySelectorAll("a, img, script, iframe, object, embed")]
        .map(el => el.localName),
      comment: comments.nextNode() !== null,
      markers: [...detail.querySelectorAll(".md li")]
        .map(li => getComputedStyle(li).listStyleType),
      lists: [...detail.querySelectorAll(".md :is(ul, ol)")]
        .map(l => [l.localName, l.children.length, getComputedStyle(l).paddingLeft,
                   getComputedStyle(l).marginTop]),
      labels: detail.querySelectorAll(".option-label :is(h1, li)").length,
      pre: [...body.querySelectorAll("pre")].map(el => getComputedStyle(el).whiteSpace),
      // Every drawn element's text in a colour of its own, over its background, and at
      // a size: text no colour or size can hide.
      faint: [...detail.querySelectorAll(".md, .md *")]
        .filter(el => el.getClientRects().length > 0)
        .filter(el => {
          const style = getComputedStyle(el);
          let under = "rgb(15, 17, 21)";
          for (let up = el; up; up = up.parentElement) {
            const fill = getComputedStyle(up).backgroundColor;
            if (fill !== "rgba(0, 0, 0, 0)") {
              under = fill;
              break;
            }
          }
          return style.color === under || /, 0\)$/.test(style.color)
            || !(parseFloat(style.fontSize) > 0);
        })
        .map(el => `${el.localName}.${el.className}`),
      // A bullet item shows a disc where its bullet was, which the stylesheet draws.
      discs: [...body.querySelectorAll("ul > li > .md-bullet")]
        .map(b => getComputedStyle(b, "::before").content),
    };
  });
  assert.deepEqual(made.missing, [], "every element of the subset is drawn");
  assert.deepEqual(made.foreign, []);
  assert.equal(made.comment, false);
  assert.deepEqual(made.markers, Array(11).fill("none"), "no browser marker on any item");
  // The body's bullets, then its numbers; an option's meaning; the plan's tests; the
  // note's two items, a blank line apart. None indented or spaced by the browser.
  assert.deepEqual(made.lists, [["ul", 2, "0px", "0px"], ["ol", 3, "0px", "0px"],
                                ["ul", 2, "0px", "0px"], ["ul", 2, "0px", "0px"],
                                ["ul", 1, "0px", "0px"], ["ul", 1, "0px", "0px"]]);
  assert.equal(made.labels, 0, "a label draws no heading and no list");
  assert.deepEqual(made.pre, ["pre-wrap", "pre-wrap"]);
  assert.deepEqual(made.faint, [], "no drawn text is hidden by its colour or size");
  assert.deepEqual(made.discs, ['"• "', '"• "']);
  await p.poll();
  assert.deepEqual(offOrigin, []);
});

test("an agent's heading never looks like the detail's own", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=18" });
  const sizes = await p.page.evaluate(() => {
    const own = getComputedStyle(document.querySelector("#task-detail > h3")).fontSize;
    const agents = [...document.querySelectorAll(
      "#task-detail .md-field :is(h1, h2, h3, h4, h5, h6)")];
    const text = getComputedStyle(document.querySelector("#task-detail .md p"));
    // A size of its own, apart from the detail's 14px; nothing else of the page's heading
    // rules: no capitals, spacing, dimming or margin.
    return { own, agents: agents.map(h => {
      const style = getComputedStyle(h);
      return [h.localName, h.textContent, style.fontSize, style.textTransform,
              style.letterSpacing, style.color === text.color, style.marginTop,
              style.marginBottom];
    }) };
  });
  assert.equal(sizes.own, "14px");
  assert.deepEqual(sizes.agents, [
    ["h2", "Head\\u202eing ##\n", "17px", "none", "normal", true, "0px", "0px"],
    ["h3", "Plan\n", "15px", "none", "normal", true, "0px", "0px"],
    ["h2", "lower_case\n", "17px", "none", "normal", true, "0px", "0px"],
    ["h3", "Plan\n", "15px", "none", "normal", true, "0px", "0px"],
  ]);
});

for (const [name, viewport] of [["desktop", DESKTOP], ["narrow", PHONE]]) {
  test(`${name}: a revised plan opens whole, its toggle flips both ways, `
       + "and its label stays on one line", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=18" });
    const toggle = "#task-detail button[data-plan-view]";
    const whole = p.page.locator("#task-detail .plan-whole");
    const changes = p.page.locator("#task-detail .plan-changes");
    const labelMetrics = () => p.page.locator(toggle).evaluate(el => {
      const style = getComputedStyle(el);
      return {
        height: el.getBoundingClientRect().height,
        lineHeight: parseFloat(style.lineHeight),
        padding: parseFloat(style.paddingTop) + parseFloat(style.paddingBottom),
        border: parseFloat(style.borderTopWidth) + parseFloat(style.borderBottomWidth),
      };
    });
    const assertOneLine = async which => {
      const m = await labelMetrics();
      assert.ok(m.height <= m.lineHeight + m.padding + m.border + 2,
                `${name} (${which}): height ${m.height} > `
                + `${m.lineHeight + m.padding + m.border + 2}`);
    };
    assert.equal(await whole.evaluate(el => el.hidden), false);
    assert.equal(await changes.evaluate(el => el.hidden), true);
    assert.equal(await p.page.locator(toggle).getAttribute("data-plan-view"), "changes");
    assert.equal(await text(p.page.locator(toggle)), "show what changed from plan 20");
    assert.equal(await text(p.page.locator(toggle).locator("..")),
                 "show what changed from plan 20");
    await assertOneLine("changes toggle");
    await p.click(toggle);
    assert.equal(await whole.evaluate(el => el.hidden), true);
    assert.equal(await changes.evaluate(el => el.hidden), false);
    assert.equal(await p.page.locator(toggle).getAttribute("data-plan-view"), "whole");
    assert.equal(await text(p.page.locator(toggle)), "show the whole plan");
    assert.equal(await text(p.page.locator(toggle).locator("..")), "show the whole plan");
    await assertOneLine("whole toggle");
    await p.click(toggle);
    assert.equal(await whole.evaluate(el => el.hidden), false);
    assert.equal(await changes.evaluate(el => el.hidden), true);
    assert.equal(await p.page.locator(toggle).getAttribute("data-plan-view"), "changes");
    assert.equal(await text(p.page.locator(toggle)), "show what changed from plan 20");
    assert.equal(await text(p.page.locator(toggle).locator("..")),
                 "show what changed from plan 20");
    await assertOneLine("changes toggle again");
  });

  test(`${name}: show source shows every field as typed and back, keeping what was typed `
       + "and the plan's view, and its box stays put", TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport, hash: "#task=18" });
    const toggle = "#task-detail button[data-source-toggle]";
    // In the page's coordinates: a click scrolls what it clicks into view.
    const box = () => p.page.locator(toggle).evaluate(el => {
      const r = el.getBoundingClientRect();
      return [r.left + window.scrollX, r.top + window.scrollY, r.width, r.height];
    });
    await p.click('#task-detail button[data-plan-view="changes"]');
    await p.click('#task-detail input[data-decision="0"][data-option="other"]');
    await p.page.fill('#task-detail textarea[data-other="0"]', "Neither: *both*.");
    await p.settle();
    const at = await box();
    await p.click(toggle);
    assert.deepEqual(await box(), at);
    assert.equal(await text(p.page.locator(toggle)), "show rendered");
    assert.ok((await mdFields(p.page)).filter(f => f.shown).every(f => !f.drawn && f.source),
              "the shown fields show source, not the drawn form");
    assert.equal(await p.page.locator("#task-detail .task-body > .md-source").textContent(),
                 "## Head\\u202eing ##\n\nA *em\\u200b* and **strong** and `co\\u202ede`, a "
                 + "[link](https://example.invalid/x).\n![img](https://example.invalid/i.png) "
                 + "<img src=\"https://example.invalid/j.png\"> <!-- a \\u200bcomment -->\n\n"
                 + "- bul\\u200blet\n  - nested\n1. one\n2. two\n5. five\\u202e\n\n"
                 + "```sh\\u200b\necho \\u202ehi\n```\n~~~ ascii-info\nplain\n~~~\n"
                 + "Line with CR LF\\u000d\nend");
    await p.click(toggle);
    assert.deepEqual(await box(), at);
    assert.equal(await text(p.page.locator(toggle)), "show source");
    assert.ok((await mdFields(p.page)).filter(f => f.shown).every(f => f.drawn && !f.source));
    // Nothing was redrawn: the other text and the diff view are as they were left.
    assert.equal(await p.page.inputValue('#task-detail textarea[data-other="0"]'),
                 "Neither: *both*.");
    assert.equal(await text(p.page.locator("#task-detail button[data-plan-view]")),
                 "show the whole plan");
    // Toggling back to the whole plan shows all of its fields rendered too.
    await p.click('#task-detail button[data-plan-view="whole"]');
    const backWhole = await mdFields(p.page);
    assert.equal(backWhole.filter(f => f.shown).length, DRAWN.length);
    assert.ok(backWhole.filter(f => f.shown).every(f => f.drawn && !f.source));
    // Shown as source, it stays so through opening an edit, which redraws the detail.
    await p.click(toggle);
    await p.click("#task-detail button[data-spec-open]");
    assert.deepEqual(await box(), at);
    assert.equal(await text(p.page.locator(toggle)), "show rendered");
    // The plan is redrawn whole, and the spec form replaces the body.
    const redrawn = (await mdFields(p.page)).filter(f => f.shown);
    assert.equal(redrawn.length, DRAWN.length - 1);
    assert.ok(redrawn.every(f => !f.drawn && f.source));
  });
}

// ── a task's parent, children and blockers ─────────────────────────────────

// Task 3's parent is task 1, its children tasks 4, closed, and 5, landing, and its
// blocker task 2; task 1's child is task 3, and task 5's parent. Each is named with its
// own record's title and state, spelled.
const SPLIT = "Split the UI \\u202egnp.exe";
const children = p => p.page.locator("#task-detail > details");
const parentLine = p => p.page.locator("#task-detail > div", { hasText: /^parent / });
const relationRows = loc => loc.locator(".related").evaluateAll(
  rows => rows.map(r => r.textContent.trim()));
const heading = p => text(p.page.locator("#task-detail h3").first());

test("a task's children are a row each, and a child opens through the hash, back "
     + "returning to its parent", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const kids = children(p);
  assert.equal(await kids.count(), 1);
  assert.equal(await kids.evaluate(d => d.open), true, "expanded by default");
  assert.equal(await text(kids.locator("summary")), "children 1 of 2 not closed");
  assert.deepEqual(await relationRows(kids),
                   ["#4 Child (closed)", "#5 Landing \\u202eone (landing)"]);
  // Each row's text starts in from the summary's, a level under it.
  const left = loc => loc.evaluate(el => el.getBoundingClientRect().left
    + parseFloat(getComputedStyle(el).paddingLeft));
  assert.ok(await left(kids.locator(".related").first())
            > await left(kids.locator("summary")));
  await p.click('#task-detail details button[data-task="5"]');
  assert.equal((await p.state()).hash, "#task=5");
  assert.equal(await heading(p), "#5 Landing \\u202eone show source edit spec");
  assert.equal(await text(parentLine(p)), `parent #3 ${SPLIT} (open)`);
  await p.go("back");
  assert.equal((await p.state()).hash, "#task=3");
  assert.equal(await heading(p), `#3 ${SPLIT} show source edit spec`);
  assert.deepEqual(p.reads, ["3", "5", "3"]);
  assert.deepEqual(p.errors, []);
});

test("the parent and each blocker open their tasks too", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  assert.equal(await text(parentLine(p)), "parent #1 Plain one (proposed)");
  const blockers = p.page.locator("#task-detail > div:has(> .related)");
  assert.equal(await text(blockers.locator("> .qual")), "blocked by");
  assert.deepEqual(await relationRows(blockers), ["#2 Back up the store (open)"]);
  await p.click('#task-detail button[data-task="1"]');
  assert.equal((await p.state()).hash, "#task=1");
  assert.equal(await heading(p), "#1 Plain one show source edit spec");
  assert.deepEqual(await relationRows(children(p)), [`#3 ${SPLIT} (open)`]);
  await p.go("back");
  await p.click('#task-detail button[data-task="2"]');
  assert.equal((await p.state()).hash, "#task=2");
  assert.equal(await heading(p), "#2 Back up the store show source edit spec");
  assert.equal(await children(p).count(), 0, "a task with no children has no list");
  assert.deepEqual(p.reads, ["3", "1", "3", "2"]);
  assert.deepEqual(p.errors, []);
});

test("collapsed, the children are only counted, the summary where it was, and stay so "
     + "on another task and a read again, until a reload", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const open = () => children(p).evaluate(d => d.open);
  const summary = () => children(p).locator("summary").boundingBox();
  const at = await summary();
  await p.click("#task-detail > details > summary");
  assert.equal(await open(), false);
  assert.deepEqual(await summary(), at);
  assert.equal(await p.page.locator("#task-detail .related:visible").count(), 1,
               "only the blocker's row shows");
  // Task 1's children, which a choice kept per task would show.
  await p.setHash("#task=1");
  assert.equal(await text(children(p).locator("summary")), "children 1 of 1 not closed");
  assert.equal(await open(), false, "on another task");
  await p.setHash("#task=3");
  backend.editElsewhere(3);
  await p.poll();
  await p.click("#task-detail button[data-show]");
  assert.deepEqual(p.reads, ["3", "1", "3", "3", "3"]);
  assert.equal(await open(), false, "read again");
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  assert.equal(await open(), true, "a reload expands them");
  assert.deepEqual(p.errors, []);
});

// A double-click on a child opens it with the first click; the second lands on whatever
// the child drew there, and sends no move.
test("a double-click's second click sends no move", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  await p.click('#task-detail details button[data-task="5"]');
  const move = '#task-detail button[data-write="move"][data-value="open"]';
  const clickWith = detail => p.page.locator(move).evaluate(
    (b, n) => b.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: n })), detail);
  await clickWith(2);
  await p.settle();
  assert.deepEqual(p.writes, []);
  await clickWith(1);
  await p.settle();
  assert.deepEqual(p.writes, ["/api/tasks/5/move"]);
});

// The same for an open: on task 3 the parent's `#1` opens task 1, whose child row `#3`
// can lie where the second click lands, which would open task 3 again.
test("a double-click's second click opens no related task", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#task=3" });
  const parent = '#task-detail button[data-task="1"]';
  const clickWith = detail => p.page.locator(parent).evaluate(
    (b, n) => b.dispatchEvent(new MouseEvent("click", { bubbles: true, detail: n })), detail);
  await clickWith(2);
  await p.settle();
  assert.equal((await p.state()).hash, "#task=3");
  assert.deepEqual(p.reads, ["3"]);
  await clickWith(1);
  await p.settle();
  assert.equal((await p.state()).hash, "#task=1");
  assert.deepEqual(p.reads, ["3", "1"]);
});

// ── the spec editor ─────────────────────────────────────────────────────────

// A task's spec edit opened, task 20's unless given: a body of thousands of characters
// with numbered points, bold lead-ins, quotes, text that looks like HTML and a hidden
// character (tasks-backend.js). `offOrigin` is every request the page makes off its
// origin from then, which a drawn `<img>` would add.
async function specEdit(t, { viewport = { width: 1280, height: 900 }, id = 20 } = {}) {
  const p = await tasksPage(t, { viewport, hash: `#task=${id}` });
  const offOrigin = [];
  p.page.on("request", r => {
    if (new URL(r.url()).origin !== ORIGIN) offOrigin.push(r.url());
  });
  await p.click("#task-detail button[data-spec-open]");
  return { ...p, offOrigin, body: p.page.locator('#task-detail textarea[data-spec="body"]') };
}

// The body's two layers: what the mirror is made of and holds, and the textarea's
// content height, read with the textarea set to height 0 so its scrollHeight is its
// text's and not the box it is stretched to, beside the mirror's box less its border.
function layers(page) {
  return page.evaluate(() => {
    const box = document.querySelector('#task-detail textarea[data-spec="body"]');
    const mirror = document.querySelector("#task-detail [data-spec-mirror]");
    const kept = box.style.height;
    box.style.height = "0px";
    const content = box.scrollHeight;
    box.style.height = kept;
    return {
      kinds: [...new Set([...mirror.childNodes].map(n => n.nodeName))].sort(),
      // Spans holding anything but text.
      nested: [...mirror.children].filter(s => s.childNodes.length !== 1
                                          || s.firstChild.nodeType !== Node.TEXT_NODE)
        .length,
      classes: [...new Set([...mirror.children].map(s => s.className))].sort(),
      runs: [...mirror.children].map(s => [s.className, s.textContent]),
      text: mirror.textContent,
      value: box.value,
      content,
      mirror: mirror.clientHeight,
      heights: [box.offsetHeight, mirror.offsetHeight],
      scrollTop: box.scrollTop,
      hidden: mirror.getAttribute("aria-hidden"),
      mirrored: box.parentElement.classList.contains("mirrored"),
      color: getComputedStyle(box).color,
      // A scrollbar would narrow the textarea's text and not the mirror's; headless
      // Chromium draws none, so the style is read rather than the lines.
      overflow: getComputedStyle(box).overflowY,
      // An opaque textarea would cover the mirror; a transparent caret would be lost.
      background: getComputedStyle(box).backgroundColor,
      caret: getComputedStyle(box).caretColor,
      // Wider than the form, a long unbroken word would widen both layers past it.
      widths: [Math.max(box.offsetWidth, mirror.offsetWidth),
               box.closest("[data-spec-form]").clientWidth],
      visibility: getComputedStyle(mirror).visibility,
    };
  });
}

const SENTINEL = "\u200b";
const TRANSPARENT = "rgba(0, 0, 0, 0)";

// What every draw of the field holds: a mirror of spans and text only, holding the
// value and the sentinel, as tall as the textarea's text; the textarea as tall as the
// mirror, and never scrolled.
function assertLinedUp(l, why) {
  assert.deepEqual(l.kinds.filter(k => k !== "#text" && k !== "SPAN"), [], why);
  assert.equal(l.nested, 0, why);
  assert.equal(l.text, l.value + SENTINEL, why);
  assert.equal(l.content, l.mirror, why);
  assert.equal(l.heights[0], l.heights[1], why);
  assert.equal(l.scrollTop, 0, why);
  assert.equal(l.overflow, "hidden", why);
  assert.ok(l.widths[0] <= l.widths[1], `${why}: the field is ${l.widths[0]} px wide in `
            + `a form ${l.widths[1]} px wide`);
  if (l.mirrored) {
    assert.equal(l.background, TRANSPARENT, why);
    assert.notEqual(l.caret, TRANSPARENT, why);
  }
}

for (const viewport of [{ width: 1280, height: 900 }, PHONE]) {
  test(`${viewport.width} px: the body's field grows with its text, lined up with a `
       + "mirror that draws agent text as text", TIMEOUT, async t => {
    const p = await specEdit(t, { viewport });
    let l = await layers(p.page);
    assertLinedUp(l, "as drawn");
    assert.equal(l.value, backend.LONG_BODY);
    assert.ok(l.content > viewport.height,
              `the field is ${l.content} px high: it does not grow`);
    assert.equal(l.hidden, "true");
    assert.equal(l.mirrored, true);
    assert.equal(l.color, TRANSPARENT);
    // Text that looks like markup is runs' text; the hidden character is as typed.
    const at = l.runs.findIndex(([cls, s]) => cls === "hl-source" && s === "<script>");
    assert.deepEqual(l.runs.slice(at, at + 3), [
      ["hl-source", "<script>"], ["hl-source", "</script>"],
      ["hl-source", '<img src=x onerror="alert(1)">']]);
    assert.ok(l.text.includes("<script>alert(1)</script> and <img src=x onerror="));
    assert.ok(l.text.includes("hidden\u200b character"));
    assert.ok(l.runs.some(([cls, s]) => cls === "hl-strong" && s === "**Point 3.**"));
    assert.ok(l.runs.some(([cls, s]) => cls === "hl-quote" && s.startsWith("> Note 3:")));
    assert.deepEqual(l.classes, ["hl-code", "hl-em", "hl-heading", "hl-marker",
                                 "hl-quote", "hl-source", "hl-strong"]);
    // Typed at the end, ending in a line end, which only the sentinel gives a height.
    await p.body.click();
    await p.page.keyboard.press("Control+End");
    await p.page.keyboard.type(" **x**");
    await p.page.keyboard.press("Enter");
    await p.settle();
    l = await layers(p.page);
    assertLinedUp(l, "after typing");
    assert.ok(l.value.endsWith("page. **x**\n"));
    assert.deepEqual(l.runs.at(-1), ["hl-strong", "**x**"]);
    assert.deepEqual(p.offOrigin, []);
    assert.deepEqual(p.errors, []);
  });
}

test("undo restores the text and its mirror together", TIMEOUT, async t => {
  const p = await specEdit(t);
  await p.body.click();
  await p.page.keyboard.press("Control+End");
  await p.page.keyboard.type(" **x**");
  await p.settle();
  assert.notEqual(await p.body.inputValue(), backend.LONG_BODY);
  for (let i = 0; i < 10 && (await p.body.inputValue()) !== backend.LONG_BODY; i++) {
    await p.page.keyboard.press("Control+z");
    await p.settle();
    assertLinedUp(await layers(p.page), `undo ${i}`);
  }
  const l = await layers(p.page);
  assert.equal(l.value, backend.LONG_BODY);
  assert.equal(l.text, backend.LONG_BODY + SENTINEL);
});

test("a rebase redraws the mirror from the draft it moved onto", TIMEOUT, async t => {
  const p = await specEdit(t);
  await p.page.fill('#task-detail input[data-spec="title"]', "Long spec, kept");
  await p.settle();
  backend.editElsewhere(20);
  await p.poll();
  await p.click("#task-detail button[data-show]");
  const l = await layers(p.page);
  assertLinedUp(l, "rebased");
  assert.equal(l.value, `${backend.LONG_BODY}\nEdited elsewhere.`);
  assert.equal(await p.page.inputValue('#task-detail input[data-spec="title"]'),
               "Long spec, kept");
});

test("under forced colours the textarea draws its own text, over a mirror that only "
     + "sizes it", TIMEOUT, async t => {
  const p = await specEdit(t);
  await p.page.emulateMedia({ forcedColors: "active" });
  const l = await layers(p.page);
  assert.notEqual(l.color, TRANSPARENT);
  assert.equal(l.visibility, "hidden");
  assert.equal(l.content, l.mirror);
});

test("a highlighter that throws on a later input leaves the textarea's text drawn",
     TIMEOUT, async t => {
  const p = await specEdit(t);
  // markdown.js as served, but its highlighter throws on a text holding "zzz".
  const source = await readFile(path.join(uiDir, "markdown.js"), "utf8");
  const broken = source.replace(
    "export function highlightRuns(text) {",
    "export function highlightRuns(text) {\n"
      + '  if (String(text).includes("zzz")) throw new Error("broken highlighter");\n'
      + "  return realRuns(text);\n}\nfunction realRuns(text) {");
  assert.notEqual(broken, source);
  await p.page.route("**/markdown.js", route => route.fulfill({
    contentType: "text/javascript", body: broken }));
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  await p.click("#task-detail button[data-spec-open]");
  let l = await layers(p.page);
  assert.equal(l.mirrored, true);
  assert.equal(l.color, TRANSPARENT);
  await p.body.click();
  await p.page.keyboard.press("Control+End");
  await p.page.keyboard.type(" zzz");
  await p.settle();
  l = await layers(p.page);
  assert.equal(l.mirrored, false);
  assert.notEqual(l.color, TRANSPARENT);
  assert.equal(l.text, l.value + SENTINEL);
  assert.equal(l.content, l.mirror);
});

test("a short body's field is still ten rows high", TIMEOUT, async t => {
  const p = await specEdit(t, { id: 11 });
  const rows = await p.body.evaluate(box => {
    const s = getComputedStyle(box);
    return (box.clientHeight - parseFloat(s.paddingTop) - parseFloat(s.paddingBottom))
      / parseFloat(s.lineHeight);
  });
  assert.ok(rows >= 10, `${rows} rows`);
  const l = await layers(p.page);
  assert.equal(l.heights[0], l.heights[1]);
});

// Where the caret's line is in the window, read off the mirror, which draws the same
// text in the same place: the middle of the character after the caret, or before it at
// the text's end; and whether the textarea is what is drawn there.
function caretLine(page) {
  return page.evaluate(() => {
    const box = document.querySelector('#task-detail textarea[data-spec="body"]');
    const mirror = document.querySelector("#task-detail [data-spec-mirror]");
    let at = box.selectionStart;
    const walker = document.createTreeWalker(mirror, NodeFilter.SHOW_TEXT);
    let node = walker.nextNode();
    while (at >= node.data.length && walker.nextNode()) {
      at -= node.data.length;
      node = walker.currentNode;
    }
    const range = document.createRange();
    const from = Math.min(at, node.data.length - 1);
    range.setStart(node, from);
    range.setEnd(node, from + 1);
    const r = range.getClientRects()[0];
    const y = (r.top + r.bottom) / 2;
    const hit = document.elementFromPoint(box.getBoundingClientRect().left + 12, y);
    return { y, onTextarea: hit === box };
  });
}

test("a caret moved up stays out from under the bands atop the page", TIMEOUT,
     async t => {
  const p = await specEdit(t);
  // The slot filled, so it sticks under the strip.
  backend.editElsewhere(20);
  await p.poll();
  await p.body.click();
  await p.page.keyboard.press("Control+End");
  for (let i = 0; i < 60; i++) {
    await p.page.keyboard.press("ArrowUp");
    const c = await caretLine(p.page);
    assert.ok(c.onTextarea, `${i + 1} lines up, at y ${c.y}`);
  }
  await p.page.keyboard.press("Control+End");
  await p.page.keyboard.press("Control+Home");
  const c = await caretLine(p.page);
  assert.ok(c.onTextarea, `the first line, at y ${c.y}`);
});

for (const [name, open] of [
  ["an edit open", specEdit],
  ["no edit open", t => tasksPage(t, { viewport: { width: 1280, height: 900 },
                                       hash: "#task=20" })]]) {
  test(`focusing a control in the bands atop the page scrolls nothing, ${name}`, TIMEOUT,
       async t => {
    const p = await open(t);
    backend.editElsewhere(20);
    await p.poll();
    const y = await p.scrollTo(700);
    assert.equal(y, 700);
    await p.page.locator("#task-detail h3 button.source-toggle")
      .evaluate(b => b.focus({ preventScroll: true }));
    for (const band of ["read it again", "go to moves", "← Inbox"]) {
      await p.page.keyboard.press("Shift+Tab");
      assert.deepEqual(await p.page.evaluate(
        () => [document.activeElement.textContent, window.scrollY]), [band, y]);
    }
  });
}

test("save and discard follow the body and precede its preview", TIMEOUT, async t => {
  const p = await specEdit(t);
  const order = await p.page.evaluate(() => {
    const at = sel => document.querySelector(`#task-detail ${sel}`);
    const before = (a, b) => Boolean(
      at(a).compareDocumentPosition(at(b)) & Node.DOCUMENT_POSITION_FOLLOWING);
    return [before('input[data-spec="blockers"]', 'textarea[data-spec="body"]'),
            before('textarea[data-spec="body"]', 'button[data-write="edit"]'),
            before('button[data-write="edit"]', "button[data-spec-discard]"),
            before("button[data-spec-discard]", '[data-spec-preview="body"]')];
  });
  assert.deepEqual(order, [true, true, true, true]);
});

test("390 px: the count beside save moves neither button, and names the hidden "
     + "character", TIMEOUT, async t => {
  const p = await specEdit(t, { viewport: PHONE, id: 11 });
  const saving = () => p.page.evaluate(() => {
    const at = sel => document.querySelector(`#task-detail ${sel}`);
    const box = sel => {
      const r = at(sel).getBoundingClientRect();
      return [r.left, r.top + window.scrollY, r.width, r.height];
    };
    return { row: box("[data-spec-save]"), save: box('button[data-write="edit"]'),
             discard: box("button[data-spec-discard]"),
             count: at("[data-spec-count]").textContent };
  });
  const before = await saving();
  assert.equal(before.count, "");
  await p.body.click();
  await p.page.keyboard.press("Control+End");
  await p.page.keyboard.insertText("\u200b");
  await p.settle();
  const after = await saving();
  assert.equal(after.count, "The body's preview below shows 1 hidden character.");
  assert.deepEqual({ ...after, count: "" }, before);
});

test("leaving an open edit leaves the list no scroll padding", TIMEOUT, async t => {
  const p = await specEdit(t);
  const padding = () => p.page.evaluate(
    () => getComputedStyle(document.documentElement).scrollPaddingTop);
  assert.equal(await padding(), "72px");
  await p.click("#task-back");
  assert.equal((await p.state()).list, true);
  assert.equal(await padding(), "auto");
});

// ── a search under a state ──────────────────────────────────────────────────

// All tasks' search, filtered by the state select: "one" is in the titles of tasks 1
// (proposed), 5 (landing), 6, 9 and 18 (refined) and 7 (deferred), and of no closed one.
test("a search under a state lists that state's tasks alone", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "dockade");
  await p.settle();
  const shown = async () => ({
    rows: await p.page.locator("#tasks button[data-task]").evaluateAll(
      bs => bs.map(b => b.dataset.task)),
    count: await text(p.page.locator("#taskcount")),
    empty: await p.page.locator("#tasks-empty").evaluate(
      e => (e.hidden ? null : e.textContent.trim())),
  });
  const search = async words => {
    await p.page.fill("#tasks-search", words);
    await p.page.press("#tasks-search", "Enter");
    await p.settle();
  };
  const state = async s => {
    await p.page.selectOption("#tasks-state", s);
    await p.settle();
  };
  await state("refined");
  await search("one");
  assert.deepEqual(await shown(), { rows: ["18", "9", "6"], count: "· 3 found", empty: null });
  await state("proposed");
  assert.deepEqual(await shown(), { rows: ["1"], count: "· 1 found", empty: null });
  await state("all");
  assert.deepEqual(await shown(), { rows: ["18", "9", "7", "6", "5", "1"],
                                    count: "· 6 found", empty: null });
  // Nothing found names the state searched, which a task in another may match.
  await state("closed");
  assert.deepEqual(await shown(), { rows: [], count: "· 0 found",
                                    empty: "No closed task matches that search." });
  await state("all");
  await search("nothing like it");
  assert.deepEqual(await shown(), { rows: [], count: "· 0 found",
                                    empty: "No task matches that search." });
  assert.deepEqual(p.dialogs, []);
  assert.deepEqual(p.errors, []);
});

// ── the Claims view ─────────────────────────────────────────────────────────

// The fixture's claims (tasks-backend.js): task 3's live, task 1's lapsed and task 6's
// broken, in old-repo. Each row's lines, as claims.js draws them, inside its cell.
async function claimsShown(page) {
  return page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    const rows = [...document.querySelectorAll("#claims tr")];
    return {
      headings: [...document.querySelectorAll("#claims h2")]
        .map(h => h.textContent.trim()),
      rows: rows.map(r => r.querySelector("button[data-task]").dataset.task),
      overflow: document.documentElement.scrollWidth > width,
      outside: rows.flatMap(r => {
        const cell = r.querySelector("td:nth-child(2)").getBoundingClientRect();
        return [...r.querySelectorAll(".why")].filter(l => {
          const b = l.getBoundingClientRect();
          return b.left < cell.left || b.right > cell.right || b.right > width;
        }).map(l => l.textContent);
      }),
      // A row's open button that wraps, its number broken over lines.
      wrapped: rows.map(r => r.querySelector("button[data-task]")).filter(b =>
        b.getBoundingClientRect().height >= 2 * parseFloat(getComputedStyle(b).lineHeight))
        .map(b => b.dataset.task),
      pressed: document.getElementById("view-claims").getAttribute("aria-pressed"),
    };
  });
}

for (const [name, viewport] of [["1280", { width: 1280, height: 900 }], ["390", PHONE]]) {
  test(`${name} px: Claims lists the live and the lapsed, every line in its box`,
       TIMEOUT, async t => {
    const p = await tasksPage(t, { viewport });
    await p.click("#view-claims");
    assert.equal((await p.state()).hash, "#view=claims");
    assert.deepEqual(await claimsShown(p.page), {
      headings: ["Live · 1", "Lapsed · 2"], rows: ["3", "1", "6"], overflow: false,
      outside: [], wrapped: [], pressed: "true" });
    const lines = id => p.page.locator(`${p.row("#claims", id)} .why`).allTextContents();
    // Agent text spelled; the resume hint by the holder's kind.
    const lapsed = await lines(1);
    assert.equal(lapsed[1], "last progress: Half \\u202edone");
    assert.match(lapsed[3],
                 /^To resume it: claude --resume 3f2a9c1e-0000-4000-8000-000000000002, /);
    const broken = await lines(6);
    assert.match(broken[3], /^broken by you /);
    assert.equal(broken[4],
                 "Session 5d0c8e2f4b19, of kind agy: no command to resume it is known here.");
    assert.deepEqual(p.errors, []);
  });
}

test("a Claims row opens its task, and back returns to Claims", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-claims");
  await p.click(`${p.row("#claims", 1)} td:nth-child(2)`);
  await assertTaskAlone(p.page);
  assert.equal((await p.state()).hash, "#view=claims&task=1");
  assert.deepEqual(p.reads, ["1"]);
  assert.equal(await text(p.page.locator("#task-back")), "← Claims");
  await p.click("#task-back");
  assert.deepEqual(await p.state(), { hash: "#view=claims", list: true, task: false, y: 0 });
  assert.equal((await claimsShown(p.page)).rows.length, 3);
});

test("a reload of the Claims URL shows Claims", TIMEOUT, async t => {
  const p = await tasksPage(t, { hash: "#view=claims" });
  await p.helpers.navigate(() => p.page.reload());
  await p.settle();
  const shown = await claimsShown(p.page);
  assert.deepEqual([shown.rows, shown.pressed], [["3", "1", "6"], "true"]);
});

test("a poll reads the claims while theirs is the list's view, and only then", TIMEOUT,
     async t => {
  const p = await tasksPage(t);
  await p.poll();
  assert.equal(backend.claimsReadCount(), 0);
  await p.click("#view-claims");
  assert.equal(backend.claimsReadCount(), 1);
  backend.claimElsewhere();
  await p.poll();
  assert.equal(backend.claimsReadCount(), 2);
  assert.deepEqual((await claimsShown(p.page)).rows, ["2", "3", "1", "6"]);
  await p.click("#view-inbox");
  await p.poll();
  assert.equal(backend.claimsReadCount(), 2);
});

test("the repo select narrows Claims to one repo", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-claims");
  await p.page.selectOption("#claims-repo", "old-repo");
  await p.settle();
  assert.deepEqual((await claimsShown(p.page)).rows, ["6"]);
  await p.page.selectOption("#claims-repo", "");
  await p.settle();
  assert.deepEqual((await claimsShown(p.page)).rows, ["3", "1", "6"]);
});

test("a failed read after a repo change draws none of the last repo's claims",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-claims");
  await p.page.selectOption("#claims-repo", "dockade");
  await p.settle();
  assert.deepEqual((await claimsShown(p.page)).rows, ["3", "1"]);
  backend.failClaimsOf("old-repo");
  await p.page.selectOption("#claims-repo", "old-repo");
  await p.settle();
  assert.deepEqual((await claimsShown(p.page)).rows, []);
  assert.equal(await text(p.page.locator("#claims-empty")), "Could not load the claims.");
  assert.equal(await p.page.locator("#claims-empty").isHidden(), false);
});

test("a Claims answer a later read overtook is not drawn", TIMEOUT, async t => {
  // Armed below: the next claims read, the one for old-repo, is answered after the
  // read for every repo that follows it.
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/claims") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  await p.click("#view-claims");
  armed = true;
  await p.page.evaluate(() => {
    const select = document.getElementById("claims-repo");
    for (const repo of ["old-repo", ""]) {
      select.value = repo;
      select.dispatchEvent(new Event("change"));
    }
  });
  await p.settle();
  assert.equal(armed, false);
  assert.deepEqual((await claimsShown(p.page)).rows, ["3", "1", "6"]);
});

test("the Claims repo is kept while the repo list is read again, and the new repo offered",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-claims");
  await p.page.selectOption("#claims-repo", "old-repo");
  await p.settle();
  await p.click("#view-repos");
  await p.page.fill("#repo-add-name", "widgets");
  await p.click("#repo-add");
  await p.click("#view-claims");
  assert.equal(await p.page.inputValue("#claims-repo"), "old-repo");
  assert.deepEqual(await p.page.locator("#claims-repo option").evaluateAll(
    os => os.map(o => o.value)), ["", "dockade", "old-repo", "widgets"]);
  assert.deepEqual((await claimsShown(p.page)).rows, ["6"]);
});

test("Drifting's heading links to Claims", TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#inbox h2 a");
  assert.deepEqual(await p.state(), { hash: "#view=claims", list: true, task: false, y: 0 });
  assert.equal((await claimsShown(p.page)).pressed, "true");
});

// ── a failed All tasks read after a change of selection ───────────────────────

async function tasksShown(page) {
  return {
    rows: await page.locator("#tasks button[data-task]").evaluateAll(
      bs => bs.map(b => b.dataset.task)),
    count: await text(page.locator("#taskcount")),
    emptyHidden: await page.locator("#tasks-empty").isHidden(),
    emptyText: await text(page.locator("#tasks-empty")),
    olderHidden: await page.locator("#tasks-older").isHidden(),
    newestHidden: await page.locator("#tasks-newest").isHidden(),
  };
}

test("a failed All tasks read after a repo change draws none of the last repo's rows "
     + "and no paging", TIMEOUT, async t => {
  const p = await tasksPage(t);
  backend.fillOpenOf("old-repo");
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  const before = await tasksShown(p.page);
  assert.equal(before.rows.length, 50);
  assert.equal(before.rows[0], "1050");
  assert.equal(before.rows[49], "1001");
  assert.equal(before.count, "· 51 in all");
  assert.equal(before.olderHidden, false);
  assert.equal(before.newestHidden, true);

  backend.failTasksOf("dockade");
  await p.page.selectOption("#tasks-repo", "dockade");
  await p.settle();
  assert.deepEqual(await tasksShown(p.page), {
    rows: [],
    count: "",
    emptyHidden: false,
    emptyText: "Could not load the tasks.",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

test("a failed All tasks read after a filter change draws none of the previous filter's rows",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  assert.deepEqual((await tasksShown(p.page)).rows, ["3", "2", "1"]);

  backend.failTasksOf("dockade");
  await p.page.selectOption("#tasks-state", "proposed");
  await p.settle();
  assert.deepEqual(await tasksShown(p.page), {
    rows: [],
    count: "",
    emptyHidden: false,
    emptyText: "Could not load the tasks.",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

test("a failed All tasks poll without a selection change keeps the rows under the stale line",
     TIMEOUT, async t => {
  const p = await tasksPage(t);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  assert.deepEqual((await tasksShown(p.page)).rows, ["3", "2", "1"]);

  backend.failTasksOf("dockade");
  await p.poll();
  assert.deepEqual(await tasksShown(p.page), {
    rows: ["3", "2", "1"],
    count: "· 3 in all",
    emptyHidden: false,
    emptyText: "Could not refresh — these are the last tasks loaded and may be out of date.",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

// ── overtaken All tasks reads and Older paging ────────────────────────────────

const STALE_TASKS = "Could not refresh — these are the last tasks loaded and may be out of date.";

test("an All tasks answer a later read overtook is neither drawn nor kept", TIMEOUT, async t => {
  // Armed below: the next list read, for proposed, is answered after the open read
  // that follows it.
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/tasks") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  await p.click("#view-all");
  armed = true;
  await p.page.evaluate(() => {
    const state = document.getElementById("tasks-state");
    for (const value of ["proposed", "open"]) {
      state.value = value;
      state.dispatchEvent(new Event("change"));
    }
  });
  await p.settle();
  assert.equal(armed, false);
  assert.deepEqual((await tasksShown(p.page)).rows, ["3", "2", "1"]);

  // A failed poll after it still shows dockade's open rows under the stale line, so
  // the overtaken answer touched neither lastTasks, lastTotal nor listLoaded.
  backend.failTasksOf("dockade");
  await p.poll();
  assert.deepEqual(await tasksShown(p.page), {
    rows: ["3", "2", "1"],
    count: "· 3 in all",
    emptyHidden: false,
    emptyText: STALE_TASKS,
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

test("an overtaken failed All tasks read sets neither listFailed nor the stale line",
     TIMEOUT, async t => {
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/tasks") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  await p.click("#view-all");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  backend.failTasksOf("old-repo");
  armed = true;
  await p.page.evaluate(() => {
    const repo = document.getElementById("tasks-repo");
    for (const value of ["old-repo", "dockade"]) {
      repo.value = value;
      repo.dispatchEvent(new Event("change"));
    }
  });
  await p.settle();
  assert.equal(armed, false);
  assert.deepEqual(await tasksShown(p.page), {
    rows: ["3", "2", "1"],
    count: "· 3 in all",
    emptyHidden: true,
    emptyText: "",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

test("a failed Older read leaves the paging where it was", TIMEOUT, async t => {
  const p = await tasksPage(t);
  backend.fillOpenOf("old-repo", 150);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  const page1 = await tasksShown(p.page);
  assert.equal(page1.rows.length, 50);
  assert.equal(page1.rows[0], "1050");
  assert.equal(page1.rows[49], "1001");
  assert.equal(page1.count, "· 150 in all");
  assert.equal(page1.olderHidden, false);
  assert.equal(page1.newestHidden, true);
  assert.equal(await p.page.locator("#tasks-older").getAttribute("data-before"), "1001");

  // Two failed Older clicks keep page 1, the same cursor and Older visible (unfixed,
  // Older hides at the second failure).
  backend.failTasksOf("old-repo");
  for (let i = 0; i < 2; i++) {
    await p.click("#tasks-older");
    const after = await tasksShown(p.page);
    assert.equal(after.rows.length, 50);
    assert.equal(after.rows[0], "1050");
    assert.equal(after.rows[49], "1001");
    assert.equal(after.emptyHidden, false);
    assert.equal(after.emptyText, STALE_TASKS);
    assert.equal(after.olderHidden, false);
    assert.equal(after.newestHidden, true);
    assert.equal(await p.page.locator("#tasks-older").getAttribute("data-before"), "1001");
  }

  // Once reads succeed again, a poll stays on page 1 (the failed Older's paging out
  // was cleared), then Older reaches page 2 and page 3, hiding only on page 3.
  backend.failTasksOf(null);
  await p.poll();
  const polled = await tasksShown(p.page);
  assert.equal(polled.rows[0], "1050");
  assert.equal(polled.rows[49], "1001");
  assert.equal(polled.emptyHidden, true);
  assert.equal(polled.olderHidden, false);
  assert.equal(polled.newestHidden, true);

  await p.click("#tasks-older");
  const page2 = await tasksShown(p.page);
  assert.equal(page2.rows.length, 50);
  assert.equal(page2.rows[0], "1000");
  assert.equal(page2.rows[49], "951");
  assert.equal(page2.emptyHidden, true);
  assert.equal(page2.olderHidden, false);
  assert.equal(page2.newestHidden, false);
  assert.equal(await p.page.locator("#tasks-older").getAttribute("data-before"), "951");

  await p.click("#tasks-older");
  const page3 = await tasksShown(p.page);
  assert.equal(page3.rows.length, 50);
  assert.equal(page3.rows[0], "950");
  assert.equal(page3.rows[49], "901");
  assert.equal(page3.emptyHidden, true);
  assert.equal(page3.olderHidden, true);
  assert.equal(page3.newestHidden, false);
  assert.deepEqual(p.errors, []);
});

test("two Older clicks before an answer reach page 2 with Older still shown",
     TIMEOUT, async t => {
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/tasks") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  backend.fillOpenOf("old-repo", 150);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  armed = true;
  await p.page.evaluate(() => {
    const older = document.getElementById("tasks-older");
    older.click();
    older.click();
  });
  await p.settle();
  assert.equal(armed, false);
  const shown = await tasksShown(p.page);
  assert.equal(shown.rows.length, 50);
  assert.equal(shown.rows[0], "1000");
  assert.equal(shown.rows[49], "951");
  assert.equal(shown.olderHidden, false);
  assert.equal(shown.newestHidden, false);
  assert.equal(await p.page.locator("#tasks-older").getAttribute("data-before"), "951");
  assert.deepEqual(p.errors, []);
});

test("a repo renamed behind the page re-reads the list", TIMEOUT, async t => {
  const p = await tasksPage(t);
  backend.fillOpenOf("old-repo", 150);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  assert.equal((await tasksShown(p.page)).rows[0], "1050");

  backend.renameRepoBehind("old-repo", "widgets");
  await p.click("#view-repos");
  await p.click("#view-all");
  assert.equal(await p.page.inputValue("#tasks-repo"), "dockade");
  assert.deepEqual(await tasksShown(p.page), {
    rows: ["3", "2", "1"],
    count: "· 3 in all",
    emptyHidden: true,
    emptyText: "",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

test("a create's re-read while an Older read is out keeps the click", TIMEOUT, async t => {
  // Holds only the Older click's GET /api/tasks; readBound's read after it answers first.
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/tasks") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  backend.fillOpenOf("old-repo", 150);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  await p.click("#create-open");
  await p.page.fill('#create-form [data-create-field="title"]', "Fresh task");
  await p.page.fill('#create-form [data-create-field="body"]', "Body.");

  armed = true;
  await p.page.evaluate(() => {
    document.getElementById("tasks-older").click();
    document.querySelector('#create-form button[data-write="create"]').click();
  });
  await p.settle();
  assert.equal(armed, false);
  // The create opened its new task over the list, so read the hidden list's DOM directly.
  assert.equal((await p.state()).task, true);
  const drawn = await p.page.evaluate(() => ({
    rows: [...document.querySelectorAll("#tasks button[data-task]")]
      .map(b => b.textContent.trim()),
    count: document.getElementById("taskcount").textContent.trim(),
    olderHidden: document.getElementById("tasks-older").hidden,
    olderBefore: document.getElementById("tasks-older").dataset.before,
    newestHidden: document.getElementById("tasks-newest").hidden,
  }));
  assert.equal(drawn.rows.length, 50);
  assert.equal(drawn.rows[0], "#1000");
  assert.equal(drawn.rows[49], "#951");
  assert.equal(drawn.count, "· 150 in all");
  assert.equal(drawn.olderHidden, false);
  assert.equal(drawn.olderBefore, "951");
  assert.equal(drawn.newestHidden, false);
  assert.deepEqual(p.errors, []);
});

test("a change while an Older read is out hides Older and Newest at once and draws the "
     + "new selection's newest page", TIMEOUT, async t => {
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/tasks") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  backend.fillOpenOf("old-repo", 150);
  await p.click("#view-all");
  await p.page.selectOption("#tasks-repo", "old-repo");
  await p.page.selectOption("#tasks-state", "open");
  await p.settle();
  // Start on page 2, where Newest is visible, so resetList() not hiding it fails.
  await p.click("#tasks-older");
  const page2 = await tasksShown(p.page);
  assert.equal(page2.rows[0], "1000");
  assert.equal(page2.olderHidden, false);
  assert.equal(page2.newestHidden, false);

  armed = true;
  const atOnce = await p.page.evaluate(() => {
    document.getElementById("tasks-older").click();
    const repo = document.getElementById("tasks-repo");
    repo.value = "dockade";
    repo.dispatchEvent(new Event("change"));
    return {
      olderHidden: document.getElementById("tasks-older").hidden,
      newestHidden: document.getElementById("tasks-newest").hidden,
    };
  });
  assert.deepEqual(atOnce, { olderHidden: true, newestHidden: true });
  await p.settle();
  assert.equal(armed, false);
  assert.deepEqual(await tasksShown(p.page), {
    rows: ["3", "2", "1"],
    count: "· 3 in all",
    emptyHidden: true,
    emptyText: "",
    olderHidden: true,
    newestHidden: true,
  });
  assert.deepEqual(p.errors, []);
});

// ── overtaken inbox reads ─────────────────────────────────────────────────────

const STALE_INBOX = "Could not refresh — this is the inbox as last loaded and may be out of date.";

async function inboxShown(page) {
  return {
    rows: await page.locator("#inbox button[data-task]").evaluateAll(
      buttons => buttons.map(b => b.dataset.task)),
    count: await text(page.locator("#inboxcount")),
    title: await page.title(),
    emptyHidden: await page.locator("#inbox-empty").isHidden(),
    emptyText: await text(page.locator("#inbox-empty")),
  };
}

// The page with two inbox reads out at once, the first answered last, with `answer`;
// `change` is what happened in the registry before them.
async function inboxOvertaken(t, answer, change = () => {}) {
  let armed = false;
  const last = (method, path) => {
    if (!armed || method !== "GET" || path !== "/api/inbox") return false;
    armed = false;
    return true;
  };
  const p = await tasksPage(t, { last });
  const older = answer ?? backend.respond("GET", "/api/inbox", null, new URLSearchParams());
  change();
  backend.answerInboxRead(2, older);
  armed = true;
  const back = () => p.page.evaluate(() => {
    document.dispatchEvent(new Event("visibilitychange"));
  });
  // The second read only once the first is held, so `last` marks the one asked first.
  await p.helpers.navigate(async () => {
    await back();
    await p.queue.allHeld();
    await back();
  });
  await p.settle();
  assert.equal(armed, false);
  return p;
}

const INTERNAL_ERROR = { status: 500,
                         json: { ok: false, current: null, detail: "internal error" } };

test("an inbox answer a later read overtook is neither drawn nor kept", TIMEOUT, async t => {
  // Task 3, one of the two waiting, is deferred before the later read; the overtaken
  // one answers with the inbox that still had it.
  const p = await inboxOvertaken(t, null, () => backend.deferElsewhere(3));
  const newer = {
    rows: ["5", "6", "9", "10", "8", "2", "1"],
    count: "1",
    title: "(1) dockade tasks",
    emptyHidden: true,
    emptyText: "",
  };
  assert.deepEqual(await inboxShown(p.page), newer);

  // A failed poll draws the inbox the page kept: the newer one.
  backend.answerInboxRead(1, INTERNAL_ERROR);
  await p.poll();
  assert.deepEqual(await inboxShown(p.page),
                   { ...newer, emptyHidden: false, emptyText: STALE_INBOX });
  assert.deepEqual(p.errors, []);
});

test("an overtaken failed inbox read does not put up the stale line", TIMEOUT, async t => {
  const p = await inboxOvertaken(t, INTERNAL_ERROR);
  assert.deepEqual(await inboxShown(p.page), {
    rows: ["5", "3", "6", "9", "10", "8", "2", "1"],
    count: "2",
    title: "(2) dockade tasks",
    emptyHidden: true,
    emptyText: "",
  });
  assert.deepEqual(p.errors, []);
});

// ── a create draft whose repo was retired ─────────────────────────────────────

test("a create draft whose repo was retired names it and is off until another is picked "
     + "or it is brought back", TIMEOUT, async t => {
  const p = await tasksPage(t);
  const field = name => p.page.locator(`#create-form [data-create-field="${name}"]`);
  const send = p.page.locator('#create-form button[data-write="create"]');
  const shown = async () => ({
    repo: await field("repo").inputValue(),
    title: await field("title").inputValue(),
    problem: await p.page.locator('#create-form [data-create-problem="repo"] > *')
      .allTextContents(),
    off: await send.isDisabled(),
    label: await text(send.locator(".main")),
  });
  // Retire or bring back, one button, in Repos; then All tasks again.
  const toggle = async repo => {
    await p.click("#view-repos");
    await p.click(`#repos button[data-repo-write="retire"][data-repo="${repo}"]`);
    await p.click("#view-all");
  };
  const on = { repo: "dockade", title: "Rotate keys", problem: [], off: false,
               label: "create the task in dockade as proposed" };

  await toggle("old-repo");
  await p.click("#create-open");
  await field("title").fill("Rotate keys");
  assert.deepEqual(await shown(), on);

  await toggle("dockade");
  const retired = { ...on, repo: "", off: true,
                    problem: ["dockade was retired or renamed. Pick another repo."] };
  assert.deepEqual(await shown(), retired);

  await toggle("dockade");
  assert.deepEqual(await shown(), on);

  await toggle("dockade");
  assert.deepEqual(await shown(), retired);
  await field("repo").selectOption("old-repo");
  assert.deepEqual(await shown(), { ...on, repo: "old-repo",
                                    label: "create the task in old-repo as proposed" });

  // The parent's own line still says why it does not parse.
  await field("parent").fill("x");
  assert.deepEqual(
    await p.page.locator('#create-form [data-create-problem="parent"] > *').allTextContents(),
    ['"x" is not a parent: a parent is one task id, such as #7, or nothing for none.']);
  assert.deepEqual(p.errors, []);
});
