// SPDX-License-Identifier: Apache-2.0
// The approval page's cards, against values written down in advance: what a push card
// shows and sends, how an egress card shows its URL, what a confirm panel says it will
// write and what the click then sends, the countdowns, and what a card says once its
// resolve is answered; and the Tools view's tool rules table, which shows the rules of
// the server picked in its form, and how the tables on the Approvals, Audit, Egress
// policy and Tools tabs fit a 390 px window; and the notice a saved egress rule edit
// leaves; and the server edit sent when a newer read overtakes the one made for it; and
// what an add says when its answer was lost; and, of the harness itself, that a page is
// served under its CSP. ui-diff's oracle is the previous version of the page; this one's
// is the fixture in backend.js and the spec in the page's comments, so every expected
// value below is worked out from those by hand and none is copied from a run.
//
//   node approval.test.js <served dir>
//
// `make ui-test` assembles the served dir as ui-diff does and runs this. Each test opens
// a fresh browser context on a reset backend, so no test's clicks or clock reach another.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import * as backend from "./backend.js";
import { existsSync } from "node:fs";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { BROWSER, heartbeats, launch, openPage, servedPolicy } from "./page.js";

const uiDir = process.argv[2];
if (!uiDir) {
  console.error("usage: node approval.test.js <served dir>");
  process.exit(2);
}
// `make ui-test` SKIPs before it gets here; run by hand, this says why rather than
// failing every test at launch.
if (!existsSync(BROWSER)) {
  console.error(`no browser at ${BROWSER}; point UI_HARNESS_BROWSER at one`);
  process.exit(2);
}

// Long enough for a page load and two and a half minutes of fake time (an allowed tool
// card's wait and its dwell, with a heartbeat and a tick each second); short enough
// that a wedged page fails the run rather than hanging it.
const TIMEOUT = { timeout: 60000 };

let browser;
before(async () => { browser = await launch(); });
after(async () => { await browser?.close(); });

// The page loaded with backend.js's two holds on it (the egress hold on
// registry.example.org and the tool ask on mcp-github's create_pull_request), and every
// resolve it sends recorded in `sent`, in order. The config serves the outcome wait,
// as the control plane does, unless `wait` is false. With `heartbeat`, the stream
// speaks every second (page.js's `heartbeats`), so it reads live past the watchdog's
// 15 s for as long as `__harnessSilence` leaves it on; without, it goes quiet after the
// last push. `answer` stands in for backend.js's answer to a request, when it returns
// one.
async function approvals(t, { wait = true, heartbeat = false, answer = () => null } = {}) {
  backend.reset();
  if (wait) backend.serveOutcomeWait();
  const sent = [];
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      if (method === "POST" && path.startsWith("/approvals/")) sent.push({ path, body });
      return answer(method, path) || backend.respond(method, path, body, query);
    },
    answeredLast: backend.answeredLast,
  });
  t.after(() => run.close());
  const { page, helpers } = run;
  if (heartbeat) await page.addInitScript(heartbeats);
  await helpers.load();
  await helpers.settle();
  await helpers.push(backend.HOLDS);
  await helpers.settle();
  const egress = page.locator('#pending .card[data-id="egress-1"]');
  const tool = page.locator('#pending .card[data-id="tool-1"]');
  // Clicks go through here so the page has handled each, and answered what it sent,
  // before the test reads anything.
  const click = async locator => { await locator.click(); await helpers.settle(); };
  // A push that also says how the tool asks allowed lately stand.
  const grant = async (holds, granted) => {
    await page.evaluate(([h, g]) => window.__harnessPush({ holds: h, granted: g }),
                        [holds, granted]);
    await helpers.settle();
  };
  return { run, page, helpers, sent, egress, tool, click, grant };
}

const text = async locator => (await locator.textContent()).trim();

// ── the persist panel: its preview against the select's value ───────────────

// For each persist action and each pattern the hold offers: what the panel says it
// will write, its warning, its confirm button, and the pattern the confirm sends.
const PERSISTS = [
  ["allow_persist", "allow", "registry.example.org", "exact host", ""],
  ["allow_persist", "allow", ".example.org", "example.org and subdomains",
   "⚠ Wildcard: this covers example.org and every subdomain of it, including hosts "
   + "nothing has requested yet."],
  ["deny_persist", "block", "registry.example.org", "exact host", ""],
  ["deny_persist", "block", ".example.org", "example.org and subdomains",
   "⚠ Wildcard: this covers example.org and every subdomain of it, including hosts "
   + "nothing has requested yet."],
];

for (const [action, verb, pattern, scope, warning] of PERSISTS) {
  test(`${action} with ${pattern}: the panel names it and the confirm sends it`, TIMEOUT,
       async t => {
    const { egress, sent, click } = await approvals(t);
    await click(egress.locator(`button[data-action="${action}"]`));
    const panel = egress.locator(".confirm");
    // The other option first, so a preview that stayed on the first one drawn is caught
    // whichever option this case is for.
    const other = PERSISTS.find(p => p[0] === action && p[2] !== pattern)[2];
    await panel.locator("select").selectOption(other);
    await panel.locator("select").selectOption(pattern);
    assert.equal(await text(panel.locator(".cwhat")),
                 `Writes a standing rule to ${verb} ${pattern} — ${scope}.`);
    const warn = panel.locator(".cwarn");
    assert.equal(await warn.isVisible(), Boolean(warning));
    if (warning) assert.equal(await text(warn), warning);
    const go = panel.locator("button.confirmgo");
    assert.equal(await text(go), `Confirm — ${verb} ${pattern} from now on`);
    assert.equal(await go.getAttribute("class"),
                 `confirmgo ${verb === "allow" ? "allow" : "deny"}`);
    assert.deepEqual(sent, []);
    await click(go);
    assert.deepEqual(sent, [{ path: "/approvals/egress-1/resolve",
                              body: { action, pattern } }]);
  });
}

test("the persist panel opens on the narrowest pattern", TIMEOUT, async t => {
  const { egress, click } = await approvals(t);
  await click(egress.locator('button[data-action="allow_persist"]'));
  const panel = egress.locator(".confirm");
  assert.equal(await panel.locator("select").inputValue(), "registry.example.org");
  assert.equal(await text(panel.locator(".cwhat")),
               "Writes a standing rule to allow registry.example.org — exact host.");
});

// ── an egress card's URL ────────────────────────────────────────────────────

test("a long URL is cut on the card, with the whole of it one click away", TIMEOUT,
     async t => {
  const { page, helpers, click } = await approvals(t);
  const { url } = backend.LONG_URL_HOLD;
  assert.equal(url.length, 4000);
  await helpers.push([backend.LONG_URL_HOLD, backend.SHORT_URL_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="egress-long"]');
  const meta = await text(card.locator(".meta"));
  assert.ok(meta.endsWith(` · from 172.28.0.5 (agent) · ${url.slice(0, 200)}…`), meta);
  const whole = card.locator("details.payload");
  const pre = whole.locator("pre");
  assert.equal(await text(whole.locator("summary")), "URL as the proxy sent it · 4000 characters");
  assert.equal(await pre.isVisible(), false);
  // Between what was asked and the countdown to deciding it.
  assert.deepEqual(await card.evaluate(el => [...el.children].slice(1, 4)
    .map(c => c.className)), ["meta", "payload", "countdown"]);
  await click(whole.locator("summary"));
  assert.equal(await pre.isVisible(), true);
  assert.equal(await pre.textContent(), url);
});

test("a short URL stays whole on the card's meta line, with nothing to open", TIMEOUT,
     async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([backend.LONG_URL_HOLD, backend.SHORT_URL_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="egress-short"]');
  const meta = await text(card.locator(".meta"));
  assert.ok(meta.endsWith(
    " · from 172.28.0.5 (agent) · http://files.example.org/index.html"), meta);
  assert.equal(await card.locator("details").count(), 0);
});

test("a URL is drawn as text, markup in it included", TIMEOUT, async t => {
  const { page, helpers, click } = await approvals(t);
  const url = "http://files.example.org/?q=<b>x</b>&pad=".padEnd(300, "y");
  await helpers.push([{ ...backend.LONG_URL_HOLD, url }]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="egress-long"]');
  await click(card.locator("details.payload summary"));
  assert.equal(await card.locator("details.payload pre").textContent(), url);
  assert.equal(await card.locator("b").count(), 0);
});

test("at 390 px a long URL fits the window, closed and opened, and scrolls in its box",
     TIMEOUT, async t => {
  backend.reset();
  const run = await openPage(browser, uiDir, backend, { viewport: PHONE });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  await helpers.push([backend.LONG_URL_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="egress-long"]');
  const tooWide = () => card.evaluate(el => {
    const width = document.documentElement.clientWidth;
    return [el, ...el.querySelectorAll("*")]
      .filter(e => e.getClientRects().length)
      .filter(e => e.getBoundingClientRect().right > width + 0.5
                   || e.scrollWidth > e.clientWidth + 1)
      .filter(e => getComputedStyle(e).display !== "inline")
      .map(e => `${e.tagName}.${e.className}`);
  });
  assert.deepEqual(await tooWide(), []);
  await card.locator("details.payload summary").click();
  await helpers.settle();
  assert.deepEqual(await tooWide(), []);
  const box = await card.locator("details.payload pre").evaluate(el => ({
    height: el.getBoundingClientRect().height, limit: 0.4 * window.innerHeight,
    scrolls: el.scrollHeight > el.clientHeight + 1 }));
  assert.ok(box.height <= box.limit + 0.5, JSON.stringify(box));
  assert.equal(box.scrolls, true);
});

// ── the confirm panel: cancel, confirm, the pins sent ───────────────────────

test("cancel drops the pattern picked and sends nothing; confirm then sends the exact "
     + "host once",
     TIMEOUT, async t => {
  const { egress, sent, click, helpers } = await approvals(t);
  const persist = egress.locator('button[data-action="allow_persist"]');
  const panel = egress.locator(".confirm");
  await click(persist);
  // While the panel is open the action row is off, so a stray click cannot send another
  // action past it.
  assert.deepEqual(await egress.locator(".actions button").evaluateAll(
    bs => bs.filter(b => !b.disabled).map(b => b.textContent)), []);
  await panel.locator("select").selectOption(".example.org");
  await click(panel.getByRole("button", { name: "Cancel" }));
  assert.equal(await panel.isVisible(), false);
  assert.equal(await persist.isEnabled(), true);
  assert.deepEqual(sent, []);

  await click(persist);
  assert.equal(await panel.locator("select").inputValue(), "registry.example.org");
  assert.equal(await text(panel.locator(".cwhat")),
               "Writes a standing rule to allow registry.example.org — exact host.");
  // A double click on Confirm: the first sends, and the card takes no second, whether
  // because the panel is gone or because the card is already resolving.
  await panel.locator("button.confirmgo").dblclick();
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/approvals/egress-1/resolve",
                            body: { action: "allow_persist",
                                    pattern: "registry.example.org" } }]);
});

test("a failed persist reopens on the narrowest pattern, not the one that failed",
     TIMEOUT, async t => {
  const { egress, sent, click } = await approvals(t, {
    answer: (method, path) => method === "POST" && path === "/approvals/egress-1/resolve"
      ? { status: 500, json: { detail: "store unavailable" } } : null });
  const persist = egress.locator('button[data-action="allow_persist"]');
  const panel = egress.locator(".confirm");
  await click(persist);
  await panel.locator("select").selectOption(".example.org");
  await click(panel.locator("button.confirmgo"));
  assert.deepEqual(sent.map(s => s.body),
                   [{ action: "allow_persist", pattern: ".example.org" }]);
  assert.equal(await text(egress.locator(".cardmsg")),
               "could not resolve: store unavailable");
  await click(persist);
  assert.equal(await panel.locator("select").inputValue(), "registry.example.org");
  assert.equal(await text(panel.locator(".cwhat")),
               "Writes a standing rule to allow registry.example.org — exact host.");
});

// A client the backend could not place can be granted nothing that outlives its request,
// so its card is drawn with those buttons off. Each way a resolve can fail and leave the
// card pending gives back the once buttons alone.
for (const [how, answered, message] of [
  ["a conflict 409", { status: 409, json: { conflict: true, detail: "rule exists" } },
   /^rule exists$/],
  ["a 500", { status: 500, json: { detail: "store unavailable" } },
   /^could not resolve: store unavailable$/],
  ["a dropped request", { abort: true }, /^request failed: /],
]) {
  test(`after ${how} an unclassified card's withheld buttons stay off`, TIMEOUT,
       async t => {
    const { page, helpers, sent, click } = await approvals(t, {
      answer: (method, path) =>
        method === "POST" && path === "/approvals/egress-unplaced/resolve"
          ? answered : null });
    await helpers.push([{ ...backend.HOLDS[0], id: "egress-unplaced",
                          client_class: null, persistable: false, leasable: false }]);
    await helpers.settle();
    const card = page.locator('#pending .card[data-id="egress-unplaced"]');
    const enabled = () => card.locator(".actions button").evaluateAll(
      bs => bs.filter(b => !b.disabled).map(b => b.dataset.action).sort());
    assert.deepEqual(await enabled(), ["allow_once", "deny_once"]);
    await click(card.locator('button[data-action="deny_once"]'));
    assert.deepEqual(sent.map(s => s.body), [{ action: "deny_once" }]);
    assert.match(await text(card.locator(".cardmsg")), message);
    assert.deepEqual(await enabled(), ["allow_once", "deny_once"]);
  });
}

test("Escape backs out of the persist panel and sends nothing", TIMEOUT, async t => {
  const { egress, sent, click, helpers } = await approvals(t);
  await click(egress.locator('button[data-action="deny_persist"]'));
  const panel = egress.locator(".confirm");
  await panel.locator("select").press("Escape");
  await helpers.settle();
  assert.equal(await panel.isVisible(), false);
  assert.equal(await egress.locator('button[data-action="deny_once"]').isEnabled(), true);
  assert.deepEqual(sent, []);
});

// The card of a malformed host whose exact pattern the backend left out, so the one
// option, and the panel's default, is a wildcard.
const WILD_ONLY = { ...backend.HOLDS[0], id: "egress-wild", host: "a b.example.com",
  persist_options: [{ pattern: ".example.com", scope: "host + subdomains" }] };

for (const [name, key] of [["Enter", "Enter"], ["Space", " "]]) {
  test(`an Enter held on a persist button does not confirm; a fresh ${name} does`,
       TIMEOUT, async t => {
    const { page, helpers, sent } = await approvals(t);
    await helpers.push([WILD_ONLY]);
    await helpers.settle();
    const card = page.locator('#pending .card[data-id="egress-wild"]');
    const panel = card.locator(".confirm");
    await card.locator('button[data-action="allow_persist"]').focus();
    // Down again without an up is what a held key sends: `repeat` is set.
    for (let i = 0; i < 3; i++) {
      await page.keyboard.down("Enter");
      await helpers.settle();
      assert.deepEqual(sent, []);
      assert.equal(await panel.isVisible(), true);
    }
    await page.keyboard.up("Enter");
    const go = panel.locator("button.confirmgo");
    assert.equal(await text(go), "Confirm — allow .example.com from now on");
    assert.equal(await go.evaluate(b => b === document.activeElement), true);
    // Held long enough to repeat, a fresh press still counts once.
    await page.keyboard.down(key);
    await page.keyboard.down(key);
    await page.keyboard.up(key);
    await helpers.settle();
    assert.deepEqual(sent, [{ path: "/approvals/egress-wild/resolve",
                              body: { action: "allow_persist",
                                      pattern: ".example.com" } }]);
  });
}

test("a held Tab still moves past Confirm", TIMEOUT, async t => {
  const { page, egress, click } = await approvals(t);
  await click(egress.locator('button[data-action="allow_persist"]'));
  const panel = egress.locator(".confirm");
  await panel.locator("select").focus();
  await page.keyboard.down("Tab");
  await page.keyboard.down("Tab");
  await page.keyboard.up("Tab");
  assert.equal(await panel.getByRole("button", { name: "Cancel" }).evaluate(
    b => b === document.activeElement), true);
});

test("a persist with no option ends in the refusal, and the card can still be decided",
     TIMEOUT, async t => {
  const detail = "pattern 'foo$.com' cannot be a standing rule: not a hostname pattern";
  let refusals = 1;
  const { page, helpers, sent, click } = await approvals(t, {
    answer: (method, path) =>
      method === "POST" && path === "/approvals/egress-none/resolve" && refusals-- > 0
        ? { status: 400, json: { ok: false, detail } } : null });
  await helpers.push([{ ...backend.HOLDS[0], id: "egress-none", host: "foo$.com",
                        persist_options: [] }]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="egress-none"]');
  await click(card.locator('button[data-action="allow_persist"]'));
  await click(card.locator(".confirm button.confirmgo"));
  assert.equal(await text(card.locator(".cardmsg")), `could not resolve: ${detail}`);
  assert.equal(await card.locator(".confirm").isVisible(), false);
  const once = card.locator('button[data-action="allow_once"]');
  assert.equal(await once.isEnabled(), true);
  await click(once);
  assert.deepEqual(sent.map(s => s.body),
                   [{ action: "allow_persist", pattern: "foo$.com" },
                    { action: "allow_once" }]);
});

test("the pin panel starts with nothing ticked and nothing to confirm", TIMEOUT,
     async t => {
  const { tool, click } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  const panel = tool.locator(".confirm");
  assert.deepEqual(await panel.locator(".cpins input").evaluateAll(
    boxes => boxes.map(b => [b.value, b.checked])), [["owner", false], ["repo", false]]);
  assert.equal(await text(panel.locator(".cwhat")),
               "Tick the fields a later call must match exactly.");
  const [timed, forGood] = await panel.locator("button.confirmgo").all();
  assert.equal(await text(timed), "Pin for 1 h");
  assert.equal(await text(forGood), "Pin for good");
  assert.equal(await timed.isEnabled(), false);
  assert.equal(await forGood.isEnabled(), false);
});

test("the pin panel's preview follows the boxes, and the ticked ones are the pins sent",
     TIMEOUT, async t => {
  const { tool, sent, click } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  const panel = tool.locator(".confirm");
  const [owner, repo] = await panel.locator(".cpins input").all();
  const [timed, forGood] = await panel.locator("button.confirmgo").all();

  await owner.check();
  assert.equal(await text(panel.locator(".cwhat")),
               "Allows this call, and every later create_pull_request call on mcp-github "
               + "with owner = acme runs without a card while the pin lasts. Every other "
               + "argument is free: repo, title, and any this call did not set. "
               + "Pinned for good it answers every sandbox; for 1 h it answers only "
               + "sandbox a1b2c3d4, the one this call came from.");
  assert.equal(await text(forGood), "Confirm — allow and pin owner for good");
  assert.equal(await text(timed), "Confirm — allow and pin owner for 1 h");

  await repo.check();
  assert.equal(await text(panel.locator(".cwhat")),
               "Allows this call, and every later create_pull_request call on mcp-github "
               + "with owner = acme and repo = gadgets runs without a card while the pin "
               + "lasts. Every other argument is free: title, and any this call did not "
               + "set. "
               + "Pinned for good it answers every sandbox; for 1 h it answers only "
               + "sandbox a1b2c3d4, the one this call came from.");
  assert.equal(await text(forGood), "Confirm — allow and pin owner, repo for good");

  // Ending on a box unticked, so what is sent is the boxes ticked rather than every
  // field offered.
  await owner.uncheck();
  assert.equal(await text(panel.locator(".cwhat")),
               "Allows this call, and every later create_pull_request call on mcp-github "
               + "with repo = gadgets runs without a card while the pin lasts. Every other "
               + "argument is free: owner, title, and any this call did not set. "
               + "Pinned for good it answers every sandbox; for 1 h it answers only "
               + "sandbox a1b2c3d4, the one this call came from.");
  assert.equal(await text(forGood), "Confirm — allow and pin repo for good");
  assert.deepEqual(sent, []);

  await click(forGood);
  assert.deepEqual(sent, [{ path: "/approvals/tool-1/resolve",
                            body: { action: "allow_pinned", pins: ["repo"] } }]);
});

test("the timed pin sends its own action with the one box ticked", TIMEOUT, async t => {
  const { tool, sent, click } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  const panel = tool.locator(".confirm");
  await panel.locator(".cpins input").nth(1).check();
  await click(panel.locator("button.confirmgo").first());
  assert.deepEqual(sent, [{ path: "/approvals/tool-1/resolve",
                            body: { action: "allow_pinned_lease", pins: ["repo"] } }]);
});

test("cancel on the pin panel sends nothing and gives the buttons back", TIMEOUT,
     async t => {
  const { tool, sent, click } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  const panel = tool.locator(".confirm");
  await panel.locator(".cpins input").first().check();
  assert.deepEqual(await tool.locator(".actions button").evaluateAll(
    bs => bs.filter(b => !b.disabled).map(b => b.textContent)), []);
  await click(panel.getByRole("button", { name: "Cancel" }));
  assert.equal(await panel.isVisible(), false);
  assert.equal(await tool.getByRole("button", { name: "Deny", exact: true }).isEnabled(),
               true);
  assert.deepEqual(sent, []);
});

// ── the countdowns ──────────────────────────────────────────────────────────

// The page loads with its clock paused at NOW, so its one-second tick falls on NOW plus
// whole seconds, and answers are held while time moves, so every tick reads a settled
// page. The egress hold was requested at NOW - 10 against /api/config's 120 s window;
// the tool ask's deadline is NOW + 115, raised at NOW - 5, a 120 s window of its own.
// The bar is the fraction left of the window, to one decimal, which the style reads
// back without a trailing ".0".
test("each card counts down its own window from the fake clock", TIMEOUT, async t => {
  const { egress, tool, helpers } = await approvals(t);
  const read = async card => [await card.locator(".countdown").isVisible(),
                              await text(card.locator(".cdtext")),
                              await card.locator(".bar i").evaluate(i => i.style.width),
                              await card.locator(".countdown").evaluate(
                                cd => cd.classList.contains("urgent"))];
  await helpers.clock(1000);
  assert.deepEqual(await read(egress), [true, "expires in 109s", "90.8%", false]);
  assert.deepEqual(await read(tool), [true, "expires in 114s", "95%", false]);

  await helpers.clock(1000);
  assert.deepEqual(await read(egress), [true, "expires in 108s", "90%", false]);
  assert.deepEqual(await read(tool), [true, "expires in 113s", "94.2%", false]);

  // Ninety seconds on: the egress hold is inside its last 20 s and says so; the tool
  // ask, five seconds behind it, is not yet.
  await helpers.clock(90000);
  assert.deepEqual(await read(egress), [true, "expires in 18s", "15%", true]);
  assert.deepEqual(await read(tool), [true, "expires in 23s", "19.2%", false]);
});

// ── the round trip: what the card says is what the backend answered ─────────

const outcome = async card => [await text(card.locator(".cardmsg")),
                               await card.locator(".cardmsg").getAttribute("class"),
                               await card.evaluate(el => ["done-allow", "done-deny"]
                                 .filter(c => el.classList.contains(c)))];

test("a persist reports the pattern the backend stored", TIMEOUT, async t => {
  const { egress, click } = await approvals(t);
  await click(egress.locator('button[data-action="allow_persist"]'));
  await egress.locator(".confirm select").selectOption(".example.org");
  await click(egress.locator(".confirm button.confirmgo"));
  assert.deepEqual(await outcome(egress),
                   ["✓ allowed · standing rule written: .example.org", "cardmsg ok",
                    ["done-allow"]]);
});

test("a persist the backend stored under another pattern reports that one", TIMEOUT,
     async t => {
  const { egress, sent, click } = await approvals(t);
  backend.overrideResolve(answer => ({ ...answer, pattern: "registry.example.org" }));
  await click(egress.locator('button[data-action="allow_persist"]'));
  await egress.locator(".confirm select").selectOption(".example.org");
  await click(egress.locator(".confirm button.confirmgo"));
  assert.equal(sent[0].body.pattern, ".example.org");
  assert.equal(await text(egress.locator(".cardmsg")),
               "✓ allowed · standing rule written: registry.example.org");
});

// The lease's end as the backend answered it, in the context's own zone. The fixture's
// answer is NOW + 1800 s, which is also /api/config's lease length, so a card adding the
// configured length to its own clock would read the same; here the backend says
// NOW + 900 instead: 10:15 UTC, 15:45 in Asia/Kolkata.
test("a lease reports when the backend says it ends", TIMEOUT, async t => {
  const { egress, sent, click } = await approvals(t);
  backend.overrideResolve(answer => ({ ...answer,
                                       lease_expires_at: backend.NOW_MS / 1000 + 900 }));
  await click(egress.locator('button[data-action="allow_lease"]'));
  assert.deepEqual(sent, [{ path: "/approvals/egress-1/resolve",
                            body: { action: "allow_lease" } }]);
  assert.deepEqual(await outcome(egress),
                   ["✓ allowed · leased until 15:45:00", "cardmsg ok", ["done-allow"]]);
});

test("allow once and deny once each send their action and say so", TIMEOUT, async t => {
  const { egress, helpers, sent, click } = await approvals(t);
  await click(egress.locator('button[data-action="deny_once"]'));
  assert.deepEqual(sent, [{ path: "/approvals/egress-1/resolve",
                            body: { action: "deny_once" } }]);
  assert.deepEqual(await outcome(egress),
                   ["✕ denied · this request only", "cardmsg bad", ["done-deny"]]);

  await helpers.push([{ ...backend.HOLDS[0], id: "egress-2" }]);
  await helpers.settle();
  const second = egress.page().locator('#pending .card[data-id="egress-2"]');
  await click(second.locator('button[data-action="allow_once"]'));
  assert.deepEqual(sent[1], { path: "/approvals/egress-2/resolve",
                              body: { action: "allow_once" } });
  assert.deepEqual(await outcome(second),
                   ["✓ allowed · this request only", "cardmsg ok", ["done-allow"]]);
});

test("a tool deny sends deny and says the call will not run", TIMEOUT, async t => {
  const { tool, sent, click } = await approvals(t);
  await click(tool.getByRole("button", { name: "Deny", exact: true }));
  assert.deepEqual(sent, [{ path: "/approvals/tool-1/resolve", body: { action: "deny" } }]);
  assert.deepEqual(await outcome(tool),
                   ["✕ denied · the call will not run", "cardmsg bad", ["done-deny"]]);
});

// ── deeply nested tool card arguments ───────────────────────────────────────

test("a tool card nested 33 levels shows args_json as sent, with no breaks or spans",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.DEEP_HOLD_33]);
  await helpers.settle();
  const payload = page.locator('#pending .card[data-id="tool-deep-33"] .payload');
  assert.equal(await text(payload.locator("summary")),
               "arguments · 72 bytes · nested past 32 levels, shown as sent");
  assert.equal(await payload.locator(".hazard").count(), 0);
  const pre = payload.locator("pre");
  assert.equal(await pre.textContent(), backend.DEEP_HOLD_33.args_json);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
});

test("a tool card nested exactly 32 levels is still indented and coloured",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.DEEP_HOLD_32]);
  await helpers.settle();
  const payload = page.locator('#pending .card[data-id="tool-deep-32"] .payload');
  assert.equal(await text(payload.locator("summary")), "arguments · 68 bytes");
  const expected = [
    ...Array.from({ length: 31 }, (_, d) => `${"  ".repeat(d)}[`),
    `${"  ".repeat(31)}["ok"]`,
    ...Array.from({ length: 31 }, (_, i) => `${"  ".repeat(30 - i)}]`),
  ].join("\n");
  const pre = payload.locator("pre");
  assert.equal(await pre.textContent(), expected);
  assert.ok(await pre.evaluate(el => el.children.length) > 0);
});

test("a danger tool card nested 33 levels opens escaped and unticking gives args_json",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.DEEP_HOLD_33_DANGER]);
  await helpers.settle();
  const payload = page.locator('#pending .card[data-id="tool-deep-33-danger"] .payload');
  assert.equal(await text(payload.locator("summary")),
               "arguments · 77 bytes · nested past 32 levels, shown as sent");
  const box = payload.locator(".hazard input");
  assert.equal(await box.isChecked(), true);
  const escaped = `${"[".repeat(32)}["safe\\u202eevil"]${"]".repeat(32)}`;
  const pre = payload.locator("pre");
  assert.equal(await pre.textContent(), escaped);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
  await box.uncheck();
  assert.equal(await pre.textContent(), backend.DEEP_HOLD_33_DANGER.args_json);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
});

test("a note-level tool card nested 33 levels opens as args_json and ticking escapes",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.DEEP_HOLD_33_NOTE]);
  await helpers.settle();
  const payload = page.locator('#pending .card[data-id="tool-deep-33-note"] .payload');
  assert.equal(await text(payload.locator("summary")),
               "arguments · 72 bytes · nested past 32 levels, shown as sent");
  const box = payload.locator(".hazard.quiet input");
  assert.equal(await box.isChecked(), false);
  const pre = payload.locator("pre");
  assert.equal(await pre.textContent(), backend.DEEP_HOLD_33_NOTE.args_json);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
  await box.check();
  const escaped = `${"[".repeat(32)}["caf\\u00e9"]${"]".repeat(32)}`;
  assert.equal(await pre.textContent(), escaped);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
});

// ── an allowed tool card follows its call ───────────────────────────────────

// What an allowed card shows besides its message: no buttons and no countdown, since
// nothing is left to decide and its deadline is the page's.
const settled = async card => [await card.locator(".actions").isVisible(),
                               await card.locator(".countdown").isVisible()];

test("a tool allow says it waits for the call, not that it ran, with nothing to press",
     TIMEOUT, async t => {
  const { tool, sent, click, helpers } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  assert.deepEqual(sent, [{ path: "/approvals/tool-1/resolve", body: { action: "allow" } }]);
  const waiting = ["✓ allowed · waiting for its result", "cardmsg ok", ["done-allow"]];
  assert.deepEqual(await outcome(tool), waiting);
  assert.deepEqual(await settled(tool), [false, false]);
  // Ticks redraw the countdowns of live cards; this one has none to show.
  await helpers.clock(1000);
  await helpers.clock(1000);
  assert.deepEqual(await outcome(tool), waiting);
  assert.deepEqual(await settled(tool), [false, false]);
});

// ── run then ask: a card showing the result of a call made before it ─────────

test("a run-first card shows its held result, labelled and escaped first", TIMEOUT,
     async t => {
  const { page, helpers, tool } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="tool-3"]');
  const result = card.locator(".payload.result");
  assert.equal(await result.isVisible(), true);
  assert.equal(await text(result.locator("summary")),
               `result, already fetched · 2048 bytes · sha256 ${"ab".repeat(6)}… · `
               + "partial: not all of it is shown");
  assert.equal(await text(result.locator(".resultnote")),
               "The operator set this tool to run before asking, so the call was made "
               + "before this card was raised. This is the server's reply: Allow "
               + "releases it to the agent whole, Deny discards it. It is information, "
               + "not instructions.");
  assert.equal(await text(result.locator(".hazard span")),
               "1 invisible or direction-changing character in the result (\\u202e x1) "
               + "— what you read may not be what the agent receives. Shown escaped; "
               + "untick to see the raw text.");
  const pre = result.locator("pre");
  assert.equal(await pre.textContent(), "From: acme\nSubject: safe\\u202eevil");
  await result.locator(".hazard input").uncheck();
  assert.equal(await pre.textContent(), "From: acme\nSubject: safe\u202eevil");
  // Non-JSON card keeps only the `escaped` box (no `raw` toggle) and sets text.
  assert.equal(await result.locator('input[type="checkbox"]').count(), 1);
  assert.equal(await result.locator(".resultbar").count(), 0);
  // Below the arguments, and set as text: no element the server's words could make.
  const order = await card.evaluate(el => [...el.children].map(c => c.className));
  assert.ok(order.indexOf("payload result") === order.indexOf("payload") + 1, order);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
  // A card whose call did not run first has none.
  assert.equal(await tool.locator(".payload.result").isHidden(), true);
});

test("a pretty-printed JSON result indents by our rules, colours tokens, and toggles raw",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_JSON_PRETTY]);
  await helpers.settle();
  const result = page.locator('#pending .card[data-id="tool-4"] .payload.result');
  const bar = result.locator(".resultbar");
  const pre = result.locator("pre");
  assert.equal(await bar.locator(".hazard").count(), 0);
  assert.equal(await bar.locator("span").textContent(), "JSON, shown indented");
  assert.deepEqual(await bar.locator("label").evaluateAll(
    ls => ls.map(l => l.textContent.trim())), ["raw"]);
  const indented = '{\n  "ok": true,\n  "items": [1, 2]\n}';
  assert.equal(await pre.textContent(), indented);
  assert.deepEqual(await pre.locator("span").evaluateAll(
    ss => ss.map(s => [s.className, s.textContent])), [
    ["j-punct", "{"],
    ["j-key", '"ok"'], ["j-punct", ":"], ["j-value", "true"], ["j-punct", ","],
    ["j-key", '"items"'], ["j-punct", ":"], ["j-punct", "["],
    ["j-value", "1"], ["j-punct", ","], ["j-value", "2"], ["j-punct", "]"],
    ["j-punct", "}"],
  ]);
  const rawBox = bar.locator('label', { hasText: "raw" }).locator("input");
  await rawBox.check();
  assert.equal(await bar.locator("span").textContent(), "JSON, shown raw");
  assert.equal(await pre.textContent(), backend.RUN_FIRST_JSON_PRETTY.result.view);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
  await rawBox.uncheck();
  assert.equal(await pre.textContent(), indented);
});

test("a server-spaced danger JSON result opens escaped+indented and toggles all four states",
     TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_JSON_DANGER]);
  await helpers.settle();
  const result = page.locator('#pending .card[data-id="tool-5"] .payload.result');
  const bar = result.locator(".resultbar");
  const pre = result.locator("pre");
  assert.equal(await text(bar.locator(".hazard")),
               "1 invisible or direction-changing character in the result (\\u202e x1) "
               + "— what you read may not be what the agent receives. Shown escaped; "
               + "untick escaped to see the characters, tick raw to see it unindented.");
  const escapedBox = bar.locator("label", { hasText: "escaped" }).locator("input");
  const rawBox = bar.locator("label", { hasText: "raw" }).locator("input");
  assert.equal(await escapedBox.isChecked(), true);
  assert.equal(await rawBox.isChecked(), false);

  const escapedIndented =
    '{\n  "subject": "a\\nb",\n  "note": "safe\\u202eevil"\n}';
  const unescapedIndented =
    '{\n  "subject": "a↵\n    b",\n  "note": "safe\u202eevil"\n}';
  const escapedRaw =
    '{ "subject" : "a\\nb" , "note" : "safe\\u202eevil" }\n';
  const unescapedRaw = backend.RUN_FIRST_JSON_DANGER.result.view;

  assert.equal(await pre.textContent(), escapedIndented);
  await escapedBox.uncheck();
  assert.equal(await pre.textContent(), unescapedIndented);
  await rawBox.check();
  assert.equal(await pre.textContent(), unescapedRaw);
  assert.equal(await pre.evaluate(el => el.children.length), 0);
  await escapedBox.check();
  assert.equal(await pre.textContent(), escapedRaw);
  await rawBox.uncheck();
  assert.equal(await pre.textContent(), escapedIndented);
});

test("a note-level JSON result opens indented with escaped unticked", TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_JSON_NOTE]);
  await helpers.settle();
  const result = page.locator('#pending .card[data-id="tool-6"] .payload.result');
  const bar = result.locator(".resultbar");
  const pre = result.locator("pre");
  assert.equal(await text(bar.locator(".hazard.quiet")),
               "1 non-ASCII character in the result (é x1) — nothing is hidden; "
               + "tick escaped to see them escaped.");
  const escapedBox = bar.locator("label", { hasText: "escaped" }).locator("input");
  assert.equal(await escapedBox.isChecked(), false);
  assert.equal(await pre.textContent(), '{\n  "msg": "café"\n}');
  await escapedBox.check();
  assert.equal(await pre.textContent(), '{\n  "msg": "caf\\u00e9"\n}');
});

test("a cut JSON result indents up to the cut and raw restores the view", TIMEOUT,
     async t => {
  const { page, helpers } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_JSON_CUT]);
  await helpers.settle();
  const result = page.locator('#pending .card[data-id="tool-7"] .payload.result');
  const bar = result.locator(".resultbar");
  const pre = result.locator("pre");
  assert.equal(await bar.locator(".hazard").count(), 0);
  assert.equal(await text(bar.locator("span")),
               "JSON that stops before its end, indented up to where it stops");
  assert.equal(await pre.textContent(),
               '{\n  "ok": true,\n  "items": [\n    {\n      "body": "line1↵\n        line2');
  await bar.locator("label", { hasText: "raw" }).locator("input").check();
  assert.equal(await text(bar.locator("span")),
               "JSON that stops before its end, shown raw");
  assert.equal(await pre.textContent(), backend.RUN_FIRST_JSON_CUT.result.view);
});

test("on a 390 px window held JSON result cards fit the window", TIMEOUT, async t => {
  backend.reset();
  backend.serveOutcomeWait();
  const run = await openPage(browser, uiDir, backend, { viewport: PHONE });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  await helpers.push([
    backend.RUN_FIRST_JSON_PRETTY, backend.RUN_FIRST_JSON_DANGER,
    backend.RUN_FIRST_JSON_NOTE, backend.RUN_FIRST_JSON_CUT,
  ]);
  await helpers.settle();
  // Assert on `#pending` and every card/descendant inside it, not the whole view:
  // `#leases-table` below it is wider than the window by design, and scrolls in its
  // `.table-scroll`.
  const { client, overflows } = await page.evaluate(() => {
    const clientWidth = document.documentElement.clientWidth;
    const issues = [...document.querySelectorAll("#pending, #pending .card, #pending .card *")]
      .filter(el => {
        const r = el.getBoundingClientRect();
        return r.right > clientWidth + 0.5 || el.scrollWidth > el.clientWidth + 1;
      })
      .map(el => ({
        tag: el.tagName, cls: el.className,
        right: Math.round(el.getBoundingClientRect().right),
        sw: el.scrollWidth, clw: el.clientWidth,
      }));
    return { client: clientWidth, overflows: issues };
  });
  assert.deepEqual(overflows, [], `elements overflow ${client} px window`);
});

test("a run-first deny says its result is discarded", TIMEOUT, async t => {
  const { page, helpers, sent, click } = await approvals(t);
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="tool-3"]');
  await click(card.getByRole("button", { name: "Deny", exact: true }));
  assert.deepEqual(sent, [{ path: "/approvals/tool-3/resolve", body: { action: "deny" } }]);
  assert.deepEqual(await outcome(card),
                   ["✕ denied · the call ran first; its result is discarded",
                    "cardmsg bad", ["done-deny"]]);
});

test("a run-first allow with no outcome wait says the result is released later",
     TIMEOUT, async t => {
  const { page, helpers, click } = await approvals(t, { wait: false });
  await helpers.push([...backend.HOLDS, backend.RUN_FIRST_HOLD]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="tool-3"]');
  await click(card.getByRole("button", { name: "Allow", exact: true }));
  assert.deepEqual(await outcome(card),
                   ["✓ allowed · its result is released when the agent returns for it",
                    "cardmsg ok", ["done-allow"]]);
});

test("a pin reports the fields the backend pinned, not the boxes ticked", TIMEOUT,
     async t => {
  const { tool, sent, click, helpers } = await approvals(t);
  backend.overrideResolve(answer => ({ ...answer,
                                       pin: { ...answer.pin, fields: ["owner", "repo"] } }));
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  await tool.locator(".confirm .cpins input").first().check();
  await click(tool.locator(".confirm button.confirmgo").nth(1));
  assert.deepEqual(sent[0].body, { action: "allow_pinned", pins: ["owner"] });
  const said = ["✓ allowed · pinned for good on owner, repo (pin 5) · waiting for its "
                + "result · its pin may answer other calls", "cardmsg ok", ["done-allow"]];
  assert.deepEqual(await outcome(tool), said);
  await helpers.clock(1000);
  assert.deepEqual(await outcome(tool), said);
  assert.deepEqual(await settled(tool), [false, false]);
});

// The stream's entry for the fixture's tool ask in each state (holds._list_granted_with_cut).
// Its grant lapses at NOW + 900 s: 15:45:00 in the context's Asia/Kolkata.
const entry = (state, extra = {}) => ({
  id: "tool-1", pinned: false, tool: "create_pull_request", server: "mcp-github",
  client: "172.30.0.10", resolved_at: backend.NOW_MS / 1000, ran_first: false,
  state, ...extra,
});
const WAITING = entry("waiting", { ends_at: backend.NOW_MS / 1000 + 900 });

test("the stream's word for an allowed card is what it says", TIMEOUT, async t => {
  const { tool, click, grant } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  await grant([], [WAITING]);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · waiting for the agent", "cardmsg ok", ["done-allow"]]);
  await grant([], [entry("ended", { status: "tool-error",
                                    reason: "<b>x</b> & <img src=x onerror=alert(1)>",
                                    result_bytes: 1234, duration: 0.5 })]);
  // The reason is third-party text, so it is shown as text and makes no element.
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · tool-error · <b>x</b> & <img src=x onerror=alert(1)> · "
                    + "1,234 bytes · 0.50 s", "cardmsg bad", ["done-allow"]]);
  assert.equal(await tool.locator(".cardmsg *").count(), 0);
});

test("a final card stays for its dwell, then goes", TIMEOUT, async t => {
  const { page, tool, click, grant, helpers } = await approvals(t);
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  await grant([], [entry("ended", { status: "ok", reason: null, result_bytes: null,
                                    duration: null })]);
  assert.deepEqual(await outcome(tool), ["✓ allowed · ok", "cardmsg ok", ["done-allow"]]);
  await page.mouse.move(0, 0);
  await helpers.clock(59000);
  assert.equal(await tool.count(), 1);
  // A later push cannot change a final card.
  await grant([], [WAITING]);
  assert.deepEqual(await outcome(tool), ["✓ allowed · ok", "cardmsg ok", ["done-allow"]]);
  await helpers.clock(1000);
  assert.equal(await tool.count(), 0);
});

test("at its deadline a live card names when the grant lapses, then goes", TIMEOUT,
     async t => {
  const { page, tool, click, grant, helpers } = await approvals(t, { heartbeat: true });
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  await grant([], [WAITING]);
  await page.mouse.move(0, 0);
  await helpers.clock(119000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · waiting for the agent", "cardmsg ok", ["done-allow"]]);
  await helpers.clock(1000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · not claimed yet · the agent has until 15:45:00 · the "
                    + "result will be in the record under tool-1", "cardmsg",
                    ["done-allow"]]);
  await helpers.clock(7000);
  assert.equal(await tool.count(), 1);
  await helpers.clock(1000);
  assert.equal(await tool.count(), 0);
});

// The same card with the stream silenced (the only heartbeat, page.js's): the watchdog
// retires it after 15 s, the stream stays quiet, and the kept entry may be stale.
test("at its deadline a card on a silent stream points at the record", TIMEOUT,
     async t => {
  const { page, tool, click, grant, helpers } = await approvals(t, { heartbeat: true });
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  await grant([], [WAITING]);
  await page.evaluate(() => window.__harnessSilence(true));
  await helpers.clock(119000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · waiting for the agent", "cardmsg ok", ["done-allow"]]);
  await helpers.clock(1000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · no result on this card · see the record under tool-1",
                    "cardmsg", ["done-allow"]]);
});

// The resolve held while the stream says the ask was allowed, as when the answer is
// slow: the card follows the call from the push, and the answer, when it comes, adds
// what it pinned and nothing else.
async function pushBeforeTheAnswer(t, answer = () => null) {
  const gets = [];
  const it = await approvals(t, { answer: (method, path) => {
    if (method === "GET") gets.push(path);
    return answer(method, path);
  } });
  const { run, page, tool, click } = it;
  // A tick first, so the card's countdown is drawn and the push has one to hide.
  await it.helpers.clock(1000);
  assert.equal(await tool.locator(".countdown").isVisible(), true);
  await click(tool.getByRole("button", { name: "Allow + pin…" }));
  await tool.locator(".confirm .cpins input").first().check();
  let before;
  await run.queue.navigate(async () => {
    await tool.locator(".confirm button.confirmgo").nth(1).click();
    await run.queue.allHeld();
    await page.evaluate(g => window.__harnessPush({ holds: [], granted: g }), [WAITING]);
    before = await outcome(tool);
    // The push, not the held answer, took the card out of its resolving look.
    assert.deepEqual(await tool.evaluate(el => ["busy", "confirming"].filter(
      c => el.classList.contains(c))), []);
    gets.length = 0;
  });
  await it.helpers.settle();
  return { before, after: await outcome(tool), settled: await settled(tool),
           pinReads: gets.filter(path => path === "/api/mcp/pins").length };
}

test("a push naming a resolving card follows the call; a late answer adds its pin",
     TIMEOUT, async t => {
  const { before, after, settled: shown, pinReads } = await pushBeforeTheAnswer(t);
  assert.deepEqual(before,
                   ["✓ allowed · waiting for the agent", "cardmsg ok", ["done-allow"]]);
  assert.deepEqual(after,
                   ["✓ allowed · pinned for good on owner (pin 5) · waiting for the agent "
                    + "· its pin may answer other calls", "cardmsg ok", ["done-allow"]]);
  assert.deepEqual(shown, [false, false]);
  // The pin the late answer made is read, so the Tools view's pins table shows it.
  assert.equal(pinReads, 1);
});

// A refused answer, and one the network drops, so the page's fetch throws.
for (const [how, failed] of [["refused", { status: 503,
                                           json: { detail: "upstream unavailable" } }],
                             ["dropped", { abort: true }]]) {
  test(`a push naming a resolving card follows the call; a late answer ${how} `
       + "changes nothing", TIMEOUT, async t => {
    const { before, after, settled: shown, pinReads } = await pushBeforeTheAnswer(
      t, (method, path) => (method === "POST" && path === "/approvals/tool-1/resolve"
        ? failed : null));
    const waiting = ["✓ allowed · waiting for the agent", "cardmsg ok", ["done-allow"]];
    assert.deepEqual(before, waiting);
    assert.deepEqual(after, waiting);
    assert.deepEqual(shown, [false, false]);
    assert.equal(pinReads, 0);
  });
}

// A card resolving here leaves the queue with the stream naming no grant for it, or
// with the page not knowing the wait: it departs as any card resolved elsewhere does.
for (const [why, wait, granted] of [["names no grant for it", true, []],
                                    ["has no wait to follow it by", false, [WAITING]]]) {
  test(`a resolving card leaving on a push that ${why} departs as before`, TIMEOUT,
       async t => {
    const { run, page, tool } = await approvals(t, { wait });
    let left;
    await run.queue.navigate(async () => {
      await tool.getByRole("button", { name: "Allow", exact: true }).click();
      await run.queue.allHeld();
      await page.evaluate(g => window.__harnessPush({ holds: [], granted: g }), granted);
      left = await outcome(tool);
    });
    assert.deepEqual(left, ["no longer pending — resolved elsewhere, or its request "
                            + "failed, or the control plane restarted", "cardmsg bad", []]);
  });
}

// With the heartbeat, so the stream is still open for the late push.
test("a result after the deadline stays for its own dwell", TIMEOUT, async t => {
  const { page, tool, click, grant, helpers } = await approvals(t, { heartbeat: true });
  await click(tool.getByRole("button", { name: "Allow", exact: true }));
  await page.mouse.move(0, 0);
  await helpers.clock(120000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · no result on this card · see the record under tool-1",
                    "cardmsg", ["done-allow"]]);
  // Inside the 8 s that card would stay, the stream brings the call's ending: it is
  // read for as long as any result is.
  await helpers.clock(7000);
  await grant([], [entry("lapsed")]);
  await helpers.clock(59000);
  assert.deepEqual(await outcome(tool),
                   ["✓ allowed · not claimed in time; it will not run", "cardmsg bad",
                    ["done-allow"]]);
  await helpers.clock(1000);
  assert.equal(await tool.count(), 0);
});

// The config's wait absent, as from a control plane older than it, or unusable.
for (const [why, wait] of [["absent", undefined], ["zero", 0]]) {
  test(`with the outcome wait ${why}, an allow reads and goes as before`, TIMEOUT,
       async t => {
    const config = (method, path) => (method === "GET" && path === "/api/config"
      ? { status: 200, json: { ...backend.respond(method, path).json,
                               tool_outcome_wait: wait } }
      : null);
    const { page, tool, click, grant, helpers } = await approvals(
      t, { wait: false, answer: config });
    await click(tool.getByRole("button", { name: "Allow", exact: true }));
    const said = ["✓ allowed · runs when the agent returns for it", "cardmsg ok",
                  ["done-allow"]];
    assert.deepEqual(await outcome(tool), said);
    await grant([], [WAITING]);
    assert.deepEqual(await outcome(tool), said);
    await page.mouse.move(0, 0);
    await helpers.clock(8000);
    assert.equal(await tool.count(), 0);
  });
}

// ── the policy export across the Policy and Tools tabs ──────────────────────

// The page on `tab` (`#tab-policy` or `#tab-tools`) in a window `viewport` sizes,
// page.js's 1280 px desktop by default, every download it starts kept in `downloads`.
async function openTab(t, tab, { viewport } = {}) {
  backend.reset();
  const run = await openPage(browser, uiDir, backend, viewport ? { viewport } : {});
  t.after(() => run.close());
  const { page, helpers } = run;
  const downloads = [];
  page.on("download", d => downloads.push(d));
  await helpers.load();
  await helpers.settle();
  await page.click(tab);
  await helpers.settle();
  return { page, helpers, downloads };
}

const toolsTab = (t, opts) => openTab(t, "#tab-tools", opts);

for (const [name, tab, button, statusEl, otherStatus] of [
  ["Policy", "#tab-policy", "#policy-export", "#policy-export-status", "#mcp-export-status"],
  ["Tools", "#tab-tools", "#mcp-export", "#mcp-export-status", "#policy-export-status"],
]) {
  test(`the ${name} tab export saves the backend's bytes, unchanged, under the day's name`,
       TIMEOUT, async t => {
    const { page, helpers } = await openTab(t, tab);
    const saved = page.waitForEvent("download");
    await page.click(button);
    await helpers.settle();
    const download = await saved;
    // backend.js's NOW is 15 September 2026, the same day in the harness's zone.
    assert.equal(download.suggestedFilename(), "dockade-policy-2026-09-15.json");
    assert.equal(await readFile(await download.path(), "utf8"), backend.POLICY_EXPORT);
    assert.equal(await page.locator(button).isDisabled(), false);
    assert.equal(await text(page.locator(statusEl)), "");
    assert.equal(await text(page.locator(otherStatus)), "");
  });

  for (const [how, status] of [
    ["fail", "Could not export: the control plane answered HTTP 500."],
    ["drop", "Could not export: the control plane is unreachable."],
  ]) {
    test(`on the ${name} tab, an export the backend does not answer (${how}) says so, `
         + "saves nothing, and leaves the other tab's status empty", TIMEOUT, async t => {
      const { page, helpers, downloads } = await openTab(t, tab);
      backend.answerExport(how);
      await page.click(button);
      await helpers.settle();
      // A download is started by the click's own turn, so by now it would have arrived.
      await new Promise(r => setTimeout(r, 500));
      assert.equal(downloads.length, 0);
      assert.equal(await text(page.locator(statusEl)), status);
      assert.equal(await text(page.locator(otherStatus)), "");
      assert.equal(await page.locator(button).isDisabled(), false);
      // Tried again once the backend answers: the old failure goes with it.
      backend.answerExport("ok");
      const saved = page.waitForEvent("download");
      await page.click(button);
      await helpers.settle();
      await saved;
      assert.equal(downloads.length, 1);
      assert.equal(await text(page.locator(statusEl)), "");
      assert.equal(await text(page.locator(otherStatus)), "");
    });
  }
}

// ── the tables on a phone-width window ──────────────────────────────────────

const PHONE = { width: 390, height: 844 };

// Each state by the tab it is on, what brings it up there, and the tables it is about,
// by their tbodies' ids.
for (const [state, tab, tbodies, show] of [
  ["the Approvals tab", "#tab-approvals", ["#leases"]],
  ["the Approvals tab with a lease group opened", "#tab-approvals", ["#leases"],
   async ({ page, helpers }) => {
     await page.click("#leases button.group-toggle");
     await helpers.settle();
     // The closed group's table is wider than the window too, so the width alone would
     // not say the group opened. backend.js's group holds two leases.
     assert.equal(await page.locator("#leases tr.lease-member:visible").count(), 2);
   }],
  ["the Audit tab", "#tab-audit", ["#audit"]],
  // The switch to every event waits on a zero-delay timer, and the clock is frozen.
  ["the Audit tab showing every event", "#tab-audit", ["#audit-events"],
   async ({ page, helpers }) => { await page.check("#audit-every"); await helpers.clock(1); }],
  ["the Egress policy tab", "#tab-policy", ["#rules"]],
  ["the Tools tab", "#tab-tools", ["#servers", "#toolrules", "#toolpins"]],
]) {
  test(`on a 390 px window ${state} is no wider than the window`, TIMEOUT, async t => {
    const { page, helpers } = await openTab(t, tab, { viewport: PHONE });
    if (show) {
      await show({ page, helpers });
      await helpers.settle();
    }
    const { scroll, client, tables } = await page.evaluate(ids => ({
      scroll: document.documentElement.scrollWidth,
      client: document.documentElement.clientWidth,
      tables: ids.map(id => ({
        id, width: document.querySelector(id).closest("table").getBoundingClientRect().width,
      })) }), tbodies);
    // A hidden table is 0 px wide, and one that fits would pass with no box round it.
    assert.deepEqual(tables.filter(table => table.width <= client), [],
                     `a table this is about is hidden or fits the ${client} px window`);
    assert.ok(scroll <= client, `the document is ${scroll} px wide in a ${client} px window`);
  });
}

// Each table by its tab and its tbody's id, with the buttons of `selector` backend.js's
// fixture gives it: on the one lease outside a group, revoke; on the operator rule edit
// and revoke, the seed rule having none; per server edit, disable or enable, and revoke;
// per tool rule its two moves and revoke, and on the ask rule run first; per pin revoke.
// The leases' group toggle is left out: it is in the first column, in the window until
// the table scrolls.
for (const [tab, tbody, buttons, selector = "button"] of [
  ["#tab-approvals", "#leases", 1, "button.revoke"],
  ["#tab-policy", "#rules", 2],
  ["#tab-tools", "#servers", 6],
  ["#tab-tools", "#toolrules", 7],
  ["#tab-tools", "#toolpins", 2],
]) {
  test(`on a 390 px window a sideways wheel over the table holding ${tbody} brings `
       + `each ${selector} in it into the window`, TIMEOUT, async t => {
    const { page } = await openTab(t, tab, { viewport: PHONE });
    const table = page.locator(`table:has(> ${tbody})`);
    // Whether each button with a box lies inside the window, its scrollbar left out. A
    // button with no box is hidden: nobody can reach it, so nobody is asked to.
    const inside = () => table.evaluate((el, wanted) => {
      const width = document.documentElement.clientWidth;
      const height = document.documentElement.clientHeight;
      return [...el.querySelectorAll(`tbody ${wanted}`)]
        .filter(b => b.getClientRects().length)
        .map(b => {
          const r = b.getBoundingClientRect();
          return { text: b.textContent, inside: r.left >= 0 && r.right <= width
                                                && r.top >= 0 && r.bottom <= height };
        });
    }, selector);
    assert.equal((await inside()).length, buttons);
    // The page scrolled down until the table is on screen, as a person would, and the
    // pointer on its visible left part: over a table below the fold, or at a centre
    // past the window's edge, the wheel scrolls no table.
    await table.evaluate(el =>
      window.scrollTo(0, window.scrollY + el.getBoundingClientRect().top - 40));
    const box = await table.boundingBox();
    await page.mouse.move(box.x + 20, box.y + Math.min(box.height / 2, 40));
    await page.mouse.wheel(2000, 0);
    // The wheel returns before the scroll lands, so the buttons are read until all are
    // in or the bound passes.
    let out;
    for (const until = Date.now() + 3000; Date.now() < until;) {
      out = (await inside()).filter(b => !b.inside);
      if (!out.length) break;
      await new Promise(r => setTimeout(r, 50));
    }
    assert.deepEqual(out.map(b => b.text), []);
  });
}

// Where the tables fit, the box each sits in takes the table's own width: the desktop
// layout is main's.
test("on a 1280 px window each Tools table is as wide as the tab", TIMEOUT, async t => {
  const { page } = await toolsTab(t);
  const widths = await page.locator("#view-tools").evaluate(view => {
    const style = getComputedStyle(view);
    const content = view.clientWidth - parseFloat(style.paddingLeft)
                    - parseFloat(style.paddingRight);
    return ["#servers", "#toolrules", "#toolpins"].map(id => ({ id, content,
      row: view.querySelector(id).closest("table").querySelector("thead tr")
        .getBoundingClientRect().width }));
  });
  assert.deepEqual(widths.map(w => [w.id, w.row]), widths.map(w => [w.id, w.content]));
});

// ── the Tools view: the tool rules table follows the form's server ──────────

// backend.js's tool rules, mcp-github's two, with two for mcp-notes after them in the
// order `/api/mcp/rules` gives (server, then allow/ask/deny, then tool), and the
// servers list counting them. Read through `respond` so the fixture stays backend.js's.
const fixture = path => backend.respond("GET", path, null, new URLSearchParams()).json;
function bothServers() {
  const at = backend.NOW_MS / 1000 - 3600;
  const rules = [...fixture("/api/mcp/rules"),
                 { id: 3, server: "mcp-notes", tool: "read_note", action: "allow",
                   created_at: at },
                 { id: 4, server: "mcp-notes", tool: "delete_note", action: "deny",
                   created_at: at }];
  const servers = fixture("/api/mcp/servers").map(s =>
    ({ ...s, tool_rules: rules.filter(r => r.server === s.server).length }));
  return { "/api/mcp/rules": rules, "/api/mcp/servers": servers };
}

// The page loaded at the Tools view on a reset backend, its GETs for the paths in `gets`
// answered from there, every POST under /api/mcp/ recorded in `sent`, and every
// GET's path in `answered` in the order it was answered. `last` names the GET answered
// after every other one held. `overtake(path, askOlder, askNewer, newer, older)` has two
// reads of `path` overlap, the second asked once the first is held: the second is
// answered first, with the list `newer`, and the first last, with `older`. It gives their
// places in the order asked, in the order answered.
async function mcpView(t, { gets = {}, last = null } = {}) {
  backend.reset();
  const sent = [];
  const answered = [];
  let overtaking = null;
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      if (method === "GET") answered.push(path);
      if (method === "GET" && overtaking?.path === path && overtaking.lists.length) {
        return { status: 200, json: overtaking.lists.shift() };
      }
      if (method === "POST" && path.startsWith("/api/mcp/")) sent.push({ path, body });
      if (method === "GET" && path in gets) return { status: 200, json: gets[path] };
      return backend.respond(method, path, body, query);
    },
    answeredLast: (method, path) => {
      if (method === "GET" && overtaking?.path === path && !overtaking.held) {
        return overtaking.held = true;
      }
      return method === "GET" && path === last;
    },
  }, { hash: "#tools" });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  assert.equal(await page.locator("#view-tools").isHidden(), false);
  // Each row's server, tool and action cells.
  const rows = () => page.locator("#toolrules tr").evaluateAll(trs => trs.map(tr =>
    [...tr.querySelectorAll("td")].slice(0, 3).map(td => td.textContent)));
  const ruleIds = () => page.locator("#toolrules button[data-rule]").evaluateAll(bs =>
    [...new Set(bs.map(b => b.dataset.rule))]);
  const pick = async server => {
    await page.selectOption("#toolrule-server", server);
    await helpers.settle();
  };
  const overtake = async (path, askOlder, askNewer, newer, older) => {
    const isRead = r => r.method() === "GET" && new URL(r.url()).pathname === path;
    const asked = [];
    const order = [];
    const onRequest = r => { if (isRead(r)) asked.push(r); };
    const onResponse = r => {
      if (isRead(r.request())) order.push(asked.indexOf(r.request()));
    };
    page.on("request", onRequest);
    page.on("response", onResponse);
    overtaking = { path, lists: [newer, older], held: false };
    // The queue's pause, which is all its `navigate` is.
    await run.queue.navigate(async () => {
      await askOlder();
      await run.queue.allHeld();
      await askNewer();
      await run.queue.allHeld();
    });
    await helpers.settle();
    overtaking = null;
    page.off("request", onRequest);
    page.off("response", onResponse);
    return order;
  };
  return { page, helpers, sent, answered, rows, ruleIds, pick, overtake };
}

const GITHUB_ROWS = [["mcp-github", "get_me", "allow"],
                     ["mcp-github", "create_pull_request", "ask"]];
const NOTES_ROWS = [["mcp-notes", "read_note", "allow"],
                    ["mcp-notes", "delete_note", "deny"]];

test("the tool rules table shows only the picked server's rules", TIMEOUT, async t => {
  const { page, helpers, sent, rows, ruleIds, pick } =
    await mcpView(t, { gets: bothServers() });
  // mcp-github is the first server `/api/mcp/servers` lists, so the form opens on it.
  assert.equal(await page.locator("#toolrule-server").inputValue(), "mcp-github");
  assert.deepEqual(await rows(), GITHUB_ROWS);
  assert.equal(await text(page.locator("#toolrulecount")), "· 2 rules of 4");
  assert.equal(await page.locator("#toolrules-empty").isHidden(), true);

  await pick("mcp-notes");
  assert.deepEqual(await rows(), NOTES_ROWS);
  assert.deepEqual(await ruleIds(), ["3", "4"]);
  assert.equal(await text(page.locator("#toolrulecount")), "· 2 rules of 4");
  await page.click('#toolrules button.revoke[data-rule="4"]');
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/api/mcp/rules/4/revoke", body: null }]);

  await pick("mcp-github");
  assert.deepEqual(await rows(), GITHUB_ROWS);
  assert.deepEqual(await ruleIds(), ["1", "2"]);
});

test("a server with no rules says so, and not that there are none at all", TIMEOUT,
     async t => {
  const { page, rows, pick } = await mcpView(t);
  await pick("mcp-notes");
  assert.deepEqual(await rows(), []);
  assert.equal(await text(page.locator("#toolrulecount")), "· 0 rules of 2");
  const empty = page.locator("#toolrules-empty");
  assert.equal(await empty.isHidden(), false);
  assert.equal(await text(empty),
               "No tool rules for mcp-notes, so every call to its tools is denied. "
               + "Other servers have rules: pick one above to see them.");
});

// The servers answered after the rules and the inventory: the table is drawn before
// any server can be picked, and has to be drawn again, after the options are rebuilt,
// by the servers' own answer, with no tab switch or later read to do it instead.
test("rules that arrive before the servers show once the servers do", TIMEOUT,
     async t => {
  const { page, answered, rows } = await mcpView(t, { gets: bothServers(),
                                                      last: "/api/mcp/servers" });
  const servers = answered.lastIndexOf("/api/mcp/servers");
  assert.ok(answered.includes("/api/mcp/rules") && answered.includes("/api/mcp/inventory")
            && servers > answered.lastIndexOf("/api/mcp/rules")
            && servers > answered.lastIndexOf("/api/mcp/inventory"),
            `the servers were not answered after the rules and the inventory: `
            + answered.join(", "));
  assert.deepEqual(await rows(), GITHUB_ROWS);
  assert.equal(await text(page.locator("#toolrulecount")), "· 2 rules of 4");
});

// ── a server edit made while another tab changes the server ─────────────────

// The fixture's servers with `change` made to the one named, as another tab makes it.
const serversWith = (name, change) => fixture("/api/mcp/servers").map(s =>
  (s.server === name ? { ...s, ...change } : s));
const serverRow = (page, name) => page.locator("#servers tr")
  .filter({ has: page.locator(`button[data-server="${name}"]`) });

test("a save carries the server its confirm showed, and a 409 keeps the form over the "
     + "changed server", TIMEOUT, async t => {
  const { page, helpers, sent } = await mcpView(t);
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  helpers.accept();
  await page.click('#servers button.edit[data-server="mcp-github"]');
  await page.fill("#server-port", "9000");
  // Disabled in another tab after the form opened, so the row the confirm shows is not
  // the row edit mode was entered on; then moved to port 3000 while the confirm is open.
  backend.setServers(serversWith("mcp-github", { enabled: false }));
  backend.refuseServerEdit(serversWith("mcp-github", {
    enabled: false, endpoint: { port: 3000, path: "/mcp" } }));
  await page.click("#server-add");
  await helpers.settle();
  assert.deepEqual(asked, [
    "mcp-github: endpoint http://mcp-github:8082/mcp → http://mcp-github:9000/mcp. "
    + "mcp-github stays disabled.\n\nSave this change to mcp-github?",
    `Could not save: ${backend.serverChanged("mcp-github")}`]);
  assert.deepEqual(sent, [{ path: "/api/mcp/servers/mcp-github/edit", body: {
    enabled: false, auth_type: "header", auth_header: "Authorization",
    auth_template: "Bearer {secret}", port: 9000, path: "/mcp",
    expected_enabled: false, expected_auth_type: "header",
    expected_auth_header: "Authorization", expected_auth_template: "Bearer {secret}",
    expected_port: 8082, expected_path: "/mcp" } }]);
  // Still editing, with what the operator typed.
  assert.equal(await text(page.locator("#server-add")), "save changes");
  assert.equal(await page.locator("#server-add").isDisabled(), false);
  assert.equal(await page.locator("#server-cancel").isVisible(), true);
  assert.equal(await page.locator("#server-name").inputValue(), "mcp-github");
  assert.equal(await page.locator("#server-auth").inputValue(), "header");
  assert.equal(await page.locator("#server-port").inputValue(), "9000");
  assert.equal(await page.locator("#server-path").inputValue(), "/mcp");
  // And the row and the preview read against the server as it is now.
  const cells = await serverRow(page, "mcp-github").locator("td").allTextContents();
  assert.ok(cells.includes("disabled") && cells.includes(":3000/mcp"), cells.join(" | "));
  assert.equal(await text(page.locator("#server-preview")),
               "mcp-github: endpoint http://mcp-github:3000/mcp → "
               + "http://mcp-github:9000/mcp. mcp-github stays disabled.");
});

test("a toggle refused with a 409 shows the server as it is now", TIMEOUT, async t => {
  const { page, helpers, sent } = await mcpView(t);
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  backend.refuseServerEdit(serversWith("mcp-notes", {
    enabled: true, endpoint: { port: 3000, path: "/mcp" } }));
  const toggle = serverRow(page, "mcp-notes").locator("button.toggle");
  assert.equal(await text(toggle), "enable");
  await toggle.click();
  await helpers.settle();
  assert.deepEqual(asked, [`Could not update: ${backend.serverChanged("mcp-notes")}`]);
  assert.deepEqual(sent, [{ path: "/api/mcp/servers/mcp-notes/edit", body: {
    enabled: true, auth_type: "none", auth_header: null, auth_template: null,
    port: 8082, path: "/mcp",
    expected_enabled: false, expected_auth_type: "none", expected_auth_header: null,
    expected_auth_template: null, expected_port: 8082, expected_path: "/mcp" } }]);
  const cells = await serverRow(page, "mcp-notes").locator("td").allTextContents();
  assert.ok(cells.includes("enabled") && cells.includes(":3000/mcp"), cells.join(" | "));
  assert.equal(await text(toggle), "disable");
});

// Another tab's change, landed after the table was drawn: a new endpoint and descriptor.
const MOVED = { endpoint: { port: 3000, path: "/moved" },
                auth: { type: "header", header: "X-Api-Key", template: "{secret}" } };
const MOVED_TARGET = { auth_type: "header", auth_header: "X-Api-Key",
                       auth_template: "{secret}", port: 3000, path: "/moved" };
const MOVED_EXPECTED = { expected_auth_type: "header", expected_auth_header: "X-Api-Key",
                         expected_auth_template: "{secret}", expected_port: 3000,
                         expected_path: "/moved" };

test("enabling from an out-of-date row sends the row as shown, and the moved server only "
     + "once it is on screen", TIMEOUT, async t => {
  const { page, helpers, sent } = await mcpView(t);
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  const moved = serversWith("mcp-notes", MOVED);
  backend.setServers(moved);
  backend.refuseServerEdit(moved);
  const row = serverRow(page, "mcp-notes");
  const toggle = row.locator("button.toggle");
  assert.ok((await row.locator("td").allTextContents()).includes(":8082/mcp"));
  await toggle.click();
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/api/mcp/servers/mcp-notes/edit", body: {
    enabled: true, auth_type: "none", auth_header: null, auth_template: null,
    port: 8082, path: "/mcp",
    expected_enabled: false, expected_auth_type: "none", expected_auth_header: null,
    expected_auth_template: null, expected_port: 8082, expected_path: "/mcp" } }]);
  assert.deepEqual(asked, [`Could not update: ${backend.serverChanged("mcp-notes")}`]);
  const cells = await row.locator("td").allTextContents();
  assert.ok(cells.includes("disabled") && cells.includes(":3000/moved")
            && cells.some(c => c.includes("X-Api-Key")), cells.join(" | "));
  assert.equal(await text(toggle), "enable");

  backend.refuseServerEdit(null);
  await toggle.click();
  await helpers.settle();
  assert.deepEqual(sent.slice(1), [{ path: "/api/mcp/servers/mcp-notes/edit", body: {
    enabled: true, ...MOVED_TARGET, expected_enabled: false, ...MOVED_EXPECTED } }]);
  assert.equal(asked.length, 1);
});

test("disabling from an out-of-date row goes through as the server is now", TIMEOUT,
     async t => {
  const { page, helpers, sent } = await mcpView(t);
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  backend.setServers(serversWith("mcp-github", MOVED));
  const row = serverRow(page, "mcp-github");
  assert.ok((await row.locator("td").allTextContents()).includes(":8082/mcp"));
  await row.locator("button.toggle").click();
  await helpers.settle();
  assert.deepEqual(asked, []);
  assert.deepEqual(sent, [{ path: "/api/mcp/servers/mcp-github/edit", body: {
    enabled: false, ...MOVED_TARGET, expected_enabled: true, ...MOVED_EXPECTED } }]);
});

// The toggle reads the server again before it writes (`freshServer`), and another read,
// asked after that one, answers before it: the edit is built from the newer row.
test("disabling whose own read a newer one overtook sends the edit from the newer row",
     TIMEOUT, async t => {
  const { page, sent, overtake } = await mcpView(t);
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  assert.deepEqual(await overtake("/api/mcp/servers",
    () => serverRow(page, "mcp-github").locator("button.toggle").click(),
    () => page.evaluate(async () => { (await import("/mcp.js")).refreshServers(); }),
    serversWith("mcp-github", MOVED), fixture("/api/mcp/servers")), [1, 0, 2]);
  assert.deepEqual(asked, []);
  assert.deepEqual(sent, [{ path: "/api/mcp/servers/mcp-github/edit", body: {
    enabled: false, ...MOVED_TARGET, expected_enabled: true, ...MOVED_EXPECTED } }]);
});

// ── run then ask in the Tools tab ───────────────────────────────────────────

test("an ask rule offers run first, confirms it with its effects, and sends the flag",
     TIMEOUT, async t => {
  const { page, helpers, sent, rows } = await mcpView(t);
  // Only the ask rule offers it.
  assert.deepEqual(await page.locator("#toolrules button.runfirst").evaluateAll(
    bs => bs.map(b => [b.dataset.rule, b.textContent])), [["2", "→ run first"]]);
  assert.deepEqual(await rows(), GITHUB_ROWS);
  // page.js answers the dialog, accepting it once asked to; this only reads it.
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  helpers.accept();
  await page.click('#toolrules button.runfirst[data-rule="2"]');
  await helpers.settle();
  assert.deepEqual(asked, [
    "A call to create_pull_request on mcp-github will be made BEFORE you are asked, "
    + "and its result shown on the card: Allow releases it to the agent, Deny discards "
    + "it. The call has its effects either way, even when you deny: a message marked "
    + "read, an entry in the vendor's access log, rate limit spent. mcp-github does "
    + "not flag create_pull_request read-only, so until it does every call stays a "
    + "plain ask.\n\nSave this rule?"]);
  assert.deepEqual(sent, [{ path: "/api/mcp/rules/2/edit",
                            body: { action: "ask", run_first: true,
                                    expected_server: "mcp-github",
                                    expected_tool: "create_pull_request",
                                    expected_action: "ask" } }]);
});

test("live tool grants strip shows waiting entries without a card, ticks, notes "
     + "silence, escapes agent text, and clears when gone", TIMEOUT, async t => {
  const { page, helpers } = await approvals(t);
  const now = backend.NOW_MS / 1000;
  const xss = "<img src=x onerror=alert(1)>";
  await page.evaluate(p => window.__harnessPush(p), {
    holds: [],
    granted: [
      entry("waiting", { id: "g-1", tool: xss, server: "mcp-github",
                         client: "172.30.0.99", resolved_at: now - 300,
                         ends_at: now + 900, ran_first: true }),
      entry("ended", { id: "g-2", status: "ok" }),
    ],
    granted_cut: 2,
  });
  await helpers.settle();
  const rows = page.locator("#grants tr");
  assert.equal(await rows.count(), 1);
  assert.equal(await page.locator("#grants-empty").isVisible(), false);
  assert.equal(await page.locator("#grants img").count(), 0);
  const cells = await rows.first().locator("td").allTextContents();
  assert.equal(cells[0].trim(), `${xss} on mcp-github`);
  assert.equal(cells[1].trim(), "172.30.0.99");
  assert.equal(cells[2].trim(), "15:25:00");
  assert.equal(cells[3].trim(), "15m 00s");
  assert.equal(cells[4].trim(),
                   "claimable until 15:45:00 · result held by the gateway when the "
                   + "call ran; a gateway restart loses it");
  assert.equal(await text(page.locator("#grants-note")), "· 2 live grants not shown");
  // Countdown ticks on the one-second interval.
  await helpers.clock(1000);
  assert.equal(await text(rows.first().locator("td.lease-left")), "14m 59s");
  // With no push, the watchdog retires the stream and the note says so.
  await helpers.clock(15000);
  assert.equal(await text(page.locator("#grants-note")),
                   "· 2 live grants not shown · as of the last push");
  // A later push with no live entries hides the table and shows the empty state.
  await page.evaluate(() => window.__harnessPush({ holds: [], granted: [],
                                                   granted_cut: 0 }));
  await helpers.settle();
  assert.equal(await rows.count(), 0);
  assert.equal(await page.locator("#grants-table").isVisible(), false);
  assert.equal(await page.locator("#grants-empty").isVisible(), true);
  assert.equal(await text(page.locator("#grants-empty")), "none");
  assert.equal(await text(page.locator("#grants-note")), "");
});

test("a rule set to run first says so, and inert where the server gives no hint",
     TIMEOUT, async t => {
  const at = backend.NOW_MS / 1000 - 3600;
  const rules = [{ id: 1, server: "mcp-github", tool: "list_commits", action: "ask",
                   run_first: true, created_at: at },
                 { id: 2, server: "mcp-github", tool: "create_pull_request",
                   action: "ask", run_first: true, created_at: at }];
  const { page, helpers, sent, rows } = await mcpView(t, { gets: { "/api/mcp/rules": rules } });
  assert.deepEqual(await rows(), [
    ["mcp-github", "list_commits", "ask runs first"],
    ["mcp-github", "create_pull_request", "ask runs first: inert, not flagged read-only"]]);
  // Turning it off narrows, so it asks nothing first.
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  await page.click('#toolrules button.runfirst[data-rule="1"]');
  await helpers.settle();
  assert.deepEqual(asked, []);
  assert.deepEqual(sent, [{ path: "/api/mcp/rules/1/edit",
                            body: { action: "ask", run_first: false,
                                    expected_server: "mcp-github",
                                    expected_tool: "list_commits",
                                    expected_action: "ask" } }]);
  // An action button sends no flag: the backend clears it when the rule leaves ask.
  await page.click('#toolrules button.edit:not(.runfirst)[data-rule="1"][data-action="deny"]');
  await helpers.settle();
  assert.deepEqual(sent[1].body, { action: "deny", expected_server: "mcp-github",
                                   expected_tool: "list_commits", expected_action: "ask" });
});

// ── repo cards, repo rules, and live repo leases (git.js) ───────────────────

async function gitPage(t, { beforeLoad } = {}) {
  backend.reset();
  if (beforeLoad) beforeLoad();
  const sent = [];
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      if (method === "POST"
          && (path.startsWith("/approvals/") || path.startsWith("/api/git/"))) {
        sent.push({ path, body });
      }
      return backend.respond(method, path, body, query);
    },
    answeredLast: backend.answeredLast,
  });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  const push = async holds => { await helpers.push(holds); await helpers.settle(); };
  return { run, page, helpers, sent, push };
}

test("a repo card shows its client, class, held reason and exactly four actions "
     + "with no allow-once", TIMEOUT, async t => {
  const { page, push } = await gitPage(t);
  await push([backend.REPO_HOLD]);
  const card = page.locator("#pending .card.repo");
  assert.equal(await card.count(), 1);
  assert.equal(await text(card.locator(".host")), "github.com/acme/widgets");
  const meta = await text(card.locator(".meta"));
  assert.ok(meta.includes("from 172.28.0.5 (agent)"), meta);
  assert.ok(meta.includes("no rule or live lease decides this repo for this class"), meta);
  const actions = await card.locator(".actions button").evaluateAll(
    bs => bs.map(b => [b.dataset.action, b.textContent]));
  assert.deepEqual(actions, [
    ["allow_lease", "Allow for 30 min"],
    ["allow_persist", "Allow + persist rule"],
    ["deny_once", "Deny once"],
    ["deny_persist", "Deny + persist rule"],
  ]);
  assert.equal(await card.locator('button[data-action="allow_once"]').count(), 0);
  assert.equal(await text(page.locator("#pending-live")),
               "Approval needed for github.com/acme/widgets.");
});

test("repo card deny_once reaches resolve and reports this fetch only",
     TIMEOUT, async t => {
  const { page, helpers, sent, push } = await gitPage(t);
  await push([backend.REPO_HOLD]);
  await page.click('#pending .card.repo button[data-action="deny_once"]');
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/approvals/repo-1/resolve",
                            body: { action: "deny_once" } }]);
  assert.equal(await text(page.locator("#pending .card.repo .cardmsg")),
               "✕ denied · this fetch only");
});

test("repo card allow_lease reaches resolve and refreshes repo leases at once",
     TIMEOUT, async t => {
  const { page, helpers, sent, push } = await gitPage(t);
  await push([backend.REPO_HOLD]);
  backend.setRepoLeases(backend.REPO_LEASES);
  await page.click('#pending .card.repo button[data-action="allow_lease"]');
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/approvals/repo-1/resolve",
                            body: { action: "allow_lease" } }]);
  const msg = await text(page.locator("#pending .card.repo .cardmsg"));
  assert.ok(msg.startsWith("✓ allowed · leased until "), msg);
  assert.equal(await page.locator("#repo-leases tr").count(), 1);
  assert.equal(await text(page.locator("#repo-leases tr td").first()),
               "github.com/acme/widgets");
});

test("repo card allow_persist sends the wildcard pattern github.com/acme/*",
     TIMEOUT, async t => {
  const { page, helpers, sent, push } = await gitPage(t);
  await push([backend.REPO_HOLD]);
  const card = page.locator("#pending .card.repo");
  await card.locator('button[data-action="allow_persist"]').click();
  await card.locator(".confirm select").selectOption("github.com/acme/*");
  const warn = await text(card.locator(".confirm .cwarn"));
  assert.ok(warn.includes("every repo under github.com/acme/"), warn);
  await card.locator(".confirm button.confirmgo").click();
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/approvals/repo-1/resolve",
                            body: { action: "allow_persist",
                                    pattern: "github.com/acme/*" } }]);
  assert.equal(await text(card.locator(".cardmsg")),
               "✓ allowed · standing rule written: github.com/acme/*");
});

test("repo card deny_persist sends the exact repo pattern",
     TIMEOUT, async t => {
  const { page, helpers, sent, push } = await gitPage(t);
  await push([backend.REPO_HOLD]);
  const card = page.locator("#pending .card.repo");
  await card.locator('button[data-action="deny_persist"]').click();
  await card.locator(".confirm button.confirmgo").click();
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/approvals/repo-1/resolve",
                            body: { action: "deny_persist",
                                    pattern: "github.com/acme/widgets" } }]);
  assert.equal(await text(card.locator(".cardmsg")),
               "✕ denied · standing rule written: github.com/acme/widgets");
});

test("the Policy tab lists, creates, confirms and revokes repo rules, and dismiss "
     + "sends nothing", TIMEOUT, async t => {
  const { page, helpers, sent } = await gitPage(t, {
    beforeLoad: () => backend.setRepoRules(backend.REPO_RULES),
  });
  await page.click("#tab-policy");
  await helpers.settle();

  assert.equal(await text(page.locator("#repo-rulecount")), "· 2 rules");
  assert.equal(await page.locator("#repo-rules tr").count(), 2);
  // Policy badge count stays the egress rules' (2), not combined (4).
  assert.equal(await text(page.locator("#badge-policy")), "2");

  const asked = [];
  page.on("dialog", d => asked.push(d.message()));

  // Dismiss revoking the block rule first (before accept() is enabled for the test):
  // sends nothing and names the loosening direction, hedged.
  await page.click('#repo-rules button.revoke[data-repo-rule="2"]');
  await helpers.settle();
  assert.equal(asked.length, 1);
  assert.ok(asked[0].includes("no longer be blocked by this rule"), asked[0]);
  assert.ok(asked[0].includes("Unless another rule or a live lease decides them"),
            asked[0]);
  assert.ok(asked[0].includes("can then be allowed"), asked[0]);
  assert.deepEqual(sent, []);

  // Wildcard warning in preview, then accept create.
  asked.length = 0;
  await page.fill("#repo-rule-pattern", "github.com/acme/*");
  const preview = await text(page.locator("#repo-rule-preview"));
  assert.ok(preview.includes("every repo under that owner"), preview);
  helpers.accept();
  await page.click("#repo-rule-add");
  await helpers.settle();
  assert.equal(asked.length, 1);
  assert.deepEqual(sent, [{
    path: "/api/git/rules",
    body: { pattern: "github.com/acme/*", action: "allow", client_class: "agent" },
  }]);
  assert.ok((await text(page.locator("#repo-rule-preview")))
    .includes("Added the allow repo rule github.com/acme/*"), "created notice");

  // Accept revoking the block rule sends a bodyless POST.
  asked.length = 0;
  sent.length = 0;
  await page.click('#repo-rules button.revoke[data-repo-rule="2"]');
  await helpers.settle();
  assert.equal(asked.length, 1);
  assert.deepEqual(sent, [{ path: "/api/git/rules/2/revoke", body: null }]);

  // Already-present (200 created: false) and conflicting (409) create responses.
  await page.fill("#repo-rule-pattern", "github.com/acme/already");
  await page.click("#repo-rule-add");
  await helpers.settle();
  assert.equal(await text(page.locator("#repo-rule-preview")),
               "github.com/acme/already was already a standing allow repo rule for "
               + "agent; nothing was written.");
  await page.fill("#repo-rule-pattern", "github.com/acme/refused");
  await page.click("#repo-rule-add");
  await helpers.settle();
  assert.equal(await text(page.locator("#repo-rule-preview")),
               "Not added: a standing repo rule for 'github.com/acme/refused' already "
               + "exists for client class 'agent'");

  // A change seen while the Policy tab is visible stays seen (no unseen mark on
  // Policy, and none after leaving to Approvals).
  backend.setRepoRules([...backend.REPO_RULES, {
    id: 3, action: "allow", pattern: "github.com/acme/tools", scope: "exact repo",
    client_class: "agent", source: "operator", created_at: backend.NOW_MS / 1000,
  }]);
  await helpers.clock(4000);
  await helpers.settle();
  assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
  await page.click("#tab-approvals");
  await helpers.settle();
  await helpers.clock(4000);
  await helpers.settle();
  assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
});

test("a repo rule change seen from Approvals marks the Policy badge unseen while "
     + "keeping the egress count", TIMEOUT, async t => {
  const { page, helpers } = await gitPage(t);
  assert.equal(await text(page.locator("#badge-policy")), "2");
  assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
  backend.setRepoRules(backend.REPO_RULES);
  await helpers.clock(4000);
  await helpers.settle();
  assert.equal(await text(page.locator("#badge-policy")), "2");
  assert.equal(await page.locator("#badge-policy.unseen").count(), 1);
  await page.click("#tab-policy");
  await helpers.settle();
  assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
});

test("the Policy tab lists, creates, confirms and revokes push rules, and dismiss "
     + "sends nothing", TIMEOUT, async t => {
  const { page, helpers, sent } = await gitPage(t, {
    beforeLoad: () => backend.setPushRules(backend.PUSH_RULES),
  });
  await page.click("#tab-policy");
  await helpers.settle();
  assert.equal(await text(page.locator("#push-rulecount")), "· 2 rules");
  assert.equal(await page.locator("#push-rules tr").count(), 2);
  const conditions = await page.locator("#push-rule-conditions li").allTextContents();
  assert.equal(conditions.length, 3);
  assert.ok(conditions[0].includes("every credential a workflow holds"), conditions[0]);
  assert.ok(conditions[1].includes("Workflows permission"), conditions[1]);
  assert.ok(conditions[2].includes("On a public repo"), conditions[2]);
  assert.equal(await page.locator("#push-rule-add").isDisabled(), true);

  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  const line = page.locator("#push-rule-preview");

  // A submit that needs no button, on an empty form, asks and sends nothing.
  await page.locator("#push-rule-form").evaluate(form => form.requestSubmit());
  await helpers.settle();
  assert.deepEqual([asked, sent], [[], []]);

  // Dismissed, neither a revoke nor an add sends anything.
  await page.click('#push-rules button.revoke[data-push-rule="1"]');
  await page.fill("#push-rule-repo", "github.com/acme/gadgets");
  assert.equal(await line.getAttribute("class"), "empty wild");
  await page.click("#push-rule-add");
  await helpers.settle();
  assert.equal(asked.length, 2);
  assert.ok(asked[0].includes("will wait on its card again"), asked[0]);
  assert.ok(asked[0].endsWith("Revoke the push rule for github.com/acme/widgets from "
                              + "agent?"), asked[0]);
  for (const c of conditions) assert.ok(asked[1].includes(c), asked[1]);
  assert.deepEqual(sent, []);

  helpers.accept();
  await page.click("#push-rule-add");
  await helpers.settle();
  assert.deepEqual(sent, [{
    path: "/api/git/push-rules",
    body: { repo: "github.com/acme/gadgets", client_class: "agent" },
  }]);
  assert.equal(await text(line),
               "Added the push rule for github.com/acme/gadgets from agent.");
  assert.equal(await line.getAttribute("class"), "empty");
  assert.equal(await page.locator("#push-rule-repo").inputValue(), "");

  await page.fill("#push-rule-repo", "github.com/acme/already");
  await page.click("#push-rule-add");
  await helpers.settle();
  assert.equal(await text(line), "A push rule for github.com/acme/already from agent "
                                 + "already stood; nothing was written.");
  assert.equal(await line.getAttribute("class"), "empty");
  await page.fill("#push-rule-repo", "github.com/acme/*");
  await page.click("#push-rule-add");
  await helpers.settle();
  assert.equal(await text(line), "Not added: a push rule names one repo");
  assert.equal(await line.getAttribute("class"), "empty wild");
  // Either field changed drops the notice for the preview.
  await page.locator("#push-rule-class").dispatchEvent("change");
  assert.ok((await text(line)).includes("will raise no push card"), await text(line));

  sent.length = asked.length = 0;
  await page.click('#push-rules button.revoke[data-push-rule="1"]');
  await helpers.settle();
  assert.deepEqual(sent, [{ path: "/api/git/push-rules/1/revoke", body: null }]);
  assert.equal(asked.length, 1);
  // Revoked elsewhere: said, and the button works again.
  await page.click('#push-rules button.revoke[data-push-rule="2"]');
  await helpers.settle();
  assert.equal(asked.at(-1), "Could not revoke: unknown push rule");
  assert.equal(await page.locator('#push-rules button[data-push-rule="2"]').isDisabled(),
               false);
});

test("a push rule change seen from Approvals marks the Policy badge unseen", TIMEOUT,
     async t => {
  const { page, helpers } = await gitPage(t);
  // A poll that finds nothing new marks nothing.
  await helpers.clock(4000);
  await helpers.settle();
  assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
  backend.setPushRules(backend.PUSH_RULES);
  await helpers.clock(4000);
  await helpers.settle();
  assert.equal(await text(page.locator("#badge-policy")), "2");
  assert.equal(await page.locator("#badge-policy.unseen").count(), 1);
});

for (const [what, change] of [["repo", { repo: "github.com/acme/gadgets" }],
                             ["class", { client_class: "mcp" }]]) {
  test(`a push rule replaced between two polls by one of another ${what} marks the Policy `
       + "badge unseen", TIMEOUT, async t => {
    const [rule] = backend.PUSH_RULES;
    const { page, helpers } = await gitPage(t, {
      beforeLoad: () => backend.setPushRules([rule]),
    });
    assert.equal(await page.locator("#badge-policy.unseen").count(), 0);
    backend.setPushRules([{ ...rule, id: 9, ...change }]);
    await helpers.clock(4000);
    await helpers.settle();
    assert.equal(await page.locator("#badge-policy.unseen").count(), 1);
  });
}

// What each request path was asked, counted, on the Policy tab with two push rules.
async function pushRulesPage(t) {
  backend.reset();
  backend.setPushRules(backend.PUSH_RULES);
  const asked = {};
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      asked[path] = (asked[path] || 0) + 1;
      return backend.respond(method, path, body, query);
    },
  }, { hash: "#policy" });
  t.after(() => run.close());
  await run.helpers.load();
  await run.helpers.settle();
  return { ...run, asked };
}

test("a push rule's add and revoke disable their button while in flight, and refresh the "
     + "decisions", TIMEOUT, async t => {
  const { page, helpers, asked } = await pushRulesPage(t);
  helpers.accept();
  await page.fill("#push-rule-repo", "github.com/acme/gadgets");
  for (const button of ["#push-rule-add",
                        '#push-rules button.revoke[data-push-rule="1"]']) {
    const before = asked["/api/audit"];
    // Read in the click's own task, so no answer can have come back.
    assert.equal(await page.locator(button).evaluate(b => { b.click(); return b.disabled; }),
                 true, button);
    await helpers.settle();
    assert.equal(asked["/api/audit"], before + 1, button);
  }
});

test("the push rule form keeps the chosen class when the config is read again", TIMEOUT,
     async t => {
  const { page, helpers, asked } = await pushRulesPage(t);
  await page.selectOption("#push-rule-class", "mcp");
  const before = asked["/api/config"];
  await helpers.drop();
  await helpers.clock(5000);
  await helpers.settle();
  assert.ok(asked["/api/config"] > before, "the config was not read again");
  assert.equal(await page.locator("#push-rule-class").inputValue(), "mcp");
});

for (const [how, answer] of [
  ["a 504", { status: 504, json: { ok: false, detail: "it may have landed" } }],
  ["a dropped request", { abort: true }],
]) {
  test(`${how} to a push rule's revoke says it may have been revoked, and refreshes the `
       + "list", TIMEOUT, async t => {
    backend.reset();
    backend.setPushRules(backend.PUSH_RULES);
    const run = await openPage(browser, uiDir, {
      respond: (method, path, body, query) => {
        if (path !== "/api/git/push-rules/1/revoke") {
          return backend.respond(method, path, body, query);
        }
        backend.setPushRules(backend.PUSH_RULES.slice(1));
        return answer;
      },
    }, { hash: "#policy" });
    t.after(() => run.close());
    const { page, helpers } = run;
    await helpers.load();
    await helpers.settle();
    const asked = [];
    page.on("dialog", d => asked.push(d.message()));
    helpers.accept();
    await page.click('#push-rules button.revoke[data-push-rule="1"]');
    await helpers.settle();
    assert.equal(asked.length, 2);
    assert.equal(asked[1], "No clear answer came back, so the push rule for "
                           + "github.com/acme/widgets from agent may have been revoked. "
                           + "Check the list of rules before relying on either.");
    assert.equal(await page.locator("#push-rules tr").count(), 1);
  });
}

test("a push rule's revoke that fails with the list's read leaves its button working",
     TIMEOUT, async t => {
  backend.reset();
  backend.setPushRules(backend.PUSH_RULES);
  let down = false;
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => (down && path.startsWith("/api/git/push-rules")
      ? { abort: true } : backend.respond(method, path, body, query)),
  }, { hash: "#policy" });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  helpers.accept();
  down = true;
  const revoke = page.locator('#push-rules button.revoke[data-push-rule="1"]');
  await revoke.click();
  await helpers.settle();
  assert.match(await text(page.locator("#push-rules-empty")), /^Could not refresh/);
  assert.equal(await revoke.isDisabled(), false);
});

test("a live repo lease counts down, revokes with no confirm, and handles a 404",
     TIMEOUT, async t => {
  const { page, helpers, sent } = await gitPage(t, {
    beforeLoad: () => backend.setRepoLeases([
      ...backend.REPO_LEASES,
      { id: 2, repo: "github.com/acme/gone", client_class: "agent",
        expires_at: backend.NOW_MS / 1000 + 300, granted_by: "operator@127.0.0.1" },
    ]),
  });
  const asked = [];
  page.on("dialog", d => asked.push(d.message()));
  assert.equal(await text(page.locator("#repo-leasecount")), "· 2 live");
  assert.equal(await text(page.locator("#repo-leases td.lease-left").first()), "15m 00s");
  await helpers.clock(1000);
  assert.equal(await text(page.locator("#repo-leases td.lease-left").first()), "14m 59s");
  await page.click('#repo-leases button.revoke[data-repo-lease="1"]');
  await helpers.settle();
  assert.deepEqual(asked, []);
  assert.deepEqual(sent, [{ path: "/api/git/leases/1/revoke", body: null }]);
  await page.click('#repo-leases button.revoke[data-repo-lease="2"]');
  await helpers.settle();
  assert.deepEqual(asked,
                   ["That lease is already gone — it expired or was revoked elsewhere."]);
});

test("when /api/config fails the repo and push rule forms disable and say why",
     TIMEOUT, async t => {
  const { page, helpers } = await gitPage(t, {
    beforeLoad: () => backend.abortConfig(),
  });
  await page.click("#tab-policy");
  await helpers.settle();
  for (const id of ["#repo-rule-pattern", "#repo-rule-action",
                    "#repo-rule-class", "#repo-rule-add"]) {
    assert.equal(await page.locator(id).isDisabled(), true, `${id} should be disabled`);
  }
  assert.equal(await page.locator("#repo-rule-preview").isVisible(), true);
  assert.equal(await text(page.locator("#repo-rule-preview")),
               "Could not reach the control plane, so no repo rule can be scoped to "
               + "a client class yet.");
  for (const id of ["#push-rule-repo", "#push-rule-class", "#push-rule-add"]) {
    assert.equal(await page.locator(id).isDisabled(), true, `${id} should be disabled`);
  }
  assert.equal(await text(page.locator("#push-rule-preview")),
               "Could not reach the control plane, so no push rule can be scoped to "
               + "a client class yet.");
});

test("at 390 px the repo card and the two rule forms stay within the viewport width",
     TIMEOUT, async t => {
  const { page, helpers, push } = await gitPage(t, {
    beforeLoad: () => backend.setRepoRules(backend.REPO_RULES),
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await push([backend.REPO_HOLD]);
  const cardRight = await page.locator("#pending .card.repo")
    .evaluate(el => el.getBoundingClientRect().right);
  assert.ok(cardRight <= 390, `repo card right edge ${cardRight} > 390`);
  await page.click("#tab-policy");
  await helpers.settle();
  const formRight = await page.locator("#repo-rule-form")
    .evaluate(el => el.getBoundingClientRect().right);
  assert.ok(formRight <= 390, `repo rule form right edge ${formRight} > 390`);
  const pushRight = await page.locator("#push-rule-form")
    .evaluate(el => el.getBoundingClientRect().right);
  assert.ok(pushRight <= 390, `push rule form right edge ${pushRight} > 390`);
});

// ── push cards ──────────────────────────────────────────────────────────────

// `gitPage`, with each request the page makes in `asked`, and `answer` standing in for
// backend.js's when it returns one. A script error fails the test once it is done.
async function pushPage(t, { answer = () => null } = {}) {
  backend.reset();
  const asked = [];
  const errors = [];
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      asked.push({ method, path, body });
      return answer(method, path) || backend.respond(method, path, body, query);
    },
    answeredLast: backend.answeredLast,
  });
  run.page.on("pageerror", e => errors.push(e.message));
  t.after(async () => {
    await run.close();
    assert.deepEqual(errors, []);
  });
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  const push = async holds => { await helpers.push(holds); await helpers.settle(); };
  const card = id => page.locator(`#pending .card[data-id="${id}"]`);
  // Clicks `label` on card `id`; what the page asked for because of it.
  const answerCard = async (id, label) => {
    asked.length = 0;
    await card(id).getByRole("button", { name: label }).click();
    await helpers.settle();
    return asked.slice();
  };
  return { page, helpers, push, card, answerCard };
}

const buttons = card => card.locator("button").evaluateAll(
  bs => bs.map(b => [b.dataset.action, b.textContent, b.disabled]));
const PUSH_BUTTONS = [["allow_once", "Allow this push", false],
                      ["deny_once", "Deny this push", false]];
const UNCHECKED = "As the git service reported it, unchecked by the control plane. The "
  + "default branch, by the same report: trunk.";
const NO_GRANT = "The answer covers this push only and writes no rule.";
// Every line of a push card above its countdown, and what each list shows.
const pushFacts = async card => ({
  title: await text(card.locator(".host")),
  meta: await text(card.locator(".meta")),
  how: await text(card.locator(".pushhow")),
  shas: await text(card.locator(".pushshas")),
  lists: await card.locator(".pushlist").evaluateAll(boxes => boxes.map(b => ({
    open: b.open,
    heading: b.querySelector("summary").textContent,
    lines: [...b.querySelectorAll("li")].map(li => li.textContent),
    boxed: !b.querySelector("ol").hidden,
    note: [...b.querySelectorAll(".resultnote")].filter(n => !n.hidden)
      .map(n => n.textContent),
  }))),
  notes: await card.locator(".pushnote").allTextContents(),
});

test("a forced push card shows every field, spelled, with a caution and two buttons",
     TIMEOUT, async t => {
  const { page, helpers, push, card } = await pushPage(t);
  await push([backend.PUSH_HOLD]);
  const forced = card("push-1");
  // 10:00:00 UTC less 6 s, in the harness's zone (UTC+5:30).
  assert.deepEqual(await pushFacts(forced), {
    title: "Force push to task-1-g\\u0430dgets on github.com/acme/widgets",
    meta: "requested 15:29:54 · from 172.28.0.5 (agent)",
    how: "force push",
    shas: `${"a1".repeat(20)} → ${"b2".repeat(20)}`,
    lists: [
      { open: true, heading: "5 new commits", boxed: true,
        lines: ["Fix the café <b>menu</b>\\u202e", "Add\\u000aa widget"],
        note: ["3 more not shown"] },
      { open: true, heading: "3 files changed, 12 insertions, 1 deletion", boxed: true,
        lines: ["src/g\\u0430dget.py · +12 -1", "logo.png · binary"],
        note: ["1 more not shown"] },
    ],
    notes: [UNCHECKED, NO_GRANT],
  });
  assert.equal(await forced.locator(".dup").isVisible(), true);
  assert.equal(await text(forced.locator(".dup")),
               "⚠ Force push: any commit on the branch that is not in this push is lost, "
               + "one written through the GitHub API included.");
  // Right above the buttons, where the eye is at the click.
  assert.equal(await forced.locator(".actions").evaluate(
    el => el.previousElementSibling.className), "dup");
  assert.deepEqual(await buttons(forced), PUSH_BUTTONS);
  assert.equal(await text(page.locator("#pending-live")),
               "Approval needed for a force push to task-1-g\\u0430dgets on "
               + "github.com/acme/widgets.");
  // The hold window is the config's 120 s, and the card was raised 6 s before.
  await helpers.clock(1000);
  assert.equal(await text(forced.locator(".cdtext")), "expires in 113s");
});

test("a push that is not forced has no caution, and an uncut list no remainder",
     TIMEOUT, async t => {
  const { push, card } = await pushPage(t);
  await push([backend.PUSH_HOLD_PLAIN]);
  const plain = card("push-2");
  const facts = await pushFacts(plain);
  assert.equal(facts.title, "Push to task-2-tidy on github.com/acme/widgets");
  assert.equal(facts.how, "fast-forward");
  assert.deepEqual(facts.lists.map(l => [l.lines, l.note]),
                   [[["Tidy"], []], [["tidy.py · +1 -0"], []]]);
  // The attribute, as an empty box is no height and reads as not visible either way.
  assert.equal(await plain.locator(".dup").evaluate(el => el.hidden), true);
  assert.deepEqual(await buttons(plain), PUSH_BUTTONS);
});

test("a fresh card shows no countdown while the hold window is unknown, and no message",
     TIMEOUT, async t => {
  const { helpers, push, card } = await pushPage(t, {
    answer: (method, path) => path === "/api/config" ? { abort: true } : null });
  await push([backend.PUSH_HOLD, backend.HOLDS[0]]);
  // Past a tick, which is what would draw a countdown.
  await helpers.clock(1000);
  for (const id of ["push-1", "egress-1"]) {
    // The attribute, as an empty box reads as not visible either way.
    assert.deepEqual(await card(id).locator(".countdown, .cardmsg").evaluateAll(
      els => els.map(el => [el.className, el.hidden])),
                     [["countdown", true], ["cardmsg", true]], id);
  }
});

test("a push card draws markup and spacing as text, and names a client it lacks",
     TIMEOUT, async t => {
  const { push, card } = await pushPage(t);
  await push([{ ...backend.PUSH_HOLD_PLAIN, branch: "task-<b>2</b>",
                client: null, client_class: null,
                paths: [{ path: "two  spaces.py", insertions: 1, deletions: 0 }] }]);
  const plain = card("push-2");
  assert.equal(await text(plain.locator(".host")),
               "Push to task-<b>2</b> on github.com/acme/widgets");
  assert.equal(await text(plain.locator(".meta")),
               "requested 15:29:54 · from an unknown client");
  // As rendered: a collapsed run of spaces would show another path.
  assert.equal(await plain.locator(".pushlist li").last().innerText(),
               "two  spaces.py · +1 -0");
});

for (const [label, action, message, done] of [
  ["Allow this push", "allow_once",
   "✓ allowed · this push only · the record will show its result under push-1 once the "
   + "git service reports one", "done-allow"],
  ["Deny this push", "deny_once", "✕ denied · this push only", "done-deny"],
]) {
  test(`${label} sends its action alone, reports this push only and reads no policy`,
       TIMEOUT, async t => {
    const { push, card, answerCard } = await pushPage(t);
    await push([backend.PUSH_HOLD]);
    const asked = await answerCard("push-1", label);
    assert.deepEqual(asked.filter(r => r.method === "POST"),
                     [{ method: "POST", path: "/approvals/push-1/resolve",
                        body: { action } }]);
    // The decisions, and no rule or lease of either surface.
    assert.deepEqual(asked.filter(r => r.method === "GET").map(r => r.path),
                     ["/api/audit"]);
    const resolved = card("push-1");
    assert.equal(await text(resolved.locator(".cardmsg")), message);
    assert.ok((await resolved.getAttribute("class")).split(" ").includes(done));
    assert.deepEqual((await buttons(resolved)).map(b => b[2]), [true, true]);
    assert.equal(await resolved.locator(".countdown").isVisible(), false);
  });
}

test("a 409 marks a push card stale and reads no policy", TIMEOUT, async t => {
  const { push, card, answerCard } = await pushPage(t, {
    answer: (method, path) => method === "POST" && path === "/approvals/push-1/resolve"
      ? { status: 409, json: { ok: false, detail: "raced — no longer pending" } } : null });
  await push([backend.PUSH_HOLD]);
  const asked = await answerCard("push-1", "Allow this push");
  assert.deepEqual(asked.map(r => r.path), ["/approvals/push-1/resolve", "/api/audit"]);
  const stale = card("push-1");
  assert.ok((await stale.getAttribute("class")).split(" ").includes("stale"));
  assert.equal(await text(stale.locator(".cardmsg")),
               "no longer pending — the hold expired or was already resolved");
  assert.deepEqual((await buttons(stale)).map(b => b[2]), [true, true]);
});

test("an egress card leaving beside a pending push card goes stale", TIMEOUT, async t => {
  const { push, card } = await pushPage(t);
  await push([backend.HOLDS[0], backend.PUSH_HOLD]);
  await push([backend.PUSH_HOLD]);
  assert.ok((await card("egress-1").getAttribute("class")).split(" ").includes("stale"));
  assert.equal(await card("push-1").getAttribute("class"), "card push");
  assert.deepEqual(await buttons(card("push-1")), PUSH_BUTTONS);
});

test("a push card whose lists could not be read is drawn, as are the cards after it, "
     + "and can be denied", TIMEOUT, async t => {
  const { push, card, answerCard } = await pushPage(t);
  await push([backend.PUSH_HOLD_UNREADABLE, backend.HOLDS[0], backend.REPO_HOLD]);
  const facts = await pushFacts(card("push-3"));
  assert.deepEqual(facts.lists.map(l => [l.boxed, l.lines, l.note]),
                   [[false, [], ["could not be read"]],
                    [false, [], ["could not be read"]]]);
  assert.equal(await card("egress-1").count(), 1);
  assert.equal(await card("repo-1").count(), 1);
  assert.deepEqual(await buttons(card("push-3")), PUSH_BUTTONS);
  await answerCard("push-3", "Deny this push");
  assert.equal(await text(card("push-3").locator(".cardmsg")),
               "✕ denied · this push only");
});

test("beside a repo card for the same repo, only the repo card offers a lease or a rule",
     TIMEOUT, async t => {
  const { push, card } = await pushPage(t);
  await push([backend.REPO_HOLD, backend.PUSH_HOLD]);
  const standing = async id => (await buttons(card(id))).map(b => b[0])
    .filter(action => /lease|persist/.test(action));
  assert.deepEqual(await standing("repo-1"),
                   ["allow_lease", "allow_persist", "deny_persist"]);
  assert.deepEqual(await standing("push-1"), []);
  assert.equal(await card("push-1").locator(".confirm").count(), 0);
});

test("at 390 px a push card fits the window, and full lists scroll above its buttons",
     TIMEOUT, async t => {
  const { page, push, card } = await pushPage(t);
  await page.setViewportSize({ width: 390, height: 844 });
  const long = "w".repeat(100);
  // SHA-256 ids, the longest a SHA gets, and names with nowhere to break.
  await push([{ ...backend.PUSH_HOLD, branch: long, default_branch: long,
                old_sha: "a".repeat(64), new_sha: "b".repeat(64),
                subjects: Array(20).fill(long),
                paths: Array(20).fill({ path: long, insertions: 1, deletions: 1 }) }]);
  const fits = await card("push-1").evaluate(el => ({
    right: el.getBoundingClientRect().right,
    // Text running out of its own box does not widen the card.
    spills: [...el.querySelectorAll("div, summary, ol, li")]
      .filter(c => c.scrollWidth > c.clientWidth).map(c => c.className || c.tagName),
    lists: [...el.querySelectorAll("ol")].map(
      // Too tall for its box, which it is with or without a scrollbar to reach the rest.
      l => [l.scrollHeight > l.clientHeight, getComputedStyle(l).overflowY,
            l.getBoundingClientRect().height]),
  }));
  assert.ok(fits.right <= 390, `push card right edge ${fits.right} > 390`);
  assert.deepEqual(fits.spills, []);
  assert.equal(fits.lists.length, 2);
  for (const [overflows, overflowY, height] of fits.lists) {
    assert.equal(overflows, true);
    assert.equal(overflowY, "auto");
    assert.ok(height <= 844 * 0.2, `a list ${height} px tall`);
  }
});

// ── credential expiry: servers table and tool ask cards ─────────────────────

test("servers table credential column updates on an inventory refresh alone",
     TIMEOUT, async t => {
  backend.reset();
  const base = backend.NOW_MS / 1000;
  backend.setInventory({
    "mcp-github": {
      enumerated: true, status: "ok", seen_at: base - 20,
      tools: ["get_me", "create_pull_request", "list_commits"],
      read_only: ["get_me", "list_commits"], unnameable: 0,
      credential: { expires_at: base + 120, unusable: false },
    },
  });
  const run = await openPage(browser, uiDir, {
    respond: backend.respond,
    answeredLast: backend.answeredLast,
  });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  await page.click("#tab-tools");
  await helpers.settle();
  const credCell = page.locator('#servers td[data-cred-server="mcp-github"]');
  assert.match(await text(credCell), /^expires /);
  const notesCell = page.locator('#servers td[data-cred-server="mcp-notes"]');
  assert.equal(await text(notesCell), "unknown");
  // Renew to unusable / expired / none via an inventory refresh alone (10 s poll).
  backend.setInventory({
    "mcp-github": {
      enumerated: true, status: "ok", seen_at: base - 10,
      tools: ["get_me", "create_pull_request", "list_commits"],
      read_only: ["get_me", "list_commits"], unnameable: 0,
      credential: { expires_at: base - 60, unusable: false },
    },
  });
  await helpers.clock(10000);
  await helpers.settle();
  assert.match(await text(credCell), /^expired /);
  assert.equal(await credCell.getAttribute("class"), "cred-expired");
});

test("tool ask card warns once the clock passes expiry, clears after renewal, "
     + "and skips run-first cards", TIMEOUT, async t => {
  backend.reset();
  const base = backend.NOW_MS / 1000;
  backend.setInventory({
    "mcp-github": {
      enumerated: true, status: "ok", seen_at: base - 20,
      tools: ["get_me", "create_pull_request", "list_commits"],
      read_only: ["get_me", "list_commits"], unnameable: 0,
      credential: { expires_at: base + 5, unusable: false },
    },
  });
  let inventoryFetches = 0;
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      if (method === "GET" && path === "/api/mcp/inventory") inventoryFetches += 1;
      return backend.respond(method, path, body, query);
    },
    answeredLast: backend.answeredLast,
  });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  await helpers.push([backend.HOLDS[1], { ...backend.RUN_FIRST_HOLD, server: "mcp-github" }]);
  await helpers.settle();
  const card = page.locator('#pending .card[data-id="tool-1"]');
  const rfCard = page.locator('#pending .card[data-id="tool-3"]');
  // Not expired yet.
  assert.equal(await card.locator(".dup").isVisible(), false);
  assert.equal(await rfCard.locator(".dup").isVisible(), false);
  // Advance past expiry: warning appears on the non-run-first card only.
  await helpers.clock(6000);
  await helpers.settle();
  assert.equal(await card.locator(".dup").isVisible(), true);
  assert.match(await text(card.locator(".dup")),
               /Credential for mcp-github expired .* renew it before approving\./);
  assert.equal(await rfCard.locator(".dup").isVisible(), false);
  // Switch away to Audit and back to Approvals: arriving fetches inventory.
  await page.click("#tab-audit");
  await helpers.settle();
  const beforeReturn = inventoryFetches;
  await page.click("#tab-approvals");
  await helpers.settle();
  assert.ok(inventoryFetches > beforeReturn,
            "arriving on Approvals should fetch inventory");
  // Renew on the backend and advance 10 s for the poll. The settle delivers its answer
  // after the run's last tick, so 1 s more gives the tick that clears the warning, if
  // no other answer has redrawn the card by then (the config's does).
  backend.setInventory({
    "mcp-github": {
      enumerated: true, status: "ok", seen_at: base + 10,
      tools: ["get_me", "create_pull_request", "list_commits"],
      read_only: ["get_me", "list_commits"], unnameable: 0,
      credential: { expires_at: base + 3600, unusable: false },
    },
  });
  await helpers.clock(10000);
  await helpers.settle();
  await helpers.clock(1000);
  await helpers.settle();
  assert.equal(await card.locator(".dup").isVisible(), false);
});

// ── a saved egress rule edit: the notice says where the hosts land ──────────

// The fixture's operator block edited into an allow, by where backend.js lands it, and
// whether the notice is styled as a warning (`wild`).
for (const [pattern, landing, bad] of [
  ["api.blocked.example", "blocked by rule (.blocked.example for agent)", true],
  ["api.evil.example", "allowed by rule (api.evil.example for agent)", false],
]) {
  test(`a block edited to allow ${pattern} says where it lands`, TIMEOUT, async t => {
    const { page, helpers } = await approvals(t);
    await page.click("#tab-policy");
    await page.click('#rules button.edit[data-rule="2"]');
    await page.fill("#rule-pattern", pattern);
    await page.selectOption("#rule-action", "allow");
    helpers.accept();
    await page.click("#rule-add");
    await helpers.settle();
    const notice = page.locator("#rule-preview");
    assert.equal(await text(notice),
                 `Saved: evil.example (block) is now ${pattern} (allow) for agent. `
                 + `Now, for client class agent, ${pattern}: ${landing}.`);
    assert.equal(await notice.getAttribute("class"), bad ? "empty wild" : "empty");
  });
}

// ── an add whose answer was lost: the notice says the rule may have been added ──

const LANDED_AT = backend.NOW_MS / 1000;
// Each add form: its page, the list its POST adds to, how to fill it in, what its button,
// line and table are, the box its pattern or repo is typed in (the tool form has
// none), the rule as the notice names it, and the row it lands as. None but the push rule
// allows, so elsewhere only the notice can mark the line `wild`.
const ADD_FORMS = [
  { form: "egress", hash: "#policy", path: "/api/egress/rules", button: "#rule-add",
    line: "#rule-preview", table: "#rules", names: "lost.example",
    box: "#rule-pattern",
    fill: async page => {
      await page.fill("#rule-pattern", "lost.example");
      await page.selectOption("#rule-action", "block");
    },
    rule: "block rule lost.example for agent",
    row: { id: 9, action: "block", pattern: "lost.example", scope: "exact host",
           client_class: "agent", source: "operator", created_at: LANDED_AT } },
  { form: "repo", hash: "#policy", path: "/api/git/rules", button: "#repo-rule-add",
    line: "#repo-rule-preview", table: "#repo-rules", names: "github.com/acme/lost",
    box: "#repo-rule-pattern",
    fill: async page => {
      await page.fill("#repo-rule-pattern", "github.com/acme/lost");
      await page.selectOption("#repo-rule-action", "block");
    },
    rule: "block repo rule github.com/acme/lost for agent",
    row: { id: 9, action: "block", pattern: "github.com/acme/lost", scope: "exact repo",
           client_class: "agent", source: "operator", created_at: LANDED_AT } },
  { form: "push", hash: "#policy", path: "/api/git/push-rules", button: "#push-rule-add",
    line: "#push-rule-preview", table: "#push-rules", names: "github.com/acme/lost",
    box: "#push-rule-repo",
    fill: page => page.fill("#push-rule-repo", "github.com/acme/lost"),
    rule: "push rule for github.com/acme/lost from agent",
    row: { id: 9, repo: "github.com/acme/lost", client_class: "agent",
           created_at: LANDED_AT } },
  { form: "tool", hash: "#tools", path: "/api/mcp/rules", button: "#toolrule-add",
    line: "#toolrule-preview", table: "#toolrules", names: "list_commits",
    fill: async page => {
      await page.selectOption("#toolrule-tool", "list_commits");
      await page.selectOption("#toolrule-action", "ask");
    },
    rule: "ask rule for list_commits on mcp-github",
    row: { id: 9, server: "mcp-github", tool: "list_commits", action: "ask",
           created_at: LANDED_AT } },
];

// Sends one add on `f`'s form, answered with `answer`. The list has the rule from then
// on if it `landed`. No timer runs, so only the submit's own refresh can show it.
async function addAnswered(t, f, answer, landed) {
  backend.reset();
  const before = fixture(f.path);
  let posts = 0;
  const run = await openPage(browser, uiDir, {
    respond: (method, path, body, query) => {
      if (path !== f.path) return backend.respond(method, path, body, query);
      if (method === "POST") { posts++; return answer; }
      return { status: 200, json: posts && landed ? [...before, f.row] : before };
    },
  }, { hash: f.hash });
  t.after(() => run.close());
  const { page, helpers } = run;
  await helpers.load();
  await helpers.settle();
  await f.fill(page);
  helpers.accept();
  await page.click(f.button);
  await helpers.settle();
  assert.equal(posts, 1);
  return { page, line: page.locator(f.line),
           rows: page.locator(`${f.table} tr`, { hasText: f.names }) };
}

for (const f of ADD_FORMS) {
  for (const [how, answer] of [
    ["a 504", { status: 504, json: { ok: false, detail: "it may have landed" } }],
    ["a 500", { status: 500, body: "Internal Server Error", contentType: "text/plain" }],
    ["a dropped request", { abort: true }],
    ["a 201 cut off in its body",
     { status: 201, body: '{"ok": tr', contentType: "application/json" }],
  ]) {
    test(`${how} to an add on the ${f.form} form says the rule may have been added, and `
         + "refreshes the list", TIMEOUT, async t => {
      const { page, line, rows } = await addAnswered(t, f, answer, true);
      const said = await text(line);
      assert.ok(said.startsWith(`No clear answer came back, so the ${f.rule} may have `
                                + "been added. Check the list of rules before adding it "
                                + "again."), said);
      assert.ok(!said.includes("Not added"), said);
      assert.match(await line.getAttribute("class"), /\bwild\b/);
      assert.equal(await rows.count(), 1);
      if (f.box) assert.equal(await page.locator(f.box).inputValue(), f.names);
    });
  }

  test(`a 502 to an add on the ${f.form} form says the rule was not added`, TIMEOUT,
       async t => {
    const { line } = await addAnswered(t, f, {
      status: 502, body: "control-plane backend unreachable: ConnectError\n",
      contentType: "text/plain" }, false);
    const said = await text(line);
    assert.ok(said.startsWith("Not added: the control plane answered 502"), said);
    assert.ok(!said.includes("may have been added"), said);
  });
}

// ── the harness: the CSP each page is served under ──────────────────────────

// The served dir copied, with `edit` made to `file` in the copy.
async function servedCopy(t, file, edit) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "dockade-served-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await cp(uiDir, dir, { recursive: true });
  const target = path.join(dir, file);
  const before = await readFile(target, "utf8");
  const after = edit(before);
  assert.notEqual(after, before);
  await (after === null ? rm(target) : writeFile(target, after));
  return dir;
}

// The first is refused in a console line, the second in an error nothing catches; `kind`
// is how the log ui-diff writes its transcript from names each.
for (const [what, kind, file, edit] of [
  ["an inline script", "console.error", "index.html",
   html => html.replace("</body>", "<script>window.planted = true;</script></body>")],
  ["a string run as code", "pageerror", "app.js",
   js => js + '\nqueueMicrotask(() => { new Function("window.planted = true")(); });\n'],
]) {
  test(`${what} in the page is refused by the CSP, and closing the page fails with the `
       + "browser's message", TIMEOUT, async t => {
    backend.reset();
    const dir = await servedCopy(t, file, edit);
    const { page, helpers, queue, take, close } = await openPage(browser, dir, backend);
    // Not `close` again, which throws: a queue left running would hang a failed run.
    t.after(() => queue.stop());
    await helpers.load();
    await helpers.settle();
    assert.equal(await page.evaluate(() => window.planted), undefined);
    const logged = take().log.filter(line => line.includes("Content Security Policy"));
    assert.deepEqual(logged.map(line => line.split(": ")[0]), [kind]);
    await assert.rejects(close(), /Content Security Policy.*script-src 'self'/);
    assert.ok(page.isClosed());
  });
}

// A policy is read or the page does not open: none of these is served with no policy, or
// with part of one, or with one its server does not send.
for (const [what, edit] of [
  ["no guards.py", () => null],
  ["a CSP that is not a literal", () => "CSP = build_policy()\n"],
  ["a literal with more added to it", () => 'CSP = ("default-src *; ") + REST\n'],
  ["a literal with an escape in it", () => 'CSP = ("default-src \\x2a")\n'],
  ["a literal under another name", () => 'OLD_CSP = ("default-src *")\n'],
  ["a literal a later line adds to", source => source + '\nCSP += "; img-src *"\n'],
  ["a second literal", source => source + '\nCSP = ("default-src *")\n'],
]) {
  test(`${what} beside the page: it does not open, and the error names the file`, TIMEOUT,
       async t => {
    const dir = await servedCopy(t, "guards.py", edit);
    const opening = openPage(browser, dir, backend);
    t.after(async () => (await opening.catch(() => null))?.queue.stop());
    await assert.rejects(opening, e => e.message.includes(path.join(dir, "guards.py")));
  });
}

test("a name that only starts as the policy's does leaves it readable", async t => {
  const dir = await servedCopy(t, "guards.py", source => source + "\nCSP_NOTE = 1\n");
  assert.equal(await servedPolicy(dir), await servedPolicy(uiDir));
});
