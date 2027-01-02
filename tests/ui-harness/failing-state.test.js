// SPDX-License-Identifier: Apache-2.0
// The approval page's "don't hide a failing state" machinery, against values written
// down in advance: the approvals stream dropping, erring and going silent and the page
// reconnecting, the traffic-light favicon and the conn text that follow it, the title
// and tab badges (control-plane-ui/DESIGN.md, "Tabbed views + traffic-light favicon"
// and "Reconnect"), the saturation banner (control-plane/DESIGN.md, "Dismissal is
// server-side, and it is a high-water mark"), and what each list says when its read
// fails before or after one succeeded, stale vs failed (control-plane-ui/DESIGN.md,
// "Empty vs. stale, on both polled lists"), what stays on screen when an older read
// answers after a newer one (the same section), the decisions' outage line and rows, for a
// proxy failing closed (DESIGN.md, "Telling an outage denial from a policy denial"), what
// the decisions show when a changed filter, mode or page fails to load or an older poll
// answers meanwhile (the "Empty vs. stale" section again),
// and the desktop notification: when an arrival raises one, when its hold's leaving
// closes it, the button that asks for it, and the notice the stream raises once it has
// been down past a dwell, closed when it is heard again. Every expected value is worked
// out by hand from that spec, stream.js's comments on lampState, backoffDelay and
// STREAM_SILENT_MS, saturation.js's saturationState, ackCount, renderSaturation and
// Dismiss handler, status.js's sentences, audit.js's outageSummary, renderGrouped,
// renderEvents and renderOutage, holds.js's approvalNotices, shouldNotify,
// notifyButton, notifyArrivals and closeNotice, stream.js's streamDownNoticeDue and
// STREAM_DOWN_DWELL_MS, and backend.js's fixture; none is copied from a run.
//
//   node failing-state.test.js <served dir>
//
// `make ui-test` assembles the served dir as ui-diff does and runs this. Each test opens
// a fresh browser context on a reset backend, so no test's clock or stream reaches
// another.
//
// The clock is paused at NOW from before the page loads (page.js), so the page's
// one-second intervals, the fake stream's heartbeat first and the watchdog after it,
// tick on NOW plus whole seconds, and every time below is counted from the load. The
// last four tests are of the harness itself: that the pause outlives a reload, which
// reads a reload leaves unanswered, and that the queue's bound counts from the last
// answer and fails a request it cannot place. The first is here because it takes the
// heartbeats.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import * as backend from "./backend.js";
import { BROWSER, ORIGIN, heartbeats, launch, openPage, servedPolicy } from "./page.js";

const uiDir = process.argv[2];
if (!uiDir) {
  console.error("usage: node failing-state.test.js <served dir>");
  process.exit(2);
}
// `make ui-test` SKIPs before it gets here; run by hand, this says why rather than
// failing every test at launch.
if (!existsSync(BROWSER)) {
  console.error(`no browser at ${BROWSER}; point UI_HARNESS_BROWSER at one`);
  process.exit(2);
}

// Long enough for a page load and a hundred and fifty seconds of fake time, the most a
// stream-down notice case runs; short enough that a wedged page fails the run rather
// than hanging it.
const TIMEOUT = { timeout: 120000 };

let browser;
before(async () => { browser = await launch(); });
after(async () => { await browser?.close(); });

// The lamp lit in a favicon: the colour of each circle at full opacity, by name. The
// colours are the three stream.js draws (LAMPS) and index.html carries; anything else lit
// reads as its own markup, so it fails the comparison rather than passing as a name.
const LAMP_COLOURS = { "#d1242f": "red", "#d29922": "amber", "#2ea043": "green" };
const SVG_URI = "data:image/svg+xml,";
function litLamps(href) {
  assert.ok(href.startsWith(SVG_URI), `the favicon is not an inline SVG: ${href}`);
  const svg = decodeURIComponent(href.slice(SVG_URI.length));
  return [...svg.matchAll(/<circle\b[^>]*>/g)].map(m => m[0])
    .filter(circle => / fill-opacity="1"/.test(circle))
    .map(circle => LAMP_COLOURS[circle.match(/ fill="([^"]*)"/)?.[1]] ?? circle);
}

// The approval page loaded on a reset backend with the fake stream's heartbeats, at
// `hash`. `silent` silences the stream from its first instant: in an init script after
// the heartbeats', since the beat the fake sends on opening lands during the load.
// `notify` installs the faked Notification below with its settings, before the load.
// `beforeLoad` sets the backend up for the load's own reads. Every rules read is
// recorded in `rulesReads` with the status it was answered, every saturation
// acknowledgement's body in `acks`, and `answers(request)` the statuses every request,
// "<method> <path>", was answered with. A request in `failingReads` is answered 503 for
// as long as it is listed; a list's write shares its read's path, so the method is part
// of what is listed.
// `boundMs` is the queue's bound (page.js), its default unless given.
// `overtaking` gives the next reads of its `request` its answers, and unless `held` is
// already set makes the first of them answer last (`overtake`, below).
const failingReads = new Set();
let overtaking = null;
const UNAVAILABLE = { status: 503, json: { detail: "upstream unavailable" } };
async function approvalPage(t, { silent = false, hash = "", notify = null,
                                 beforeLoad = () => {}, boundMs } = {}) {
  backend.reset();
  failingReads.clear();
  overtaking = null;
  beforeLoad();
  const rulesReads = [];
  const acks = [];
  const requests = [];
  const run = await openPage(browser, uiDir, {
    respond: (method, p, body, query) => {
      const request = `${method} ${p}`;
      const answer = failingReads.has(request) ? UNAVAILABLE
        : (overtaking?.request === request && overtaking.answers.shift())
          || backend.respond(method, p, body, query);
      requests.push([request, answer?.status]);
      if (method === "GET" && p === "/api/egress/rules") rulesReads.push(answer?.status);
      if (method === "POST" && p === "/api/saturation/ack") acks.push(body);
      return answer;
    },
    answeredLast: (method, p) => {
      if (overtaking?.request === `${method} ${p}` && !overtaking.held) {
        return overtaking.held = true;
      }
      return backend.answeredLast(method, p);
    },
  }, { hash, boundMs });
  t.after(() => run.close());
  const { page, helpers } = run;
  await page.addInitScript(heartbeats);
  if (silent) await page.addInitScript(() => window.__harnessSilence(true));
  if (notify) await page.addInitScript(fakeNotification, notify);
  await helpers.load();
  await helpers.settle();

  const lamp = async () => litLamps(await page.locator("#favicon").getAttribute("href"));
  const conn = () => page.locator("#conn").evaluate(el => [el.textContent, el.className]);
  const streams = () => page.evaluate(() => window.__harnessStreams());
  const silence = on => page.evaluate(s => window.__harnessSilence(s), on);
  // Time moves, and then what the page asked for in it is answered.
  const tick = async ms => { await helpers.clock(ms); await helpers.settle(); };
  // Each stream helper runs inside the page and then waits for the page to be quiet,
  // so a read the handler sent (onopen's config read) is answered first.
  const act = async f => { await f(); await helpers.settle(); };
  // A tab clicked, which goes through the hash; the view it shows is checked shown
  // before a test reads what showing it did.
  const show = async view => {
    await page.click(`#tab-${view}`);
    await helpers.settle();
    assert.equal(await page.locator(`#view-${view}`).isHidden(), false);
  };
  const answers = request => requests.filter(([r]) => r === request).map(([, s]) => s);
  // Two overlapping reads of `request`, the older answered last, or first when
  // `olderFirst`: `askOlder` asks it, then `askNewer` whatever leads to the newer, which
  // is answered `newer` and the older `older`. The older is held before the newer is
  // asked, whatever the network does, and nothing is answered until both have run. Gives
  // the reads' places in the order asked, in the order answered, so a test can assert
  // which order happened.
  const overtake = async (request, { askOlder, askNewer, newer, older,
                                     olderFirst = false }) => {
    const [method, p] = request.split(" ");
    const isRead = r => r.method() === method && new URL(r.url()).pathname === p;
    const asked = [];
    const answered = [];
    const onRequest = r => { if (isRead(r)) asked.push(r); };
    const onResponse = r => {
      if (isRead(r.request())) answered.push(asked.indexOf(r.request()));
    };
    page.on("request", onRequest);
    page.on("response", onResponse);
    overtaking = { request, answers: olderFirst ? [older, newer] : [newer, older],
                   held: olderFirst };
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
    return answered;
  };
  return { page, helpers, lamp, conn, streams, silence, tick, act, show, rulesReads,
           acks, answers, overtake };
}

const LIVE = ["live", "up"];
const CONNECTING = ["connecting…", "down"];

// ── the favicon before the page's script ────────────────────────────────────

// Amber, not green, until the stream is known to be up (index.html's comment on the
// link): a context of its own with scripts off, so nothing of app.js runs.
test("the favicon the page carries before any script runs is amber", TIMEOUT,
     async t => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  t.after(() => context.close());
  const page = await context.newPage();
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== ORIGIN || url.pathname !== "/") return route.abort();
    return route.fulfill({ contentType: "text/html",
                           headers: { "content-security-policy": await servedPolicy(uiDir) },
                           body: await readFile(path.join(uiDir, "index.html")) });
  });
  await page.goto(ORIGIN + "/");
  assert.deepEqual(litLamps(await page.locator("#favicon").getAttribute("href")),
                   ["amber"]);
});

// ── the lamp and the conn text ──────────────────────────────────────────────

// Red is the stream not delivering, which an open stream that has said nothing is not
// yet; green is delivering with nothing waiting; amber is delivering with holds waiting.
test("silent after load the lamp is red, then green on the first heartbeat, amber with "
     + "holds pending and green with the queue emptied", TIMEOUT, async t => {
  const { helpers, lamp, conn, silence, tick, act } = await approvalPage(t, { silent: true });
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), CONNECTING);

  await silence(false);
  await tick(1000);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);

  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await lamp(), ["amber"]);
  assert.deepEqual(await conn(), LIVE);

  await act(() => helpers.push([]));
  assert.deepEqual(await lamp(), ["green"]);
});

// ── the stream dropping, erring and going silent ────────────────────────────

// CLOSED, as a 502 from the relay leaves the stream: the browser will not retry it, so
// the page does, after backoffDelay(0) = 1 s. The new stream reads "connecting…" until
// it is heard from, and once it has been, the backoff starts again from 1 s.
test("a dropped stream is red and retried after 1 s; once the new one speaks it is "
     + "green, and the next drop waits 1 s again", TIMEOUT, async t => {
  const { helpers, lamp, conn, streams, silence, tick, act } = await approvalPage(t);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);
  assert.equal(await streams(), 1);

  await act(helpers.drop);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), ["stream closed — retrying in 1s", "down"]);

  // Silenced, so the new stream's opening beat does not hide its "connecting…".
  await silence(true);
  await tick(900);
  assert.equal(await streams(), 1);
  assert.deepEqual(await conn(), ["stream closed — retrying in 1s", "down"]);
  await tick(100);
  assert.equal(await streams(), 2);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), CONNECTING);

  await silence(false);
  await tick(1000);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);

  await act(helpers.drop);
  assert.deepEqual(await conn(), ["stream closed — retrying in 1s", "down"]);
});

test("two drops with nothing heard between wait 1 s and then 2 s", TIMEOUT, async t => {
  const { helpers, conn, streams, silence, tick, act } = await approvalPage(t);
  await silence(true);
  await act(helpers.drop);
  assert.deepEqual(await conn(), ["stream closed — retrying in 1s", "down"]);
  await tick(1000);
  assert.equal(await streams(), 2);
  assert.deepEqual(await conn(), CONNECTING);

  await act(helpers.drop);
  assert.deepEqual(await conn(), ["stream closed — retrying in 2s", "down"]);
  await tick(1900);
  assert.equal(await streams(), 2);
  await tick(100);
  assert.equal(await streams(), 3);
});

// A new stream's silence is counted from when it was made, not from the old stream's
// last event: made at 1 s, after backoffDelay(0), and never heard from, it is retired
// by the tick at 16 s, not the one at 15 s, and waits backoffDelay(1) = 2 s.
test("a reconnected stream that says nothing is timed from its own start", TIMEOUT,
     async t => {
  const { helpers, conn, streams, silence, tick, act } = await approvalPage(t);
  await silence(true);
  await act(helpers.drop);
  await tick(1000);
  assert.equal(await streams(), 2);

  await tick(14500);
  assert.deepEqual(await conn(), CONNECTING);
  await tick(1000);
  assert.deepEqual(await conn(), ["stream silent — retrying in 2s", "down"]);
});

// CONNECTING, as a network error leaves it: the browser retries by itself, so the page
// makes no stream of its own and says so; the same stream reopening reads
// "connecting…" until its next heartbeat.
test("a transient error is red and \"reconnecting…\" with no new stream; the same stream "
     + "reopened is green on its heartbeat", TIMEOUT, async t => {
  const { helpers, lamp, conn, streams, tick, act } = await approvalPage(t);
  await act(helpers.fault);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), ["reconnecting…", "down"]);
  await tick(2000);
  assert.equal(await streams(), 1);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), ["reconnecting…", "down"]);

  await act(helpers.reopen);
  assert.equal(await streams(), 1);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), CONNECTING);
  await tick(1000);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);
});

// The last event is the stream's opening beat, at 0 on a watchdog tick, and
// STREAM_SILENT_MS is 15 s: green at 14.5 s, retired by the tick at 15 s, so red and
// waiting out backoffDelay(0) at 15.5 s; the retry at 16 s opens a new stream, whose
// opening beat, heard, turns it green.
test("a silent stream stays green until 15 s past its last event, is red and retried "
     + "after it, and a heartbeat on the new stream turns it green", TIMEOUT, async t => {
  const { lamp, conn, streams, silence, tick } = await approvalPage(t);
  await silence(true);
  await tick(14500);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);

  await tick(1000);
  assert.equal(await streams(), 1);
  assert.deepEqual(await lamp(), ["red"]);
  assert.deepEqual(await conn(), ["stream silent — retrying in 1s", "down"]);

  await silence(false);
  await tick(1000);
  assert.equal(await streams(), 2);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);
});

// Red is "SSE down or silent past the watchdog" (DESIGN), being blind to holds, which a
// failed rules read does not make the page: the lamp stays as the stream says. Today's
// page has no line that could move it here; this holds the rule against one added.
test("a failed rules poll leaves the lamp green while the stream is live", TIMEOUT,
     async t => {
  const { lamp, conn, tick, rulesReads } = await approvalPage(t);
  backend.failRules();
  const before = rulesReads.length;
  await tick(4000);
  assert.deepEqual(rulesReads.slice(before), [503]);
  assert.deepEqual(await lamp(), ["green"]);
  assert.deepEqual(await conn(), LIVE);
});

// ── the title and the tab badges ────────────────────────────────────────────

const TITLE = "dockade control plane";

test("the title and the Approvals badge count the holds pending, hot only above 0",
     TIMEOUT, async t => {
  const { page, helpers, act } = await approvalPage(t);
  const badge = () => page.locator("#badge-approvals").evaluate(
    el => [el.textContent, el.classList.contains("hot")]);
  assert.equal(await page.title(), TITLE);
  assert.deepEqual(await badge(), ["0", false]);

  await act(() => helpers.push(backend.HOLDS));
  assert.equal(await page.title(), `(2) ${TITLE}`);
  assert.deepEqual(await badge(), ["2", true]);

  await act(() => helpers.push([backend.HOLDS[1]]));
  assert.equal(await page.title(), `(1) ${TITLE}`);
  assert.deepEqual(await badge(), ["1", true]);

  await act(() => helpers.push([]));
  assert.equal(await page.title(), TITLE);
  assert.deepEqual(await badge(), ["0", false]);
});

const policyBadge = page => page.locator("#badge-policy").evaluate(
  el => [el.textContent, el.classList.contains("unseen")]);

// A failed read leaves the badge as it was (refreshRules returns before it), so a page
// whose rules have never loaded still shows index.html's "–".
test("the Policy badge reads – until the rules first load, then their count", TIMEOUT,
     async t => {
  const { page, tick, rulesReads } = await approvalPage(t, {
    beforeLoad: backend.failRules,
  });
  assert.deepEqual(rulesReads, [503]);
  assert.deepEqual(await policyBadge(page), ["–", false]);

  backend.reset();
  await tick(4000);
  assert.deepEqual(rulesReads, [503, 200]);
  assert.deepEqual(await policyBadge(page), ["2", false]);
});

// backend.js's two rules, and a third written elsewhere.
const ADDED = [...backend.RULES,
  { id: 3, action: "allow", pattern: "files.pythonhosted.org", scope: "exact host",
    client_class: "agent", source: "operator", created_at: backend.NOW_MS / 1000 }];
// The same two, the block on evil.example flipped to an allow: the count unchanged.
const FLIPPED = backend.RULES.map(r => (r.id === 2 ? { ...r, action: "allow" } : r));
// The same two, the block on evil.example moved to the fixture's other client class:
// count, pattern and action unchanged.
const RECLASSED = backend.RULES.map(r => (r.id === 2 ? { ...r, client_class: "mcp" } : r));

test("a rule added while Approvals shows marks Policy unseen, and opening Policy clears "
     + "the mark", TIMEOUT, async t => {
  const { page, tick, show } = await approvalPage(t);
  assert.deepEqual(await policyBadge(page), ["2", false]);
  backend.setRules(ADDED);
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["3", true]);

  // Read before the next poll, which would redraw the badge on its own.
  await show("policy");
  assert.deepEqual(await policyBadge(page), ["3", false]);

  // Seen, so leaving Policy and a poll with nothing changed bring no mark back.
  await show("approvals");
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["3", false]);
});

test("an action flipped at the same count marks Policy unseen", TIMEOUT, async t => {
  const { page, tick } = await approvalPage(t);
  backend.setRules(FLIPPED);
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["2", true]);
});

test("a rule moved to another client class at the same count marks Policy unseen",
     TIMEOUT, async t => {
  const { page, tick } = await approvalPage(t);
  backend.setRules(RECLASSED);
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["2", true]);
});

// A change the operator watched happen is not unseen: no mark while Policy shows, and
// none once they leave it and a poll has redrawn the badge.
test("a change while Policy shows sets no mark, after leaving it either", TIMEOUT,
     async t => {
  const { page, tick, show } = await approvalPage(t, { hash: "#policy" });
  assert.deepEqual(await policyBadge(page), ["2", false]);
  backend.setRules(FLIPPED);
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["2", false]);

  await show("approvals");
  await tick(4000);
  assert.deepEqual(await policyBadge(page), ["2", false]);
});

// ── the saturation banner ───────────────────────────────────────────────────

// The banner as a user sees it: null when it does not show, else its class, its two
// lines and whether Dismiss shows. Times in the detail are the context's Asia/Kolkata,
// NOW's 10:00:00 UTC reading 15:30:00.
async function banner(page) {
  if (!await page.locator("#saturation").isVisible()) return null;
  return {
    level: await page.locator("#saturation").getAttribute("class"),
    text: await page.locator("#sat-text").textContent(),
    detail: await page.locator("#sat-detail").textContent(),
    dismiss: await page.locator("#sat-dismiss").isVisible(),
  };
}
// A push of no holds carrying `saturation`.
const pushSaturation = (page, saturation) => page.evaluate(
  s => window.__harnessPush({ holds: [], saturation: s }), saturation);
// Dismiss clicked, and the banner read in the same turn, before any answer to the POST
// can arrive: true if it still shows.
const dismiss = page => page.evaluate(() => {
  document.getElementById("sat-dismiss").click();
  return document.getElementById("saturation").checkVisibility();
});

const NOW_S = backend.NOW_MS / 1000;
const DENIED = " denied unheard — over the hold cap, so no approval card was raised";
// backend.SATURATION as saturationState and renderSaturation read it: three unread,
// the last 55 s before NOW, counted since an hour before NOW.
const DETAIL = "last: registry.example.org — hit the per-client card cap for 172.28.0.5";
const THREE = { level: "saturation recent", text: `3 requests${DENIED}`,
                detail: `${DETAIL} at 15:29:05 · counted since 14:30:00`, dismiss: true };

test("the saturation banner is hidden before any push", TIMEOUT, async t => {
  const { page } = await approvalPage(t);
  assert.equal(await banner(page), null);
});

test("three unacknowledged rejections 55 s old read as recent, with the host, the cap, "
     + "the time and the count's start, and Dismiss", TIMEOUT, async t => {
  const { page, act } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.deepEqual(await banner(page), THREE);
});

test("a shown rejection banner hides on a push that carries no saturation", TIMEOUT,
     async t => {
  const { page, helpers, act } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.deepEqual(await banner(page), THREE);
  await act(() => helpers.push([]));
  assert.equal(await banner(page), null);
});

// The record pushed once, at load: 59 s old on the tick at 4 s, and 60 s or more, so
// past, from the tick at 5 s. Nothing but the clock moves it.
test("the rejection banner turns from recent to past by the clock alone, at 60 s",
     TIMEOUT, async t => {
  const { page, act, tick } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.SATURATION));
  await tick(4000);
  assert.deepEqual(await banner(page), THREE);
  await tick(2000);
  assert.deepEqual(await banner(page), { ...THREE, level: "saturation past" });
});

// 12 of 16 requests held is the 75% that warns, and 3 of 8 cards is under it, so the
// requests are the gauge shown; the cards are fewer than the requests, so named.
test("a load near the cap reads requests held on cards with no Dismiss, and hides once "
     + "the holds drain", TIMEOUT, async t => {
  const { page, act } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.LOAD));
  assert.deepEqual(await banner(page), {
    level: "saturation load", text: "12/16 requests held on 3 cards",
    detail: "near the cap — further requests would be denied without raising a card",
    dismiss: false });
  await act(() => pushSaturation(page, { ...backend.LOAD, in_flight: 2, cards: 1 }));
  assert.equal(await banner(page), null);
});

test("Dismiss hides the banner at the click and posts the rejection total once",
     TIMEOUT, async t => {
  const { page, helpers, act, tick, acks } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.equal(await dismiss(page), false);
  await helpers.settle();
  assert.deepEqual(acks, [{ count: 3 }]);
  assert.equal(await banner(page), null);
  await tick(1000);
  assert.equal(await banner(page), null);
});

// The acknowledgement is a high-water mark of the total (control-plane/DESIGN.md,
// "Dismissal is server-side, and it is a high-water mark"), so a click on 2 unread of 3
// posts 3.
test("with 1 of 3 acknowledged the banner reads 2, and Dismiss posts 3", TIMEOUT,
     async t => {
  const { page, helpers, act, acks } = await approvalPage(t);
  await act(() => pushSaturation(page, { ...backend.SATURATION, acknowledged: 1 }));
  assert.deepEqual(await banner(page), { ...THREE, text: `2 requests${DENIED}` });
  assert.equal(await dismiss(page), false);
  await helpers.settle();
  assert.deepEqual(acks, [{ count: 3 }]);
  assert.equal(await banner(page), null);
});

test("a backend that records 1 for a click on 3 brings the banner back reading 2",
     TIMEOUT, async t => {
  const { page, helpers, act, acks } = await approvalPage(t);
  backend.overrideAck({ status: 200, json: { ok: true, acknowledged: 1, rejections: 3 } });
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.equal(await dismiss(page), false);
  await helpers.settle();
  assert.deepEqual(acks, [{ count: 3 }]);
  assert.deepEqual(await banner(page), { ...THREE, text: `2 requests${DENIED}` });
});

// The 503 carries an `acknowledged` of 3, so a page that read the body of a failed
// answer would keep the banner hidden: it is the status that must bring it back.
test("a failed acknowledgement brings the banner back as it was", TIMEOUT, async t => {
  const { page, helpers, act, acks } = await approvalPage(t);
  backend.overrideAck({ status: 503, json: { detail: "upstream unavailable",
                                             acknowledged: 3 } });
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.equal(await dismiss(page), false);
  await helpers.settle();
  assert.deepEqual(acks, [{ count: 3 }]);
  assert.deepEqual(await banner(page), THREE);
});

// A fourth rejection, at NOW, pushed before the stream carries the dismissal: the
// click's own acknowledgement of 3 is what leaves 1 unread.
const FOURTH = { ...backend.SATURATION, rejections: 4, last_ts: NOW_S };
const ONE = { level: "saturation recent", text: `1 request${DENIED}`, dismiss: true };

test("a new rejection after a dismissal shows again, reading 1", TIMEOUT, async t => {
  const { page, helpers, act } = await approvalPage(t);
  await act(() => pushSaturation(page, backend.SATURATION));
  assert.equal(await dismiss(page), false);
  await helpers.settle();
  assert.equal(await banner(page), null);
  await act(() => pushSaturation(page, FOURTH));
  assert.deepEqual(await banner(page), {
    ...ONE, detail: `${DETAIL} at 15:30:00 · counted since 14:30:00` });
});

// As after a reload: a page that never clicked, given the backend's acknowledgement of
// 3 and the count's start moved to the dismissal, 30 s before NOW.
test("a fresh page given 4 rejections with 3 acknowledged reads 1", TIMEOUT, async t => {
  const { page, act, acks } = await approvalPage(t);
  await act(() => pushSaturation(page, { ...FOURTH, acknowledged: 3, since: NOW_S - 30 }));
  assert.deepEqual(await banner(page), {
    ...ONE, detail: `${DETAIL} at 15:30:00 · counted since 15:29:30` });
  assert.deepEqual(acks, []);
});

// ── stale vs failed views ───────────────────────────────────────────────────

// What a list says about itself (control-plane-ui/DESIGN.md, "Empty vs. stale, on both
// polled lists"): a read that fails with none before it succeeding reads cold, with no
// rows; one that fails after a success reads stale and keeps the rows it had; the next
// good read clears the warning. The sentences are control-plane-ui/status.js's, each
// list's its own, so a list that calls another's status function fails on the text.
// The rows are backend.js's fixture as each list draws it.
const DECISIONS = {
  name: "decisions", read: "GET /api/audit", view: "audit", status: "audit-empty",
  body: "audit",
  // AUDIT's four rows, one each in the grouped view the page opens on.
  rows: 4,
  stale: "Could not refresh — these are the last events loaded successfully and may "
       + "be out of date.",
  cold: "Could not load recent events — the control plane may be unreachable.",
};
const POLICY = {
  name: "policy", read: "GET /api/egress/rules", view: "policy", status: "rules-empty",
  body: "rules",
  // RULES' two.
  rows: 2,
  stale: "Could not refresh — this is the last policy loaded successfully and may no "
       + "longer be what is in force.",
  cold: "Could not load the standing policy — the control plane may be unreachable.",
};
const LIVE_LEASES = {
  name: "live leases", read: "GET /api/egress/leases", view: "approvals",
  status: "leases-empty", body: "leases",
  // LEASES' three: the two under cdn.example are LEASE_GROUP_MIN, so drawn as the
  // group's summary row and its two members, and files.pythonhosted.org alone.
  rows: 4,
  stale: "Could not refresh — these are the last live leases loaded successfully, and "
       + "one may have lapsed or been revoked since.",
  cold: "Could not load the live leases — the control plane may be unreachable.",
};
const REPO_RULES_LIST = {
  name: "repo rules", read: "GET /api/git/rules", view: "policy",
  status: "repo-rules-empty", body: "repo-rules",
  rows: 2,
  seed: () => backend.setRepoRules(backend.REPO_RULES),
  stale: "Could not refresh — these are the last repo rules loaded successfully and "
       + "may no longer be what is in force.",
  cold: "Could not load the repo rules — the control plane may be unreachable.",
};
const PUSH_RULES_LIST = {
  name: "push rules", read: "GET /api/git/push-rules", view: "policy",
  status: "push-rules-empty", body: "push-rules",
  rows: 2,
  seed: () => backend.setPushRules(backend.PUSH_RULES),
  stale: "Could not refresh — these are the last push rules loaded successfully and "
       + "may no longer be what is in force.",
  cold: "Could not load the push rules — the control plane may be unreachable.",
};
const REPO_LEASES_LIST = {
  name: "live repo leases", read: "GET /api/git/leases", view: "approvals",
  status: "repo-leases-empty", body: "repo-leases",
  rows: 1,
  seed: () => backend.setRepoLeases(backend.REPO_LEASES),
  stale: "Could not refresh — these are the last live repo leases loaded "
       + "successfully, and one may have lapsed or been revoked since.",
  cold: "Could not load the live repo leases — the control plane may be unreachable.",
};
const TOOL_RULES = {
  name: "tool rules", read: "GET /api/mcp/rules", view: "tools",
  status: "toolrules-empty", body: "toolrules",
  // TOOL_RULES' two.
  rows: 2,
  stale: "Could not refresh — this is the last tool policy loaded successfully and may "
       + "no longer be what the gateway is enforcing.",
  cold: "Could not load the tool policy — the control plane may be unreachable.",
};
const PINS = {
  name: "pins", read: "GET /api/mcp/pins", view: "tools", status: "toolpins-empty",
  body: "toolpins",
  // PINS' two.
  rows: 2,
  stale: "Could not refresh — these are the last pins loaded successfully, and a pin "
       + "revoked or added since may be missing.",
  cold: "Could not load the pins — the control plane may be unreachable.",
};

// A list as a user sees it, its view open: its status line, null while hidden, else
// its text and whether it carries the warning; and the rows its table holds.
async function listState(page, list) {
  const status = page.locator(`#${list.status}`);
  return {
    status: await status.isVisible()
      ? { text: await status.textContent(),
          warn: await status.evaluate(el => el.classList.contains("warn")) }
      : null,
    rows: await page.locator(`#${list.body} > tr`).count(),
  };
}

// The lists start() polls every 4 s while the tab shows, whichever view is up.
for (const list of [DECISIONS, POLICY, LIVE_LEASES, REPO_RULES_LIST, PUSH_RULES_LIST,
                    REPO_LEASES_LIST]) {
  test(`the ${list.name} list whose first read fails reads as not loaded, with no rows, `
       + "until a poll succeeds", TIMEOUT, async t => {
    const { page, tick, show, answers } = await approvalPage(t, {
      beforeLoad: () => {
        if (list.seed) list.seed();
        failingReads.add(list.read);
      },
    });
    await show(list.view);
    assert.deepEqual(answers(list.read), [503]);
    assert.deepEqual(await listState(page, list),
                     { status: { text: list.cold, warn: true }, rows: 0 });

    failingReads.delete(list.read);
    await tick(4000);
    assert.deepEqual(answers(list.read), [503, 200]);
    assert.deepEqual(await listState(page, list), { status: null, rows: list.rows });
  });

  test(`the ${list.name} list whose poll fails after a success reads stale and keeps `
       + "its rows, until a poll succeeds", TIMEOUT, async t => {
    const { page, tick, show, answers } = await approvalPage(t, {
      beforeLoad: () => { if (list.seed) list.seed(); },
    });
    await show(list.view);
    assert.deepEqual(await listState(page, list), { status: null, rows: list.rows });

    failingReads.add(list.read);
    await tick(4000);
    assert.deepEqual(answers(list.read), [200, 503]);
    assert.deepEqual(await listState(page, list),
                     { status: { text: list.stale, warn: true }, rows: list.rows });

    failingReads.delete(list.read);
    await tick(4000);
    assert.deepEqual(answers(list.read), [200, 503, 200]);
    assert.deepEqual(await listState(page, list), { status: null, rows: list.rows });
  });
}

// The tool rules are read on load and after the page's own writes, of which a revoke
// asks no confirm (mcp.js's click handler); the fake answers it ok and changes nothing.
const revokeToolRule = page => page.locator("#toolrules button.revoke").first().click();
// The labels over the tool picker's groups.
const toolGroups = page => page.locator("#toolrule-tool optgroup")
  .evaluateAll(els => els.map(el => el.label));

test("the tool rules whose first read fails read as not loaded, with no rows", TIMEOUT,
     async t => {
  const { page, show, answers } = await approvalPage(t, {
    beforeLoad: () => failingReads.add(TOOL_RULES.read),
  });
  await show("tools");
  assert.deepEqual(answers(TOOL_RULES.read), [503]);
  assert.deepEqual(await listState(page, TOOL_RULES),
                   { status: { text: TOOL_RULES.cold, warn: true }, rows: 0 });
  // Nor does the form claim what the rules would have said: "denied", or "none".
  const text = id => page.locator(`#${id}`).textContent();
  assert.equal(await text("toolrulecount"), "");
  assert.equal(await text("toolrule-note"),
               "The tool rules have not loaded, so which of the tools mcp-github exposes "
               + "have a rule is unknown. The gateway says: ok");
  assert.match(await text("toolrule-preview"),
               /^The tool rules have not loaded, so whether get_me on mcp-github already /);
  assert.deepEqual(await toolGroups(page), ["rules not loaded"]);
});

test("the tool rules whose re-read after a revoke fails read stale and keep their rows, "
     + "until the next re-read succeeds", TIMEOUT, async t => {
  const { page, show, act, answers } = await approvalPage(t);
  await show("tools");
  assert.deepEqual(await listState(page, TOOL_RULES),
                   { status: null, rows: TOOL_RULES.rows });
  assert.deepEqual(await toolGroups(page), ["no rule yet — denied", "already ruled"]);

  failingReads.add(TOOL_RULES.read);
  await act(() => revokeToolRule(page));
  assert.deepEqual(answers(TOOL_RULES.read), [200, 503]);
  assert.deepEqual(await listState(page, TOOL_RULES),
                   { status: { text: TOOL_RULES.stale, warn: true },
                     rows: TOOL_RULES.rows });

  failingReads.delete(TOOL_RULES.read);
  await act(() => revokeToolRule(page));
  assert.deepEqual(answers(TOOL_RULES.read), [200, 503, 200]);
  assert.deepEqual(await listState(page, TOOL_RULES),
                   { status: null, rows: TOOL_RULES.rows });
});

// The pins are read on load and again on every opening of Tools (showView).
test("the pins whose reads fail from the load on read as not loaded, with no rows, "
     + "until Tools is opened again with the read restored", TIMEOUT, async t => {
  const { page, show, answers } = await approvalPage(t, {
    beforeLoad: () => failingReads.add(PINS.read),
  });
  await show("tools");
  assert.deepEqual(answers(PINS.read), [503, 503]);
  assert.deepEqual(await listState(page, PINS),
                   { status: { text: PINS.cold, warn: true }, rows: 0 });

  failingReads.delete(PINS.read);
  await show("approvals");
  await show("tools");
  assert.deepEqual(answers(PINS.read), [503, 503, 200]);
  assert.deepEqual(await listState(page, PINS), { status: null, rows: PINS.rows });
});

test("the pins whose read on opening Tools fails read stale and keep their rows, until "
     + "Tools is opened again with the read restored", TIMEOUT, async t => {
  const { page, show, answers } = await approvalPage(t);
  assert.deepEqual(answers(PINS.read), [200]);

  failingReads.add(PINS.read);
  await show("tools");
  assert.deepEqual(answers(PINS.read), [200, 503]);
  assert.deepEqual(await listState(page, PINS),
                   { status: { text: PINS.stale, warn: true }, rows: PINS.rows });

  failingReads.delete(PINS.read);
  await show("approvals");
  await show("tools");
  assert.deepEqual(answers(PINS.read), [200, 503, 200]);
  assert.deepEqual(await listState(page, PINS), { status: null, rows: PINS.rows });
});

// ── an answer a later read overtook ────────────────────────────────────────

// Two reads of one table are out and the older answers last: it is dropped, a list or a
// failure, and the table keeps what the newer one said (control-plane-ui/DESIGN.md,
// "Empty vs. stale, on both polled lists"). `was` is the list the page loaded with and
// the older read answers; `now` is the newer's, one entry fewer, as after a revoke.
// The decisions' are below, with their filter and page: their reads change with those too.
const fixture = p => backend.respond("GET", p, null, new URLSearchParams()).json;
// `module` and `fn` are the page's own read. `rows` is how many `now` draws.
const OVERTAKEN = [
  { ...POLICY, module: "egress-rules.js", fn: "refreshRules",
    was: backend.RULES, now: backend.RULES.slice(1), rows: 1 },
  // Without files.pythonhosted.org, the cdn.example group: its summary and two members.
  { ...LIVE_LEASES, module: "leases.js", fn: "refreshLeases",
    was: fixture("/api/egress/leases"), now: fixture("/api/egress/leases").slice(1),
    rows: 3 },
  { ...REPO_RULES_LIST, module: "git.js", fn: "refreshRepoRules",
    was: backend.REPO_RULES, now: backend.REPO_RULES.slice(1), rows: 1 },
  { ...PUSH_RULES_LIST, module: "git.js", fn: "refreshPushRules",
    was: backend.PUSH_RULES, now: backend.PUSH_RULES.slice(1), rows: 1 },
  { ...REPO_LEASES_LIST, module: "git.js", fn: "refreshRepoLeases",
    was: [...backend.REPO_LEASES,
          { ...backend.REPO_LEASES[0], id: 2, repo: "github.com/acme/gadgets" }],
    now: backend.REPO_LEASES, rows: 1,
    seed() { backend.setRepoLeases(this.was); } },
  { name: "servers", read: "GET /api/mcp/servers", view: "tools",
    status: "servers-empty", body: "servers", module: "mcp.js", fn: "refreshServers",
    was: fixture("/api/mcp/servers"), now: fixture("/api/mcp/servers").slice(0, 1),
    rows: 1 },
  { ...TOOL_RULES, module: "mcp.js", fn: "refreshToolRules",
    was: fixture("/api/mcp/rules"), now: fixture("/api/mcp/rules").slice(1), rows: 1 },
  { ...PINS, module: "mcp.js", fn: "refreshToolPins",
    was: fixture("/api/mcp/pins"), now: fixture("/api/mcp/pins").slice(1), rows: 1 },
];
// The page's own instance of the module, asked and not waited for.
const askRead = (page, { module, fn }) => page.evaluate(
  async ([m, f]) => { (await import(`/${m}`))[f](); }, [module, fn]);
const OLDER_ANSWERS = [
  ["list", was => ({ status: 200, json: was })],
  ["failure", () => UNAVAILABLE],
];

for (const list of OVERTAKEN) {
  for (const [what, older] of OLDER_ANSWERS) {
    test(`an older ${what} that answers the ${list.name} last is dropped`, TIMEOUT,
         async t => {
      const { page, show, overtake, answers } = await approvalPage(t, {
        beforeLoad: () => { if (list.seed) list.seed(); },
      });
      await show(list.view);
      const before = answers(list.read).length;
      const ask = () => askRead(page, list);
      assert.deepEqual(await overtake(list.read, {
        askOlder: ask, askNewer: ask,
        newer: { status: 200, json: list.now }, older: older(list.was),
      }), [1, 0]);
      assert.deepEqual(answers(list.read).slice(before),
                       [200, older(list.was).status]);
      assert.deepEqual(await listState(page, list), { status: null, rows: list.rows });
    });
  }
}

// The inventory has no table of its own: it fills the tool picker, whose note says when
// it did not refresh, and the servers' credential column.
const INVENTORY = {
  read: "GET /api/mcp/inventory", module: "mcp.js", fn: "refreshInventory",
};
for (const [what, older] of OLDER_ANSWERS) {
  test(`an older ${what} that answers the inventory last is dropped`, TIMEOUT, async t => {
    const { page, show, overtake, answers } = await approvalPage(t);
    await show("tools");
    const was = fixture("/api/mcp/inventory");
    // list_commits gone, and a credential's expiry reported.
    const now = { "mcp-github": { ...was["mcp-github"],
                                  tools: ["get_me", "create_pull_request"],
                                  credential: { expires_at: NOW_S + 86400 } } };
    const state = async () => ({
      tools: await page.locator("#toolrule-tool option").evaluateAll(
        os => os.map(o => o.value).sort()),
      stale: (await page.locator("#toolrule-note").textContent())
        .includes("did not refresh"),
      credential: await page.locator('#servers td[data-cred-server="mcp-github"]')
        .getAttribute("class"),
    });
    assert.deepEqual(await state(), {
      tools: ["create_pull_request", "get_me", "list_commits"], stale: false,
      credential: "cred-unknown" });
    const before = answers(INVENTORY.read).length;
    const ask = () => askRead(page, INVENTORY);
    assert.deepEqual(await overtake(INVENTORY.read, {
      askOlder: ask, askNewer: ask,
      newer: { status: 200, json: now }, older: older(was),
    }), [1, 0]);
    assert.deepEqual(answers(INVENTORY.read).slice(before), [200, older(was).status]);
    assert.deepEqual(await state(), {
      tools: ["create_pull_request", "get_me"], stale: false,
      credential: "cred-valid" });
  });
}

// The newer answer is what the page already shows, so nothing changed; drawn, the older
// would count 2 and mark a change nobody made.
test("an older rules answer that comes last leaves the Policy badge's count and sets no "
     + "mark", TIMEOUT, async t => {
  const { page, overtake } = await approvalPage(t, {
    beforeLoad: () => backend.setRules(ADDED),
  });
  assert.deepEqual(await policyBadge(page), ["3", false]);
  const ask = () => askRead(page, OVERTAKEN[0]);
  assert.deepEqual(await overtake(POLICY.read, {
    askOlder: ask, askNewer: ask,
    newer: { status: 200, json: ADDED }, older: { status: 200, json: backend.RULES },
  }), [1, 0]);
  assert.deepEqual(await policyBadge(page), ["3", false]);
});

// The operator's own path: the 4 s poll is out when they revoke the block on
// evil.example, the revoke's re-read answers without it, and the poll last, with it.
test("a rule revoked while a poll is out does not come back when the poll answers last",
     TIMEOUT, async t => {
  const { page, helpers, show, overtake, answers } = await approvalPage(t);
  await show("policy");
  helpers.accept();
  const patterns = () => page.locator("#rules tr td:nth-child(2)").allTextContents();
  assert.deepEqual(await patterns(), [".pypi.org", "evil.example"]);
  assert.deepEqual(await overtake(POLICY.read, {
    askOlder: () => page.clock.runFor(4000),
    askNewer: () => page.locator('#rules button.revoke[data-rule="2"]').click(),
    newer: { status: 200, json: backend.RULES.slice(0, 1) },
    older: { status: 200, json: backend.RULES },
  }), [1, 0]);
  assert.deepEqual(answers("POST /api/egress/rules/2/revoke"), [200]);
  assert.deepEqual(await patterns(), [".pypi.org"]);
});

// ── the outage line and rows ────────────────────────────────────────────────

// A denial the proxy made because it could not reach the control plane, told apart
// from a policy denial (DESIGN.md, "Telling an outage denial from a policy denial"): its
// row carries the outage class (audit.js, renderGrouped and renderEvents) and the line
// above the table says how many requests to how many hosts were refused that way
// (outageSummary, through renderOutage). The rows are backend.js's fixture in the order
// it serves them; each view's are read from its own table body, since the hidden one
// keeps its rows. The sentences are written from outageSummary's spec.
const OUTAGE = "because the proxy could not reach the control plane. That is an "
             + "outage, not policy — governed egress fails closed, so ";

// The outage line as a user sees it, null while hidden, and the class of each row in
// `body`.
async function outageState(page, body) {
  const line = page.locator("#audit-outage");
  return {
    line: await line.isVisible()
      ? { text: await line.textContent(),
          warn: await line.evaluate(el => el.classList.contains("warn")) }
      : null,
    rows: await page.locator(`#${body} > tr`).evaluateAll(trs => trs.map(tr => tr.className)),
  };
}

// AUDIT's rows: the fail-closed denial on objects.example.net folded from 5, the allow
// on pypi.org, the operator's deny on evil.example and the tool ask whose fail_closed is
// false. The 5 is the row's n, not the one row.
test("the folded view marks only the fail-closed row and says its 5 requests to 1 host "
     + "were an outage", TIMEOUT, async t => {
  const { page, show } = await approvalPage(t);
  await show("audit");
  assert.deepEqual(await outageState(page, "audit"), {
    line: { text: `5 requests to 1 host below were denied ${OUTAGE}they were refused `
                + "without any rule being consulted.", warn: true },
    rows: ["outage", "", "", ""],
  });
});

// EVENTS' first page: the raw fail-closed denial on objects.example.net, the deny on
// plain.example and the allow on pypi.org. EVENTS_OLDER's one row, the deny on
// evil.example, is not fail-closed. The switch to the record waits a zero-delay timer
// (filtersChanged), so the clock moves past it.
test("the record view marks only the raw fail-closed event and says 1 request; the older "
     + "page, with none, hides the line, and the newer brings both back", TIMEOUT,
     async t => {
  const { page, tick, act, show } = await approvalPage(t);
  await show("audit");
  const first = {
    line: { text: `1 request to 1 host below was denied ${OUTAGE}it was refused `
                + "without any rule being consulted.", warn: true },
    rows: ["outage", "", ""],
  };
  await page.check("#audit-every");
  await tick(1);
  assert.deepEqual(await outageState(page, "audit-events"), first);

  await act(() => page.click("#audit-older"));
  assert.deepEqual(await outageState(page, "audit-events"), { line: null, rows: [""] });

  await act(() => page.click("#audit-newer"));
  assert.deepEqual(await outageState(page, "audit-events"), first);
});

// ── the decisions when the filter, the mode or the page changes ─────────────

// The decisions' table answers a question the operator can change, so its rows stay
// through a failed read only while they answer the one now asked
// (control-plane-ui/DESIGN.md, "Empty vs. stale, on both polled lists"). Each test reads
// the whole view: the status line, the two tables' targets, hidden or not, and which
// table shows, the outage and coverage lines, the pager and the heading's note. A table
// hidden by a change of mode keeps its rows until a failed read clears both.
const EVENTS_READ = "GET /api/audit/events";
const REFUSAL = "q: the search text is longer than allowed";

async function auditView(page) {
  const line = async id => {
    const el = page.locator(`#${id}`);
    return await el.isVisible() ? el.textContent() : null;
  };
  const targets = id => page.locator(`#${id} > tr > td:nth-child(3)`).allTextContents();
  const shown = [];
  for (const mode of ["grouped", "events"]) {
    if (await page.locator(`#audit-${mode}-table`).isVisible()) shown.push(mode);
  }
  return {
    status: await line("audit-empty"),
    shown,
    grouped: await targets("audit"),
    events: await targets("audit-events"),
    outage: await line("audit-outage"),
    coverage: await line("audit-coverage"),
    pager: await page.locator("#audit-pager").isVisible()
      ? [await page.locator("#audit-page").textContent(),
         ...await page.locator("#audit-newer:enabled, #audit-older:enabled")
           .evaluateAll(bs => bs.map(b => b.id))]
      : null,
    note: await line("audit-mode"),
  };
}

// AUDIT: 5 + 4 + 1 + 1 events folded into four rows, of 40.
const GROUPED = {
  status: null,
  shown: ["grouped"],
  grouped: ["objects.example.net 5x", "pypi.org 4x", "http · evil.example",
            "mcp-github__get_me"],
  events: [],
  outage: `5 requests to 1 host below were denied ${OUTAGE}they were refused `
        + "without any rule being consulted.",
  coverage: "Showing the 11 most recent of 40 recorded events.",
  pager: null,
  note: "· identical events folded",
};
// EVENTS, reached from the folded view; a page holds 100, so the second starts at 101.
const PAGE_1 = {
  status: null,
  shown: ["events"],
  grouped: GROUPED.grouped,
  events: ["objects.example.net", "http · plain.example", "pypi.org"],
  outage: `1 request to 1 host below was denied ${OUTAGE}it was refused `
        + "without any rule being consulted.",
  coverage: null,
  pager: ["Events 1–3 of 102", "audit-older"],
  note: "· every event, newest first",
};
const PAGE_2 = {
  ...PAGE_1, events: ["http · evil.example"], outage: null,
  pager: ["Events 101–101 of 102", "audit-newer"],
};
// The same record with a third page (`serveThirdPage`).
const OF_3 = [
  { ...PAGE_1, pager: ["Events 1–3 of 201", "audit-older"] },
  { ...PAGE_2, pager: ["Events 101–101 of 201", "audit-newer", "audit-older"] },
  { ...PAGE_2, events: ["first.example"], pager: ["Events 201–201 of 201", "audit-newer"] },
];
const stale = view => ({ ...view, status: DECISIONS.stale });
// Nothing of the view before, in the mode of `view`.
const cleared = (view, status = DECISIONS.cold) => ({
  ...view, status, grouped: [], events: [], outage: null, coverage: null, pager: null });

// The Audit tab open, in the record when `record`, with the polls' clock at the start.
async function auditPage(t, { record = false, beforeLoad } = {}) {
  const run = await approvalPage(t, { beforeLoad });
  await run.show("audit");
  if (record) {
    await run.page.check("#audit-every");
    await run.tick(1);
  }
  return {
    ...run,
    view: () => auditView(run.page),
    fail: () => { failingReads.add(DECISIONS.read); failingReads.add(EVENTS_READ); },
    restore: () => failingReads.clear(),
    older: () => run.act(() => run.page.click("#audit-older")),
    newer: () => run.act(() => run.page.click("#audit-newer")),
  };
}

// `wait` is the filter's own timer: the search box's debounce, or none.
const CHANGES = [
  { what: "a kind picked", from: GROUPED, to: GROUPED, wait: 1,
    change: page => page.selectOption("#audit-kind", "deny") },
  { what: "a search typed", from: GROUPED, to: GROUPED, wait: 250,
    change: page => page.fill("#audit-q", "pypi") },
  { what: "a window picked in the record", from: PAGE_1, to: PAGE_1, wait: 1,
    change: page => page.selectOption("#audit-window", "1h") },
  { what: "the record switched on", from: GROUPED, to: PAGE_1, wait: 1,
    change: page => page.check("#audit-every") },
  { what: "the record switched off", from: PAGE_1, to: GROUPED, wait: 1,
    change: page => page.uncheck("#audit-every") },
];
for (const { what, from, to, wait, change } of CHANGES) {
  test(`${what}, its read failing, clears the decisions and reads as not loaded, until a `
       + "poll succeeds", TIMEOUT, async t => {
    const { page, tick, view, fail, restore } = await auditPage(t, { record: from === PAGE_1 });
    assert.deepEqual(await view(), from);

    fail();
    await change(page);
    // Nothing goes before the read has answered, or each keystroke would flash.
    assert.deepEqual(await view(), from);
    await tick(wait);
    assert.deepEqual(await view(), cleared(to));

    restore();
    await tick(4000);
    // The table not in use was emptied too, and nothing has filled it since.
    assert.deepEqual(await view(), to === PAGE_1 ? { ...to, grouped: [] } : to);
  });
}

test("a search the backend refuses clears the decisions and shows its sentence", TIMEOUT,
     async t => {
  const { page, tick, view } = await auditPage(t);
  await page.fill("#audit-q", "refuse me");
  await tick(250);
  assert.deepEqual(await view(), cleared(GROUPED, REFUSAL));
});

test("a search refused with no reason says so", TIMEOUT, async t => {
  const { page, view, overtake } = await auditPage(t);
  const refused = { status: 400, json: {} };
  assert.deepEqual(await overtake(DECISIONS.read, {
    askOlder: async () => { await page.fill("#audit-q", "x"); await page.clock.runFor(250); },
    askNewer: () => page.clock.runFor(4000),
    older: refused, newer: refused, olderFirst: true,
  }), [0, 1]);
  assert.deepEqual(await view(), cleared(GROUPED,
    "These filters were refused, with no reason given. Adjust them and try again."));
});

test("a failed Older click keeps the page drawn and its label under the stale line, and "
     + "the next good poll shows the older page", TIMEOUT, async t => {
  const { tick, view, fail, restore, older } = await auditPage(t, { record: true });
  fail();
  await older();
  assert.deepEqual(await view(), stale(PAGE_1));

  restore();
  await tick(4000);
  assert.deepEqual(await view(), PAGE_2);
});

// Two clicks while the reads fail, from `page` (an index into OF_3), then a good poll:
// the first click's page opens, whichever button the second was.
for (const { page: at, clicks, opens } of [
  { page: 2, clicks: ["newer", "newer"], opens: 1 },
  { page: 0, clicks: ["older", "older"], opens: 1 },
  { page: 1, clicks: ["older", "newer"], opens: 2 },
  { page: 1, clicks: ["newer", "older"], opens: 0 },
]) {
  test(`on page ${at + 1} of 3, ${clicks.join(" then ")} while the reads fail opens page `
       + `${opens + 1} once one succeeds`, TIMEOUT, async t => {
    const run = await auditPage(t, { record: true, beforeLoad: backend.serveThirdPage });
    // To the last page and back, so every page's cursor is known.
    await run.older();
    await run.older();
    for (let i = 2; i > at; i--) await run.newer();
    assert.deepEqual(await run.view(), OF_3[at]);

    run.fail();
    for (const click of clicks) await run[click]();
    assert.deepEqual(await run.view(), stale(OF_3[at]));

    run.restore();
    await run.tick(4000);
    assert.deepEqual(await run.view(), OF_3[opens]);
  });
}

test("after a failed Older click a filter change goes back to the first page, and the "
     + "pager works from there", TIMEOUT, async t => {
  const { page, tick, view, fail, restore, older, newer } = await auditPage(t, { record: true });
  await older();
  fail();
  await newer();
  assert.deepEqual(await view(), stale(PAGE_2));

  restore();
  await page.selectOption("#audit-kind", "deny");
  await tick(1);
  assert.deepEqual(await view(), PAGE_1);
  await older();
  assert.deepEqual(await view(), PAGE_2);
});

// The button on screen belongs to the old search, and its cursor to the old answer.
test("Older clicked while a typed search waits for its timer asks nothing", TIMEOUT,
     async t => {
  const { page, tick, view, older, answers } = await auditPage(t, { record: true });
  const before = answers(EVENTS_READ).length;
  await page.fill("#audit-q", "pypi");
  await older();
  assert.equal(answers(EVENTS_READ).length, before);
  await tick(250);
  assert.deepEqual(await view(), PAGE_1);
});

// A poll is out when the question changes. The 4 s poll is asked first.
const ok = json => ({ status: 200, json });
const eventsPage = before => backend.respond(
  "GET", "/api/audit/events", null, new URLSearchParams(before ? { before } : {})).json;
const typeSearch = async page => {
  await page.fill("#audit-q", "pypi");
  await page.clock.runFor(250);
};
// What the poll says, which the page must not draw: of the folded view, a list of one.
for (const [what, older] of [
  ["list", ok], ["failure", () => UNAVAILABLE],
  ["refusal", () => ({ status: 400, json: { detail: REFUSAL } })],
]) {
  test(`a poll's ${what} that answers after an Older click's read is dropped`, TIMEOUT,
       async t => {
    const { page, view, overtake } = await auditPage(t, { record: true });
    assert.deepEqual(await overtake(EVENTS_READ, {
      askOlder: () => page.clock.runFor(4000),
      askNewer: () => page.click("#audit-older"),
      newer: ok(eventsPage("cursor-11")), older: older(eventsPage()),
    }), [1, 0]);
    assert.deepEqual(await view(), PAGE_2);
  });

  test(`a poll's ${what} that answers after a typed search's read is dropped`, TIMEOUT,
       async t => {
    const { page, view, overtake } = await auditPage(t);
    const all = fixture("/api/audit");
    assert.deepEqual(await overtake(DECISIONS.read, {
      askOlder: () => page.clock.runFor(4000),
      askNewer: () => typeSearch(page),
      newer: ok(all), older: older({ ...all, rows: all.rows.slice(1, 2) }),
    }), [1, 0]);
    assert.deepEqual(await view(), GROUPED);
  });
}

// The poll answers first, but the question had changed: by order of answers alone it
// would be drawn, and the new read's failure would then keep it under the stale line.
test("a poll that answers between a typed search and its failed read is not drawn",
     TIMEOUT, async t => {
  const { page, view, overtake } = await auditPage(t);
  assert.deepEqual(await overtake(DECISIONS.read, {
    askOlder: () => page.clock.runFor(4000),
    askNewer: () => typeSearch(page),
    older: ok(fixture("/api/audit")), newer: UNAVAILABLE, olderFirst: true,
  }), [0, 1]);
  assert.deepEqual(await view(), cleared(GROUPED));
});

test("a poll that answers between an Older click and its failed read leaves the first "
     + "page with its own pager, and the next good poll shows the older", TIMEOUT,
     async t => {
  const { page, tick, view, overtake } = await auditPage(t, { record: true });
  assert.deepEqual(await overtake(EVENTS_READ, {
    askOlder: () => page.clock.runFor(4000),
    askNewer: () => page.click("#audit-older"),
    older: ok(eventsPage()), newer: UNAVAILABLE, olderFirst: true,
  }), [0, 1]);
  assert.deepEqual(await view(), stale(PAGE_1));

  await tick(4000);
  assert.deepEqual(await view(), PAGE_2);
});

// ── the desktop notification ────────────────────────────────────────────────

// The one indicator that reaches an operator looking elsewhere
// (control-plane-ui/DESIGN.md, "Tabbed views + traffic-light favicon"): holds.js's
// notifyArrivals and closeNotice over its approvalNotices and shouldNotify, and the
// header button over notifyButton. Titles and bodies are approvalNotices' with
// cardSubject's subjects of backend.js's holds; the button's words are notifyButton's
// table.
//
// The browser's Notification, faked before the load: `permission` is what it starts
// at and `answer` what requestPermission sets it to. Every constructor attempt is
// recorded in `raised`, one that throws (`throws`) included, each close() in `closed`
// by its notice's tag, and each permission request in `asked`. `insecure` makes the
// page no secure context. The document's visibility is the test's to set with
// `__harnessHide`, which fires visibilitychange as the browser does.
function fakeNotification({ permission = "granted", answer = permission, throws = false,
                            insecure = false }) {
  const log = { raised: [], closed: [], asked: 0 };
  class FakeNotification {
    static permission = permission;
    static async requestPermission() {
      log.asked++;
      FakeNotification.permission = answer;
      return answer;
    }
    constructor(title, options = {}) {
      this.tag = options.tag ?? null;
      log.raised.push({ title, body: options.body ?? null, tag: this.tag });
      if (throws) throw new TypeError("Illegal constructor");
    }
    close() { log.closed.push(this.tag); }
  }
  window.Notification = FakeNotification;
  if (insecure) Object.defineProperty(window, "isSecureContext", { get: () => false });
  let hidden = false;
  Object.defineProperty(document, "visibilityState",
                        { get: () => (hidden ? "hidden" : "visible") });
  Object.defineProperty(document, "hidden", { get: () => hidden });
  window.__harnessNotices = () => structuredClone(log);
  window.__harnessHide = on => {
    hidden = on;
    document.dispatchEvent(new Event("visibilitychange"));
  };
}

const notices = page => page.evaluate(() => window.__harnessNotices());
const hide = (page, on) => page.evaluate(h => window.__harnessHide(h), on);
// A push of the stream's whole shape, for one that carries more than holds.
const pushEvent = (page, data) => page.evaluate(d => window.__harnessPush(d), data);
// The header button as a user sees it: null while hidden.
async function notifyButtonShown(page) {
  const b = page.locator("#notify");
  if (!await b.isVisible()) return null;
  return { text: await b.textContent(), title: await b.getAttribute("title"),
           disabled: await b.isDisabled() };
}

const [EGRESS, TOOL] = backend.HOLDS;
const NEEDED = "Dockade approval needed";
const EGRESS_NOTICE = { title: NEEDED, body: "registry.example.org", tag: "egress-1" };
const TOOL_NOTICE = { title: NEEDED, body: "create_pull_request on mcp-github",
                      tag: "tool-1" };
// STALE_HOLD arriving onto HOLDS: one arrival, with the two before it 3 pending.
const STALE_NOTICE = { title: NEEDED,
                       body: "create_pull_request on mcp-github · 3 pending",
                       tag: "tool-2" };
const QUIET = { raised: [], closed: [], asked: 0 };

// Loaded at #policy, where an arrival may notify, unless the test says otherwise: on
// the Approvals view, the default, a case that expects nothing raised would pass for
// that reason alone.
const notifyPage = (t, notify = {}, hash = "#policy") =>
  approvalPage(t, { hash, notify });

test("a first push carrying holds raises no notice; an arrival after it raises one, "
     + "tagged, counting the 3 pending, and a push repeating them raises none", TIMEOUT,
     async t => {
  const { page, helpers, act } = await notifyPage(t);
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), QUIET);

  await act(() => helpers.push([...backend.HOLDS, backend.STALE_HOLD]));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STALE_NOTICE] });

  await act(() => helpers.push([...backend.HOLDS, backend.STALE_HOLD]));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STALE_NOTICE] });
});

test("a first push of none primes as well: the holds after it raise one notice each, "
     + "with no count, since they are all that is pending", TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t);
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page),
                   { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE] });
});

// Above NOTIFY_MAX, 3, the arrivals of one push collapse into a summary with no tag.
test("four arrivals in one push raise one summary naming each, with no tag", TIMEOUT,
     async t => {
  const { page, helpers, act } = await notifyPage(t);
  await act(() => helpers.push([]));
  await act(() => helpers.push([
    ...backend.HOLDS, backend.STALE_HOLD,
    { ...EGRESS, id: "egress-2", host: "files.example.com" },
  ]));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [{
    title: "4 Dockade approvals needed",
    body: "registry.example.org, create_pull_request on mcp-github, "
        + "create_pull_request on mcp-github, files.example.com",
    tag: null,
  }] });
});

test("on the Approvals view an arrival raises none, its card being on screen; once "
     + "Policy is opened the next arrival raises one", TIMEOUT, async t => {
  const { page, helpers, act, show } = await notifyPage(t, {}, "");
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), QUIET);

  await show("policy");
  await act(() => helpers.push([...backend.HOLDS, backend.STALE_HOLD]));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STALE_NOTICE] });
});

test("on the Approvals view with the document hidden an arrival raises one each",
     TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t, {}, "");
  await act(() => helpers.push([]));
  await act(() => hide(page, true));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page),
                   { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE] });
});

// A notice is closed by its hold leaving the queue, however it left (closeNotice's
// comment), and only its own. Each case starts from HOLDS arriving on a primed page.
async function bothRaised(t) {
  const p = await notifyPage(t);
  await p.act(() => p.helpers.push([]));
  await p.act(() => p.helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(p.page),
                   { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE] });
  return p;
}

test("a hold resolved elsewhere, gone from a push with time left, closes its notice "
     + "and no other", TIMEOUT, async t => {
  const { page, helpers, act } = await bothRaised(t);
  await act(() => helpers.push([TOOL]));
  assert.deepEqual(await notices(page),
                   { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE],
                     closed: ["egress-1"] });
});

test("a tool ask the agent withdrew, in the push's withdrawn list, closes its notice "
     + "and no other", TIMEOUT, async t => {
  const { page, act } = await bothRaised(t);
  await act(() => pushEvent(page, { holds: [EGRESS], withdrawn: ["tool-1"] }));
  assert.deepEqual(await notices(page),
                   { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE],
                     closed: ["tool-1"] });
});

// A copy of the tool ask with 3 s of its window left at the load, gone from the first
// push after its deadline.
test("a tool ask that expired, gone from the push after its deadline, closes its notice "
     + "and no other", TIMEOUT, async t => {
  const { page, helpers, act, tick } = await notifyPage(t);
  const expiring = { ...TOOL, id: "tool-3", ts: NOW_S - 117, deadline: NOW_S + 3 };
  await act(() => helpers.push([]));
  await act(() => helpers.push([...backend.HOLDS, expiring]));
  const raised = [EGRESS_NOTICE, TOOL_NOTICE, { ...TOOL_NOTICE, tag: "tool-3" }];
  assert.deepEqual(await notices(page), { ...QUIET, raised });

  await tick(4000);
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), { ...QUIET, raised, closed: ["tool-3"] });
});

// The operator's own Deny once, from the Approvals view opened after the arrivals
// (cards draw only there, and arrivals there raise nothing), with the push that drops
// the hold following before the card is swept, and the sweep closing nothing more. The
// next test is the card swept first.
test("the operator's own Deny once, followed by the push without the hold, closes its "
     + "notice and no other", TIMEOUT, async t => {
  const { page, helpers, tick, act, show } = await bothRaised(t);
  await show("approvals");
  await act(() => page.locator('#pending .card[data-id="egress-1"] '
                               + 'button[data-action="deny_once"]').click());
  await act(() => helpers.push([TOOL]));
  const closed = { ...QUIET, raised: [EGRESS_NOTICE, TOOL_NOTICE], closed: ["egress-1"] };
  assert.deepEqual(await notices(page), closed);

  await tick(16000);
  assert.equal(await page.locator('#pending .card[data-id="egress-1"]').count(), 0);
  assert.deepEqual(await notices(page), closed);
});

// The stream is down from before the click, so no push says the hold left. The answered
// card goes at 8 s (DWELL_MS.resolved), or at 15 s (STALE_MAX_MS) with the pointer left
// on the list by the click.
test("the operator's own Deny once with the stream down closes its notice and no other "
     + "once the card is swept, and not before", TIMEOUT, async t => {
  const { page, helpers, silence, tick, act, show } = await bothRaised(t);
  const card = page.locator('#pending .card[data-id="egress-1"]');
  const raised = [EGRESS_NOTICE, TOOL_NOTICE];
  await show("approvals");
  await silence(true);
  await act(helpers.drop);
  await act(() => card.locator('button[data-action="deny_once"]').click());
  await tick(7000);
  assert.equal(await card.count(), 1);
  assert.deepEqual(await notices(page), { ...QUIET, raised });

  await tick(9000);
  assert.equal(await card.count(), 0);
  assert.deepEqual(await notices(page), { ...QUIET, raised, closed: ["egress-1"] });
});

// The button, by permission (holds.js, notifyButton): only the default state is
// clickable, and only granted lets an arrival notify.
test("with permission not yet asked the button reads \"notify me\" and an arrival raises "
     + "none; its click asks, and once granted the button hides and arrivals notify",
     TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t, { permission: "default",
                                                       answer: "granted" });
  assert.deepEqual(await notifyButtonShown(page), {
    text: "notify me", title: "Raise a desktop notification when an approval arrives",
    disabled: false,
  });
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), QUIET);

  await act(() => page.click("#notify"));
  assert.equal((await notices(page)).asked, 1);
  assert.equal(await notifyButtonShown(page), null);
  await act(() => helpers.push([...backend.HOLDS, backend.STALE_HOLD]));
  assert.deepEqual(await notices(page), { ...QUIET, asked: 1, raised: [STALE_NOTICE] });
});

test("with permission denied the button reads \"notifications blocked\", disabled, and "
     + "an arrival raises none", TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t, { permission: "denied" });
  assert.deepEqual(await notifyButtonShown(page), {
    text: "notifications blocked",
    title: "This browser is blocking notifications for this site. Only its site "
         + "settings can undo that.",
    disabled: true,
  });
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), QUIET);
});

test("with permission granted the button is hidden", TIMEOUT, async t => {
  const { page } = await notifyPage(t);
  assert.equal(await notifyButtonShown(page), null);
});

const UNAVAILABLE_BUTTON = {
  text: "notifications unavailable",
  title: "Notifications need a secure origin. This page is served over plain HTTP under "
       + "a name the browser does not treat as one — reach it on localhost instead.",
  disabled: true,
};

test("outside a secure context, permission granted, the button reads \"notifications "
     + "unavailable\", disabled, and an arrival raises none", TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t, { insecure: true });
  assert.deepEqual(await notifyButtonShown(page), UNAVAILABLE_BUTTON);
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), QUIET);
});

test("a constructor that throws is tried once for a push of two arrivals, the button "
     + "then reads \"notifications unavailable\", and the next arrival tries nothing",
     TIMEOUT, async t => {
  const { page, helpers, act } = await notifyPage(t, { throws: true });
  await act(() => helpers.push([]));
  await act(() => helpers.push(backend.HOLDS));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [EGRESS_NOTICE] });
  assert.deepEqual(await notifyButtonShown(page), UNAVAILABLE_BUTTON);

  await act(() => helpers.push([...backend.HOLDS, backend.STALE_HOLD]));
  assert.deepEqual(await notices(page), { ...QUIET, raised: [EGRESS_NOTICE] });
});

// ── the stream-down notice ──────────────────────────────────────────────────

// The second desktop notice (control-plane-ui/DESIGN.md, "Tabbed views + traffic-light
// favicon"): stream.js's streamDownNoticeDue, checked on the watchdog's tick, due once the
// stream has been down STREAM_DOWN_DWELL_MS, 45 s, from the edge that took it down, on
// any view whatever the visibility, and closed by the stream being heard again. Each case
// silences the stream first, so no reconnect is heard unless it says so, and the stream
// is heard, so up, at the load. After a drop at 0 the page reconnects at 1 s, and then
// each silent stream is retired 15 s after it was made and the next made backoffDelay
// later: at 16 and 18 s, 33 and 37 s, 52 and 60 s, 75 and 91 s, and 106 s.
const STREAM_DOWN = {
  title: "Dockade cannot see approvals",
  body: "The approvals stream is down, so a hold raised meanwhile default-denies unseen.",
  tag: "stream-down",
};

// A page loaded with `notify` at `hash`, its stream silenced and dropped at 0.
async function droppedAtLoad(t, notify = {}, hash = "#policy") {
  const p = await notifyPage(t, notify, hash);
  await p.silence(true);
  await p.act(p.helpers.drop);
  return p;
}

test("a stream dropped with the page hidden raises the notice 45 s after the drop and "
     + "not a second sooner, and the stream heard again closes it", TIMEOUT, async t => {
  const { page, helpers, silence, tick, act } = await notifyPage(t);
  await act(() => hide(page, true));
  await silence(true);
  await act(helpers.drop);
  await tick(44000);
  assert.deepEqual(await notices(page), QUIET);
  await tick(1000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });

  // The stream made at 37 s hears its next heartbeat at 46 s.
  await silence(false);
  await tick(1000);
  assert.deepEqual(await notices(page),
                   { ...QUIET, raised: [STREAM_DOWN], closed: ["stream-down"] });
});

// An outage over at 30 s: the stream made at 18 s is heard on its next heartbeat, at
// 31 s, and so is every one after it.
test("a drop the reconnects ride out raises no notice, well past 45 s", TIMEOUT,
     async t => {
  const { page, silence, tick } = await droppedAtLoad(t);
  await tick(30000);
  await silence(false);
  await tick(70000);
  assert.deepEqual(await notices(page), QUIET);
});

// A fault leaves the stream CONNECTING, which the watchdog retires at 15 s and remakes
// at 16 s: the second fault, at 20 s, is on that stream, while the first still stands.
test("a second fault while the stream is down does not move the notice from 45 s",
     TIMEOUT, async t => {
  const { page, helpers, silence, tick, act } = await notifyPage(t);
  await silence(true);
  await act(helpers.fault);
  await tick(20000);
  await act(helpers.fault);
  await tick(24000);
  assert.deepEqual(await notices(page), QUIET);
  await tick(1000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
});

// Silent from 0, the opening beat its last event, the stream is dropped by the
// watchdog at 15 s, so the notice is due at 60 s.
test("a silent stream raises the notice 45 s after the watchdog drops it, not after its "
     + "last event", TIMEOUT, async t => {
  const { page, silence, tick } = await notifyPage(t);
  await silence(true);
  await tick(59000);
  assert.deepEqual(await notices(page), QUIET);
  await tick(1000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
});

test("a page whose stream is never heard raises the notice 45 s after the load",
     TIMEOUT, async t => {
  const { page, tick } = await approvalPage(t, { silent: true, hash: "#policy",
                                                 notify: {} });
  await tick(44000);
  assert.deepEqual(await notices(page), QUIET);
  await tick(1000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
});

// Heard again at 101 s, on the stream made at 91 s, and dropped there: the next notice
// is due at 146 s.
test("an outage raises one notice however long it lasts; the next outage raises its "
     + "own", TIMEOUT, async t => {
  const { page, helpers, silence, tick, act } = await droppedAtLoad(t);
  await tick(100000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });

  await silence(false);
  await tick(1000);
  const once = { ...QUIET, raised: [STREAM_DOWN], closed: ["stream-down"] };
  assert.deepEqual(await notices(page), once);
  await silence(true);
  await act(helpers.drop);
  await tick(44000);
  assert.deepEqual(await notices(page), once);
  await tick(1000);
  assert.deepEqual(await notices(page), { ...once, raised: [STREAM_DOWN, STREAM_DOWN] });
});

test("with permission not yet asked nothing is raised at 45 s; granted by the button at "
     + "50 s, the notice comes on the next tick", TIMEOUT, async t => {
  const { page, tick, act } = await droppedAtLoad(t, { permission: "default",
                                                       answer: "granted" });
  await tick(50000);
  assert.deepEqual(await notices(page), QUIET);
  await act(() => page.click("#notify"));
  assert.deepEqual(await notices(page), { ...QUIET, asked: 1 });
  await tick(1000);
  assert.deepEqual(await notices(page), { ...QUIET, asked: 1, raised: [STREAM_DOWN] });
});

// Unlike an arrival, which its card on screen spares there (shouldNotify).
test("on the Approvals view, visible, the notice is raised at 45 s", TIMEOUT,
     async t => {
  const { page, tick } = await droppedAtLoad(t, {}, "");
  await tick(45000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
});

test("a constructor that throws at 45 s is tried once, and the button then reads "
     + "\"notifications unavailable\"", TIMEOUT, async t => {
  const { page, tick } = await droppedAtLoad(t, { throws: true });
  await tick(45000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
  assert.deepEqual(await notifyButtonShown(page), UNAVAILABLE_BUTTON);
  await tick(10000);
  assert.deepEqual(await notices(page), { ...QUIET, raised: [STREAM_DOWN] });
});

// ── the harness itself ──────────────────────────────────────────────────────

// Nothing pauses the clock again after a navigation: Playwright carries the pause into
// the new document. playwright-core 1.63.0 did not, once an init script read the clock
// (the heartbeats' setInterval) and the clock had been moved before the reload: the new
// document's clock ran at wall-clock pace, and every later stamp and countdown differed
// from run to run. A failure here after a bump is that behaviour back.
test("the page clock stays paused across a reload", TIMEOUT, async t => {
  const { page, helpers, tick } = await approvalPage(t);
  await tick(1000);
  await helpers.load();
  await helpers.settle();
  assert.equal(await page.evaluate(() => Date.now()), backend.NOW_MS + 1000);
});

// Opening Tools reads the pins, and so does each load (the pins tests above).
test("a read asked for before a reload is answered, and one asked for inside it is not",
     TIMEOUT, async t => {
  const { page, helpers, answers } = await approvalPage(t);
  assert.deepEqual(answers(PINS.read), [200]);

  await page.click("#tab-tools");
  await helpers.load();
  await helpers.settle();
  assert.deepEqual(answers(PINS.read), [200, 200, 200]);

  await helpers.load(() => page.click("#tab-tools"));
  await helpers.settle();
  assert.deepEqual(answers(PINS.read), [200, 200, 200, 200]);
});

const BOUND_MS = 3000;

// The queue spends two 25 ms looks or more on each answer, so eighty take 4 s or more.
test("requests that take longer than the bound to answer in turn do not fail the wait",
     TIMEOUT, async t => {
  const { page, helpers, answers } = await approvalPage(t, { boundMs: BOUND_MS });
  const before = answers("GET /api/config").length;
  const start = performance.now();
  await page.evaluate(() => {
    for (let i = 0; i < 80; i++) fetch(`/api/config?burst=${i}`);
  });
  await helpers.settle();
  const took = performance.now() - start;
  assert.equal(answers("GET /api/config").length - before, 80);
  assert.ok(took > BOUND_MS, `settled in ${took} ms, inside the bound: it proves nothing`);
});

// An XMLHttpRequest carries no stamp. The second is asked partway through the bound, and
// would put the failure off to `PARTWAY_MS + BOUND_MS` or later if it restarted it.
test("a request the queue cannot place fails the wait at the bound, by name, and a later "
     + "one does not put that off", TIMEOUT, async t => {
  const PARTWAY_MS = 1500;
  const { page, helpers } = await approvalPage(t, { boundMs: BOUND_MS });
  const ask = p => page.evaluate(url => {
    const xhr = new XMLHttpRequest();
    xhr.open("GET", url);
    xhr.send();
  }, p);
  await ask("/api/unplaced-1");
  const start = performance.now();
  const failed = assert.rejects(helpers.settle(), {
    message: `the page did not go quiet, and ${BOUND_MS} ms passed without an answer; `
      + "held: GET /api/unplaced-1, GET /api/unplaced-2; "
      + "pending in the page: fetches [], body reads 0",
  }).then(() => performance.now() - start);
  await new Promise(r => setTimeout(r, PARTWAY_MS));
  await ask("/api/unplaced-2");
  const took = await failed;
  assert.ok(took < PARTWAY_MS + BOUND_MS, `failed only after ${took} ms`);
});
