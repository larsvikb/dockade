// SPDX-License-Identifier: Apache-2.0
// The approval page's writing flows on the real services: the control plane and the UI
// server as they ship (real-stack.js), the browser loading the page from that server,
// and the approvals stream a real EventSource. The other files here answer the page from
// a fake, which agrees with whatever the page sends; here a renamed field, a changed
// status or an unrelayed route fails, and what a card says was stored is what was.
//
//   node real-backend.test.js <served dir> <the services' Python packages>
//
// `make ui-test` prepares both and runs this. Each test starts a stack of its own, so
// none sees another's rules or audit rows.
//
// The clock is real on both sides: one frozen in the page alone would make every
// countdown wrong. So a test waits for a state, never for a time, and the countdowns'
// exact values stay with the tests on the fake (approval.test.js).

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { BROWSER, launch, servedPolicy } from "./page.js";
import { HOLD_TIMEOUT_S, SANDBOX_CLIENT, startStack } from "./real-stack.js";

const [uiDir, depsDir] = process.argv.slice(2);
if (!uiDir || !depsDir) {
  console.error("usage: node real-backend.test.js <served dir> <python packages dir>");
  process.exit(2);
}
// `make ui-test` SKIPs before it gets here; run by hand, this says why rather than
// failing every test at launch.
if (!existsSync(BROWSER)) {
  console.error(`no browser at ${BROWSER}; point UI_HARNESS_BROWSER at one`);
  process.exit(2);
}

// Bounds on a wedged run, not expectations: each is many times what a test takes.
const TIMEOUT = { timeout: 90000 };
const WAIT_MS = 20000;

let browser;
before(async () => { browser = await launch(); });
after(async () => { await browser?.close(); });

// A stack and the page open on it. `finish` ends every test: the page logged nothing
// and threw nothing, which is where a script the served CSP refused would show.
async function open(t) {
  const stack = await startStack(uiDir, depsDir);
  t.after(async () => {
    if (!t.passed) console.error(stack.output());
    await stack.stop();
  });
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(WAIT_MS);
  const complaints = [];
  page.on("console", m => complaints.push(`console.${m.type()}: ${m.text()}`));
  page.on("pageerror", e => complaints.push(`pageerror: ${e.message}`));
  const served = await page.goto(stack.origin + "/");
  return { stack, page, served, finish: () => assert.deepEqual(complaints, []) };
}

const text = async locator => (await locator.textContent()).trim();

// The one card on screen that names `subject`, once the stream has delivered it.
async function cardFor(page, subject) {
  const card = page.locator("#pending .card").filter({ hasText: subject });
  await card.waitFor();
  return card;
}

// Waits until `locator` reads as `pattern` says, and returns what it reads. On the
// bound, the failure shows what it read instead.
async function reads(locator, pattern) {
  const deadline = Date.now() + WAIT_MS;
  for (;;) {
    const now = await text(locator);
    if (pattern.test(now) || Date.now() > deadline) {
      assert.match(now, pattern);
      return now;
    }
    await new Promise(r => setTimeout(r, 50));
  }
}

const cells = async row => (await row.locator("td").allTextContents()).map(c => c.trim());

const operatorRules = async stack =>
  (await stack.relay("GET", "/api/egress/rules")).filter(r => r.source === "operator");

test("the CSP the server sends with the page is the one the harness serves it under",
     TIMEOUT, async t => {
  const { served, finish } = await open(t);
  assert.equal(served.headers()["content-security-policy"], await servedPolicy(uiDir));
  finish();
});

test("approve + persist: the card, the waiting request and the Policy view agree on the "
     + "pattern stored", TIMEOUT, async t => {
  const { stack, page, finish } = await open(t);
  const asked = stack.authorize({ host: "registry.example.org" });
  const card = await cardFor(page, "registry.example.org");
  await card.locator('button[data-action="allow_persist"]').click();
  const panel = card.locator(".confirm");
  // The wildcard is not what the panel opens on, so a pattern that never reached the
  // backend, or a default put in its place, ends in another rule.
  assert.equal(await panel.locator("select").inputValue(), "registry.example.org");
  await panel.locator("select").selectOption(".example.org");
  await panel.locator("button.confirmgo").click();

  assert.equal(await reads(card.locator(".cardmsg"), /^✓ allowed/),
               "✓ allowed · standing rule written: .example.org");
  assert.deepEqual(await asked, {
    decision: "allow", reason: "human approval (standing rule written: .example.org)",
    refusal: null });

  await page.locator("#tab-policy").click();
  const row = page.locator("#rules tr").filter({ hasText: "operator" });
  await row.waitFor();
  assert.deepEqual((await cells(row)).slice(0, 5),
                   ["allow", ".example.org", "host + subdomains", "sandbox", "operator"]);

  // Another host under the pattern, decided by the rule: an answer that comes back with
  // nobody at the page was not held.
  const next = await stack.authorize({ host: "cdn.example.org" });
  assert.equal(next.decision, "allow");
  assert.doesNotMatch(next.reason, /human/);
  finish();
});

test("deny once: the request is refused, the audit view says who and why, and no rule is "
     + "written", TIMEOUT, async t => {
  const { stack, page, finish } = await open(t);
  const asked = stack.authorize({ host: "registry.example.org" });
  const card = await cardFor(page, "registry.example.org");
  await card.locator('button[data-action="deny_once"]').click();

  assert.equal(await reads(card.locator(".cardmsg"), /^✕ denied/),
               "✕ denied · this request only");
  assert.deepEqual(await asked, {
    decision: "deny", reason: "human rejection (this request only)", refusal: "policy" });

  await page.locator("#tab-audit").click();
  await page.locator("#audit-every").check();
  const rows = page.locator("#audit-events tr").filter({ hasText: "registry.example.org" });
  // Newest first, and the deny is there because the request has been answered.
  await rows.nth(1).waitFor();
  const [deny, hold] = [await cells(rows.nth(0)), await cells(rows.nth(1))];
  assert.equal(await rows.count(), 2);
  assert.deepEqual([deny[1], deny[2], deny[5]],
                   ["deny", "registry.example.org", "human rejection (this request only)"]);
  assert.ok(deny[3].includes(SANDBOX_CLIENT), deny[3]);
  // The relay's word on the browser, which the control plane took and the page shows.
  assert.ok(deny[3].endsWith("peer=127.0.0.1 via-ui=127.0.0.1"), deny[3]);
  assert.deepEqual([hold[1], hold[2], hold[5]],
                   ["hold", "registry.example.org", "held for approval"]);

  assert.deepEqual(await operatorRules(stack), []);
  finish();
});

test("allow + pin: the pin the backend made is the one the card and the Tools view name, "
     + "and it answers by the ticked field alone", TIMEOUT, async t => {
  const { stack, page, finish } = await open(t);
  await stack.relay("POST", "/api/mcp/servers", { server: "mcp-widgets" });
  await stack.relay("POST", "/api/mcp/servers/mcp-widgets/edit", {
    enabled: true, port: 8082, path: "/mcp",
    expected_enabled: false, expected_auth_type: "none", expected_auth_header: null,
    expected_auth_template: null, expected_port: 8082, expected_path: "/mcp" });
  await stack.relay("POST", "/api/mcp/rules",
                    { server: "mcp-widgets", tool: "create_ticket", action: "ask" });
  const call = args => stack.toolAuthorize({
    server: "mcp-widgets", tool: "create_ticket", args,
    schema_digest: "a".repeat(64), sandbox: "b".repeat(32) });

  assert.equal((await call({ project: "acme", title: "first" })).decision, "ask");
  const card = await cardFor(page, "create_ticket");
  await card.getByRole("button", { name: "Allow + pin…" }).click();
  const panel = card.locator(".confirm");
  await panel.locator('input[value="project"]').check();
  await panel.getByRole("button", { name: "Confirm — allow and pin project for good" }).click();

  const said = await reads(card.locator(".cardmsg"), /^✓ allowed/);
  const pins = await stack.relay("GET", "/api/mcp/pins");
  assert.deepEqual(pins.map(p => [p.server, p.tool, p.pins, p.expires_at]),
                   [["mcp-widgets", "create_ticket", { project: "acme" }, null]]);
  assert.ok(said.startsWith(`✓ allowed · pinned for good on project (pin ${pins[0].id})`),
            said);

  await page.locator("#tab-tools").click();
  const row = page.locator("#toolpins tr");
  await row.waitFor();
  const shown = await cells(row);
  assert.deepEqual([shown[0], shown[1], shown[2], shown[4]],
                   ["mcp-widgets", "create_ticket",
                    '{"project":"acme"}answers every sandbox', "never"]);
  assert.match(shown[3], /^live /);

  const other = await call({ project: "acme", title: "second" });
  assert.equal(other.decision, "allow");
  assert.match(other.reason, new RegExp(`\\bpin ${pins[0].id}\\b`));
  assert.equal((await call({ project: "widgets", title: "first" })).decision, "ask");
  finish();
});

test("a card counts down from the hold window the control plane serves", TIMEOUT,
     async t => {
  const { stack, page, finish } = await open(t);
  stack.authorize({ host: "registry.example.org" });
  const card = await cardFor(page, "registry.example.org");
  const said = await reads(card.locator(".cdtext"), /^expires in \d+s$/);
  const left = Number(said.match(/\d+/)[0]);
  assert.ok(left > 120 && left <= HOLD_TIMEOUT_S, said);
  finish();
});

test("a push rule: added, added again and revoked from the Policy view, as the store has it",
     TIMEOUT, async t => {
  const { stack, page, finish } = await open(t);
  const stored = async () => (await stack.relay("GET", "/api/git/push-rules"))
    .map(r => [r.repo, r.client_class]);
  page.on("dialog", d => d.accept());
  await page.locator("#tab-policy").click();
  await page.locator("#push-rule-class").selectOption("sandbox");
  const line = page.locator("#push-rule-preview");
  await page.locator("#push-rule-repo").fill("github.com/Acme/Widgets.git");
  await page.locator("#push-rule-add").click();
  await reads(line, /^Added the push rule for github\.com\/acme\/widgets from sandbox\.$/);
  assert.deepEqual(await stored(), [["github.com/acme/widgets", "sandbox"]]);
  const row = page.locator("#push-rules tr");
  await row.waitFor();
  assert.deepEqual((await cells(row)).slice(0, 2), ["github.com/acme/widgets", "sandbox"]);

  await page.locator("#push-rule-repo").fill("github.com/acme/widgets");
  await page.locator("#push-rule-add").click();
  await reads(line, /already stood; nothing was written\.$/);

  await row.locator("button.revoke").click();
  await reads(page.locator("#push-rules-empty"), /^No push rules/);
  assert.deepEqual(await stored(), []);
  finish();
});
