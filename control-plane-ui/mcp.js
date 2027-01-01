// SPDX-License-Identifier: Apache-2.0
/* The MCP surface as the operator configures it — the backend's api_mcp.py, seen
 * from the form: what a server registration will record, the tool policy picker
 * with what a rule written from it will do, and how a pin reads. The backend
 * decides; these shape the previews and have to agree with it. Below them, the
 * Tools tab itself, which `mountMcp` wires when `start()` calls it.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */
import { addAnswerLost, maybeAddedNotice } from "./egress-rules.js";
import { escapeNonAscii } from "./escape.js";
import { leaseCountdown, leaseRemaining } from "./leases.js";
import { answerOrder, renderListStatus } from "./list-status.js";
import { toolPinsStatus, toolRulesStatus } from "./status.js";
import { fmtStamp, tsSeconds } from "./time.js";

// The DNS label a server name has to be. Three spellings of one rule — here, in the
// relay's path pattern, and in `policy._server_name_error` — each load-bearing in a
// different process. The backend stays the one that DECIDES; this copy only shapes
// the preview, so a drift makes the preview wrong rather than the policy wrong.
export const SERVER_NAME_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

const BASIC_TEMPLATE = "Basic {secret}";
// Any spelling of a Basic template, since the scheme name is case-insensitive: the
// encoding note is about what the server will read, not about which preset made it.
const BASIC_RE = /^basic\s+\{secret\}$/i;

// A UI preset expanded into the three fields the store actually holds.
//
// This file is the ONLY place a concrete header scheme is spelled anywhere in the
// system. The gateway builds its request from whatever descriptor the roster carries
// and has no idea which server it belongs to, which is how "no per-server branch in
// the code" stays true while this form still offers a one-click answer for the common
// case.
export function serverDescriptor(kind, header, template) {
  if (kind === "header") {
    return { auth_type: "header", auth_header: "Authorization",
             auth_template: "Bearer {secret}" };
  }
  if (kind === "basic") {
    return { auth_type: "header", auth_header: "Authorization",
             auth_template: BASIC_TEMPLATE };
  }
  if (kind === "custom") {
    return { auth_type: "header", auth_header: (header || "").trim(),
             auth_template: (template || "").trim() };
  }
  return { auth_type: "none", auth_header: null, auth_template: null };
}

// The port and path fields as the API takes them. A port that is not a whole number
// in range is null, which the backend refuses rather than reads as a default.
export function serverEndpoint(port, path) {
  const p = String(port ?? "").trim();
  const n = /^[0-9]{1,5}$/.test(p) ? Number(p) : NaN;
  return { port: n >= 1 && n <= 65535 ? n : null, path: String(path ?? "").trim() };
}

// The preset and custom fields that show a stored descriptor, for the edit form: the
// inverse of serverDescriptor, so a server registered from a preset opens on it.
export function serverPreset(auth) {
  const a = auth || {};
  if (a.type !== "header") return { kind: "none", header: "", template: "" };
  if (a.header === "Authorization" && a.template === "Bearer {secret}") {
    return { kind: "header", header: "", template: "" };
  }
  if (a.header === "Authorization" && a.template === BASIC_TEMPLATE) {
    return { kind: "basic", header: "", template: "" };
  }
  return { kind: "custom", header: a.header || "", template: a.template || "" };
}

// Why an endpoint cannot be sent, or "" if it can — the part of the backend's check
// the form mirrors.
function endpointProblem(endpoint) {
  if (endpoint.port === null) return "The port must be a number from 1 to 65535.";
  if (!endpoint.path.startsWith("/")) return "The path starts with '/', such as /mcp.";
  return "";
}

const authText = d => (d.auth_type === "header"
  ? `${d.auth_header || "(no header)"}: ${d.auth_template || "(no template)"}`
  : "no auth");

// The gateway substitutes the token as it is and encodes nothing, so a Basic token has
// to be stored already encoded. A raw `user:pass` there is a 401.
const basicNote = d => (BASIC_RE.test(d.auth_template || "")
  ? " The token must be the base64 of user:password, already encoded." : "");

// What registering will do, in the world. A DELIBERATELY partial mirror of the
// backend's validation, like createPreview: it describes, and the backend refuses.
export function serverPreview(name, desc, endpoint) {
  const n = (name || "").trim();
  if (!n) return { ok: false, text: "" };
  if (!SERVER_NAME_RE.test(n)) {
    return { ok: false,
             text: `${n} is not a DNS label — lowercase letters, digits and '-', not `
                 + `starting or ending with '-'. It is the container name, so it has `
                 + `to match what mcp-servers.yml declares, or a container of your own `
                 + `under a name the catalogue does not use.` };
  }
  const problem = endpointProblem(endpoint);
  if (problem) return { ok: false, text: problem };
  const where = `Register ${n}, disabled, dialled at `
              + `http://${n}:${endpoint.port}${endpoint.path}.`;
  if (desc.auth_type === "none") {
    return { ok: true,
             text: `${where} The gateway injects nothing — the server holds its own `
                 + `credential. Nothing runs until you enable it and write tool `
                 + `rules.` };
  }
  // Named rather than implied: the token's path is DERIVED from the server name, so
  // the operator can see which file they are about to make load-bearing.
  const text = `${where} The gateway will send ${authText(desc)}, reading the token `
             + `from ${n}.json in the secrets directory.`;
  return { ok: Boolean(desc.auth_header && desc.auth_template),
           text: text + basicNote(desc) };
}

// What saving the edit form will change. The TRANSITION, as toolEditPreview states
// one: each field that moves, from and to, and nothing about the ones that do not.
export function serverEditPreview(row, desc, endpoint) {
  if (!row) {
    return { ok: false, unchanged: false,
             text: "That server is no longer registered; it may have been revoked "
                 + "elsewhere." };
  }
  const problem = endpointProblem(endpoint);
  if (problem) return { ok: false, unchanged: false, text: problem };
  if (desc.auth_type === "header" && !(desc.auth_header && desc.auth_template)) {
    return { ok: false, unchanged: false,
             text: "A custom header needs both a name and a template with {secret}." };
  }
  const n = row.server;
  const was = row.endpoint || {};
  const url = e => `http://${n}:${e.port}${e.path}`;
  const before = serverEditBody(row, row.enabled);
  const changes = [];
  if (was.port !== endpoint.port || was.path !== endpoint.path) {
    changes.push(`endpoint ${url(was)} → ${url(endpoint)}`);
  }
  const authMoves = before.auth_type !== desc.auth_type
    || before.auth_header !== desc.auth_header
    || before.auth_template !== desc.auth_template;
  if (authMoves) changes.push(`auth ${authText(before)} → ${authText(desc)}`);
  if (!changes.length) {
    return { ok: false, unchanged: true,
             text: `This is how ${n} is configured now; nothing to save.` };
  }
  const token = desc.auth_type === "header" && before.auth_type !== "header"
    ? ` The token is read from ${n}.json in the secrets directory.` : "";
  const when = row.enabled
    ? ` ${n} is enabled, so this takes effect at the gateway's next roster poll.`
    : ` ${n} stays disabled.`;
  return { ok: true, unchanged: false,
           text: `${n}: ${changes.join("; ")}.${token}`
               + `${authMoves ? basicNote(desc) : ""}${when}` };
}

// The server an edit was made against, which the backend refuses (409) if it has moved
// since. Both bodies below take it from the row they are built on: for the edit form
// the one its confirm described, for enable the one the operator clicked, and for
// disable the one fetched just before the write (`mountServers` says why they differ).
export function serverExpected(row) {
  const auth = row.auth || {};
  const endpoint = row.endpoint || {};
  return { expected_enabled: Boolean(row.enabled),
           expected_auth_type: auth.type || "none",
           expected_auth_header: auth.header || null,
           expected_auth_template: auth.template || null,
           expected_port: endpoint.port ?? null,
           expected_path: endpoint.path ?? null };
}

// The body of saving the edit form: the server's CURRENT enabled state, so editing
// how it is dialled cannot also switch it.
export function serverSaveBody(row, desc, endpoint) {
  return { enabled: Boolean(row.enabled), ...desc, ...endpoint, ...serverExpected(row) };
}

// The body of an enable/disable edit.
//
// The descriptor is ECHOED BACK and that is the whole reason this is a function.
// `ServerEditRequest` takes the TARGET state with `auth_type` defaulting to "none",
// so a body carrying only `enabled` does not mean "leave auth alone" — it means "set
// auth to none". A server toggled off and on again would come back stripped of its
// credential descriptor, the next enumeration would send no header, and the 401 that
// followed would read like an expired token rather than like this. The endpoint is
// echoed too; the backend requires it, so a row without one is refused, not reset.
export function serverEditBody(row, enabled) {
  const auth = row.auth || {};
  const endpoint = row.endpoint || {};
  return { enabled: enabled,
           auth_type: auth.type || "none",
           auth_header: auth.header || null,
           auth_template: auth.template || null,
           port: endpoint.port ?? null,
           path: endpoint.path ?? null,
           ...serverExpected(row) };
}

// ── tool policy: what a server CLAIMS, joined against what a human DECIDED ───
//
// Two sources that must never be confused, which is why they are two endpoints and two
// arguments here rather than one merged payload. `/api/mcp/inventory` is a third
// party's claim about itself, held in memory, authoritative about nothing.
// `/api/mcp/rules` is the operator's standing policy, and it is the only one of the two
// that decides anything.
//
// The JOIN is what this half of the page is for. A tool a server exposes with no rule
// is DENIED, and it is also the one most needing a human — so the picker leads with
// those. Nothing about appearing in the list grants: a server that invents a tool name
// gets it listed, not permitted, and the rule still has to be written.

// The three actions in order of how much they PERMIT. Ranked rather than compared
// against "allow" alone, because deny → ask is a loosening too, and a confirm that
// flagged only `allow` would wave it through.
export const TOOL_ACTION_RANK = { deny: 0, ask: 1, allow: 2 };
const toolRank = a => (a in TOOL_ACTION_RANK ? TOOL_ACTION_RANK[a] : -1);

// "denies", not "denys". Spelled once rather than as `${action}s` at each call site,
// which is right for two of the three actions and wrong for the one an operator reads
// most often. Falls back to the naive form so an action this page has not heard of
// still produces a sentence.
const TOOL_VERB = { allow: "allows", ask: "asks", deny: "denies" };
const toolVerb = a => TOOL_VERB[a] || `${a}s`;
// And the passive form, for saying what a rule will STOP doing. "will no longer ask"
// reads as the tool losing the ability to ask, which is the wrong actor: it is the
// operator who stops being asked.
const TOOL_UNDO = { allow: "be allowed", ask: "be asked about", deny: "be denied" };
const toolUndo = a => TOOL_UNDO[a] || a;

// The flag on a ruled tool whose arguments moved, or "". A rule decides a tool by name,
// so for a dispatcher an enum gaining a method widens it; `inventory.py` audits the
// move and keeps when it happened, in memory. It clears when the control plane
// restarts, when the server leaves the roster, and when the tool misses an enumeration.
export function toolArgsChanged(entry, tool) {
  const at = Number(((entry && entry.changed) || {})[tool]);
  return at ? `arguments changed ${fmtStamp(at)}` : "";
}

// Whether the server still OFFERS a ruled tool: the rules table's `exposed` cell. A rule
// naming one it does not is inert while reading there exactly like policy in force — the
// confusion the gateway's `ruled_but_absent` report names, said next to the rule itself.
// "unknown" and "no" are different facts: "unknown" means nobody has been able to ask, or
// the tool is not in a list that left some out. A "yes" whose arguments moved says so,
// since the rule now covers them too.
export function toolExposed(entry, tool) {
  if (!entry || !entry.enumerated) return "unknown";
  if (!(entry.tools || []).includes(tool)) return entry.unnameable > 0 ? "unknown" : "no";
  const reshaped = toolArgsChanged(entry, tool);
  return reshaped ? `yes — ${reshaped}` : "yes";
}

// What a server exposes, split by whether policy has anything to say about it — plus
// one sentence explaining the state the picker is in.
//
// The sentence carries the cases that otherwise render identically as an empty list,
// and they mean opposite things: a server nobody has enumerated (nobody could ask) vs
// one that answered with nothing (it offers nothing). `inventory.py` takes the same
// trouble to keep those apart, and dropping the distinction here would throw away the
// half of it the operator actually reads.
//
// `rules` is null until the tool rules have loaded, here and in the two helpers below.
// Every tool then lands in `unruled`, and the sentence says that is not known.
export function toolChoices(server, inventory, rules) {
  const name = (server || "").trim();
  const entry = (inventory || {})[name] || null;
  const mine = (rules || []).filter(r => r && r.server === name);
  const action = new Map(mine.map(r => [r.tool, r.action]));
  const exposed = (entry && entry.tools) || [];
  const readOnly = new Set((entry && entry.read_only) || []);
  const enumerated = Boolean(entry && entry.enumerated);
  const unnameable = Number((entry && entry.unnameable) || 0);
  const status = String((entry && entry.status) || "");

  const unruled = [];
  const ruled = [];
  for (const tool of exposed) {
    const row = { tool, readOnly: readOnly.has(tool), action: action.get(tool) || null };
    row.argsChanged = row.action ? toolArgsChanged(entry, tool) : "";
    (row.action ? ruled : unruled).push(row);
  }
  // Ruled but NOT exposed — the gateway's `ruled_but_absent`, seen from the other end.
  // Claimed only when the server was actually enumerated: before that every rule would
  // look absent, for the sole reason that nobody has been able to ask the server
  // anything yet. With `unnameable` above 0 it means only "not in the list", and the
  // sentence below says so.
  const absent = enumerated
    ? mine.map(r => r.tool).filter(t => !exposed.includes(t)).sort() : [];

  const parts = [];
  if (!name) {
    parts.push("Pick a server to see what it exposes.");
  } else if (!entry) {
    parts.push(`The gateway has not reported on ${name} yet, so there is nothing to `
             + `pick from. It reports within seconds of a server being enabled.`);
  } else if (!enumerated) {
    parts.push(`${name} is on the gateway's roster but has never been enumerated. This `
             + `is not a claim that it exposes nothing — nobody has been able to ask.`);
  } else if (!exposed.length) {
    parts.push(`${name} answered, and offers no tools.`);
  } else if (!rules) {
    parts.push(`The tool rules have not loaded, so which of the tools ${name} exposes `
             + `have a rule is unknown.`);
  } else if (unruled.length) {
    parts.push(`${unruled.length} of the ${exposed.length} tools ${name} exposes `
             + `${unruled.length === 1 ? "has" : "have"} no rule, so `
             + `${unruled.length === 1 ? "it is" : "they are"} denied.`);
  } else if (exposed.length === 1) {
    parts.push(`The one tool ${name} exposes has a rule.`);
  } else {
    parts.push(`Every one of the ${exposed.length} tools ${name} exposes has a rule.`);
  }
  // Verbatim from the gateway. "secret missing" and "unreachable" are what an operator
  // most needs here, and they are exactly the states that otherwise arrive as an empty
  // picker with no explanation.
  if (status) parts.push(`The gateway says: ${status}`);
  if (unnameable) {
    // Left out by the gateway's push or `inventory._clean_tools` because no rule
    // could name the tool or because the server listed more than the per-server
    // limit. Counted rather than passed over, so the list can say it is showing
    // fewer tools than the server has.
    parts.push(`${unnameable} tool${unnameable === 1 ? "" : "s"} `
             + `${unnameable === 1 ? "was" : "were"} not listed (the name could not `
             + `be written as a rule, or the server listed more than the limit).`);
  }
  const reshaped = ruled.filter(r => r.argsChanged).map(r => r.tool);
  if (reshaped.length) {
    parts.push(`The arguments of ${reshaped.join(", ")} changed since the control `
             + `plane started, and a rule covers whatever they now accept.`);
  }
  if (absent.length) {
    parts.push(`${absent.length} rule${absent.length === 1 ? "" : "s"} below `
             + `name${absent.length === 1 ? "s" : ""} a tool `
             + (unnameable
               ? `that is not in this list, which is incomplete, so whether ${name} `
                 + `offers it is unknown: `
               : `${name} did not offer: `)
             + `${absent.join(", ")}.`);
  }
  return { server: name, known: Boolean(entry), enumerated, names: exposed.slice(),
           unruled, ruled, absent, unnameable, status,
           seenAt: entry ? Number(entry.seen_at) || null : null,
           note: parts.join(" ") };
}

// Which tool the picker shows, and who chose it: `{ tool, origin }`. The origin is
// "operator" (a change event on the tool select), "page" (a default drawn with the
// rules known) or "provisional" (one drawn before they were, when every tool looks
// unruled whatever the rules say, so it must not count as a default at all).
//
// An operator's pick is kept while the server offers it. A page default is kept while
// it is still unruled, so an inventory push or a revoke never moves it between denied
// tools under an operator reading the preview; once it is ruled it moves on. A
// provisional one is replaced by the first render that has the rules, which is what
// keeps the order the load's reads answer in from deciding the tool. Otherwise the
// first unruled tool, the one the grouping puts first; with none, the first ruled one,
// so a page default sits on a ruled tool only when the server has no unruled tool left.
export function toolPick(choices, current, origin, rulesKnown) {
  const unruled = choices.unruled.map(r => r.tool);
  if (origin === "operator" && choices.names.includes(current)) {
    return { tool: current, origin };
  }
  if (origin === "page" && unruled.includes(current)) return { tool: current, origin };
  const fallback = unruled[0] ?? (choices.ruled[0] ? choices.ruled[0].tool : "");
  return { tool: fallback, origin: rulesKnown ? "page" : "provisional" };
}

// The rows of the tool rules table: the rules of the server picked in the form above
// it, and no other, in the order `/api/mcp/rules` gives them. `total` counts every
// rule loaded, and `label`, the heading's count, adds "of M" whenever the rows are not
// all of them, so the count never reads as the whole policy when it is one server's.
// It is empty until the rules have loaded: "none" would be a claim about the policy.
export function toolRulesShown(rules, server) {
  const all = rules || [];
  const rows = all.filter(r => r && r.server === server);
  const total = all.length;
  const n = `${rows.length} rule${rows.length === 1 ? "" : "s"}`;
  const label = !rules ? ""
    : total === 0 ? "· none"
    : rows.length === total ? `· ${n}` : `· ${n} of ${total}`;
  return { rows, total, label };
}

// What "add rule" is about to write. A deliberately partial mirror of the backend's
// validation, the same division of labour createPreview follows: this EXPLAINS, the
// backend REFUSES. Only the conflict and the no-op are mirrored — both because the fix
// is on screen already — and the tool-name charset is left to the backend's `detail`
// rather than copied into a second grammar that could drift.
//
// It takes no inventory, because the name can only have come FROM the inventory: the
// form offers a picker and nothing else. There is deliberately no check for "a tool
// the server never claimed", since the UI cannot produce one — see the note on the
// form in index.html for why that path was closed rather than warned about.
export function toolRulePreview(server, tool, action, rules) {
  const s = (server || "").trim();
  const t = (tool || "").trim();
  // Defaults to the SAFEST of the three when the action is somehow absent, the same
  // way createPreview defaults to `block`: previewing a deny where an allow was meant
  // is caught by the operator, and the reverse is what this step exists to prevent.
  const verb = toolRank(action) < 0 ? "deny" : action;
  const base = { ok: false, server: s, tool: t, action: verb, danger: false,
                 existing: null, conflict: false, redundant: false, text: "" };
  if (!s) return { ...base, text: "Pick the server whose tool this rule decides for." };
  if (!t) return { ...base, text: "" };
  const existing = (rules || []).find(r => r && r.server === s && r.tool === t) || null;
  if (existing) {
    const same = existing.action === verb;
    return { ...base, existing: existing.action, conflict: !same, redundant: same,
             text: same
               ? `${t} on ${s} already ${toolVerb(verb)}. Nothing to add.`
               : `${t} on ${s} already ${toolVerb(existing.action)}, and nothing ADDED `
                 + `here replaces a rule. Move it in the table below, or revoke it `
                 + `first.` };
  }
  const consequence = verb === "allow"
    ? `The agent may call ${t} on ${s}, and the call runs with no hold and no click.`
    : verb === "ask"
      ? `A call to ${t} on ${s} is put to you before it runs; until you answer, it has `
        + `not run.`
      : `Calls to ${t} on ${s} are refused. An unconfigured tool is refused too — what `
        + `this adds is the record that a human looked and said no.`;
  return { ...base, ok: true,
           // Only `allow` loosens from the default here. `ask` and `deny` both leave a
           // call unable to proceed on its own, so neither grants anything a missing
           // rule did not already withhold.
           danger: verb === "allow",
           text: rules ? consequence
             : `The tool rules have not loaded, so whether ${t} on ${s} already has a `
               + `rule is unknown. If it has one, nothing added here replaces it. If it `
               + `has none: ${consequence}` };
}

// What the line under the add form shows: the last submit's notice while it stands,
// and with it, always, the sentence the button would write now. The add has no confirm
// because that sentence is on screen before the click; after an add the picker can move
// on to another tool, so a notice standing alone would leave the button writing a rule
// nobody was shown. Flagged if either half is.
export function toolPreviewShown(notice, preview) {
  return {
    text: [notice ? notice.text : "", preview.text].filter(Boolean).join(" "),
    wild: Boolean((notice && notice.bad) || preview.danger),
  };
}

// What moving a rule between deny, ask and allow is about to do.
//
// The TRANSITION, not the end state — the same distinction editPreview draws for
// egress, and for the same reason: "allow" describes a row, "denies now, will allow"
// describes what changes about the world.
export function toolEditPreview(rule, action) {
  const verb = toolRank(action) < 0 ? "deny" : action;
  const was = (rule && rule.action) || "";
  const base = { ok: false, action: verb, was, danger: false, unchanged: false,
                 server: (rule && rule.server) || "", tool: (rule && rule.tool) || "",
                 text: "" };
  if (!rule) {
    // The row went away under the button — revoked in another tab. Said out loud
    // rather than left as a click that silently does nothing.
    return { ...base,
             text: "That rule is no longer in the table; it may have been revoked "
                 + "elsewhere." };
  }
  if (was === verb) {
    return { ...base, unchanged: true,
             text: `${base.tool} on ${base.server} already ${toolVerb(verb)}.` };
  }
  return { ...base, ok: true, danger: toolRank(verb) > toolRank(was),
           text: `${base.tool} on ${base.server} ${toolVerb(was)} now; it will `
               + `${verb} instead.` };
}

// Run then ask on an `ask` rule's row: whether the row offers it (`shown`, only under
// `ask`), whether the operator's flag is on, and whether it is INERT — on, but the
// server does not flag the tool readOnlyHint, or nobody has asked it yet, so every call
// is a plain ask (the control plane reads the hint at each call: api_tool._runs_first).
// `label` is what the action cell adds, `button` the toggle's text, `next` the flag the
// toggle sends.
export function runFirstState(rule, entry) {
  if (!rule || rule.action !== "ask") {
    return { shown: false, on: false, inert: false, next: false, label: "", button: "" };
  }
  const on = rule.run_first === true;
  const readOnly = Boolean(entry && (entry.read_only || []).includes(rule.tool));
  const inert = on && !readOnly;
  return { shown: true, on, inert, next: !on,
           label: !on ? "" : inert ? "runs first: inert, not flagged read-only"
                                   : "runs first",
           button: on ? "→ ask first" : "→ run first" };
}

// What the toggle is about to do, for its confirm. Turning it ON is the widening
// direction: a call is then made before anyone is asked, and has its effects whatever
// the answer, so the text says so; `danger` asks for the confirm. Turning it off only
// stops that.
export function runFirstPreview(rule, entry) {
  const state = runFirstState(rule, entry);
  const t = (rule && rule.tool) || "";
  const s = (rule && rule.server) || "";
  if (!state.shown) return { ok: false, danger: false, text: "" };
  if (!state.next) {
    return { ok: true, danger: false,
             text: `A call to ${t} on ${s} will again be put to you before it runs.` };
  }
  const readOnly = Boolean(entry && (entry.read_only || []).includes(t));
  return { ok: true, danger: true,
           text: `A call to ${t} on ${s} will be made BEFORE you are asked, and its `
             + `result shown on the card: Allow releases it to the agent, Deny discards `
             + `it. The call has its effects either way, even when you deny: a message `
             + `marked read, an entry in the vendor's access log, rate limit spent.`
             + (readOnly ? ""
                : ` ${s} does not flag ${t} read-only, so until it does every call `
                  + `stays a plain ask.`) };
}

// What revoking a tool rule does — which is narrow, always, whatever the rule said.
//
// That is the one place this differs from revoking an egress rule, and the difference
// is worth its own function rather than a reworded copy: removing an egress BLOCK
// returns a host to being held, and therefore to being approvable by someone who never
// knew it had been refused. Removing a tool rule returns the tool to unconfigured,
// which DENIES. So the dangerous direction that revokePreview has to warn about does
// not exist here.
export function toolRevokePreview(rule) {
  const tool = (rule && rule.tool) || "";
  const server = (rule && rule.server) || "";
  const was = (rule && rule.action) || "";
  if (was === "deny") {
    // The one case where revoking changes nothing the gateway will do, so the sentence
    // has to be about the RECORD instead — "reviewed and refused" becoming "never
    // looked at" is the whole difference an explicit deny row exists to carry.
    return { danger: false, tool, server, was,
             text: `${tool} on ${server} is denied either way. Removing the rule only `
                 + `removes the record that a human decided it, and it will read as `
                 + `never looked at.` };
  }
  return { danger: false, tool, server, was,
           text: `${tool} on ${server} will no longer ${toolUndo(was)}. With no rule it `
               + `is denied, so this can only take capability away.` };
}

// ── pinned allows: an `ask` answered in advance ──────────────────────────────

// A pin set as the operator reads it: the stored canonical JSON, never a parsed copy,
// with EVERY non-ASCII character spelled out. Stricter than a payload, where only the
// invisible ones are (`payloadHazards`), because a pin value is an identifier and not
// prose. U+0430 CYRILLIC SMALL LETTER A in a pinned `owner` looks exactly like the Latin
// one, and here it means the pin answers calls for a different owner than the one on
// screen.
export function pinText(pinsJson) {
  const raw = typeof pinsJson === "string" ? pinsJson : "";
  const text = escapeNonAscii(raw);
  return { text, escaped: text !== raw };
}

// A pin's expiry as its cell in the Tools tab: "never" for a permanent pin, and for a
// timed one the lease countdown, read from the pin's own absolute deadline. `lapsed`
// means the row should be asked about (`pinLapsesDue`).
export function pinExpiry(expiresAt, nowMs) {
  if (tsSeconds(expiresAt) === null) {
    return { text: "never", urgent: false, lapsed: false, timed: false };
  }
  const left = leaseRemaining(expiresAt, nowMs);
  return { ...leaseCountdown(left), lapsed: left === 0, timed: true };
}

// Nothing polls the pins table, so a row that lapses on screen asks for it. Not once
// only: with the browser's clock ahead of the control plane's, the backend still lists
// a pin this page reads as lapsed, and a single refetch would leave the row at "0s"
// until something else redraws. Not every tick either, which would make the tick a
// poll. So a lapsed row asks again this often, for as long as the skew lasts.
export const PIN_LAPSE_RETRY_MS = 5000;

// The keys of the lapsed cells due a refetch now: never asked about, or last asked
// `PIN_LAPSE_RETRY_MS` ago or more. `cells` are `{ key, lapsed }`, the key naming a pin
// and its deadline, so an id reused under a new deadline counts as a new row; `asked`
// maps a key to when it was last asked about.
export function pinLapsesDue(cells, asked, nowMs) {
  return cells.filter(c => c.lapsed).map(c => c.key)
    .filter(key => !asked.has(key) || nowMs - asked.get(key) >= PIN_LAPSE_RETRY_MS);
}

// Which sandboxes a pin answers, as its row says it: a timed pin only the one whose card
// it was made from, by the prefix that sandbox printed at boot (`sandbox_prefix`, which
// is all of the id api_mcp.api_mcp_pins serves), and a permanent one every sandbox.
export function pinReach(pin) {
  return pin && pin.sandbox_prefix ? `sandbox ${pin.sandbox_prefix} only`
    : "every sandbox";
}

// Whether a pin decides anything now, and if not, which condition fails. `decides` is
// the backend's (api_mcp.api_mcp_pins), so this only NAMES the reason, and the order
// follows `policy._decide_tool`: a row that is not a pin set or is bound to no
// arguments, then the rule, then the server. `schema_moved` is the inventory's word
// that the tool's arguments changed after the pin was made, which the decision reads
// per call: the gateway's next calls are made under the new ones.
export function pinState(pin) {
  const tool = (pin && pin.tool) || "";
  const server = (pin && pin.server) || "";
  if (pin && pin.decides && pin.schema_moved) {
    return { live: false, text: `the arguments of ${tool} changed after this was `
                              + "pinned, so its calls get a card until it is pinned "
                              + "again from one" };
  }
  if (pin && pin.decides) {
    return { live: true, text: "answers the calls that carry these values" };
  }
  if (!pin || !pin.pins) {
    return { live: false, text: "not a pin set this control plane can read, so it "
                              + "decides nothing" };
  }
  if (pin.bound === false) {
    return { live: false, text: `made under no record of the arguments of ${tool}, `
                              + "so it decides nothing" };
  }
  if (!pin.rule) {
    return { live: false, text: `${tool} has no rule, so it is denied and this `
                              + `decides nothing` };
  }
  if (pin.rule !== "ask") {
    return { live: false, text: `the rule ${toolVerb(pin.rule)} ${tool}, and a pin `
                              + `decides only while it asks` };
  }
  return { live: false, text: `${server} is disabled, so this decides nothing` };
}

// Whether a server's recorded credential expiry is valid, expired, unusable, absent, or
// unknown (no inventory entry or no credential object). Pure, for the servers table
// and tool ask cards.
export function credentialState(entry, nowMs) {
  if (!entry || typeof entry !== "object" || !entry.credential
      || typeof entry.credential !== "object" || Array.isArray(entry.credential)) {
    return { state: "unknown", text: "unknown", expiresAt: null };
  }
  const cred = entry.credential;
  if (cred.unusable === true) {
    return { state: "unusable", text: "unusable record", expiresAt: null };
  }
  if (cred.expires_at === null || cred.expires_at === undefined) {
    return { state: "none", text: "none recorded", expiresAt: null };
  }
  const ts = typeof cred.expires_at === "number" ? tsSeconds(cred.expires_at) : null;
  if (ts === null) {
    return { state: "unusable", text: "unusable record", expiresAt: null };
  }
  const stamp = fmtStamp(ts);
  if (!stamp) {
    return { state: "unusable", text: "unusable record", expiresAt: null };
  }
  if (ts * 1000 <= nowMs) {
    return { state: "expired", text: `expired ${stamp}`, expiresAt: ts };
  }
  return { state: "valid", text: `expires ${stamp}`, expiresAt: ts };
}

// ── the Tools tab ────────────────────────────────────────────────────────────
// The DOM half of this surface, wired by `mountMcp`, which `start()` calls. The
// elements are looked up there rather than at import, so the node tests can still
// import this file with no DOM.

export function mountMcp() {
  mountServers();
  mountToolPolicy();
  mountPins();
}

// ── MCP servers: the table and its form ──────────────────────────────────────
// Which of the running servers the gateway may dial. Nothing here starts a
// container and nothing here grants: a registration lands disabled, and an enabled
// server with no tool rules still denies every call.
let serversBody, serversEmpty, serverForm, serverName, serverAuth, serverHeader,
    serverTemplate, serverPort, serverPath, serverPreviewEl, serverAdd, serverCancel;
let serversFailed = false;
const askServers = answerOrder();
const serversByName = new Map();
// The server being edited, or null for the register form. The same form for both,
// for the reason the egress rule form is shared: same fields, same checks.
let editingServer = null;
// True while a save is on the wire, so a re-render cannot turn Save back on.
let serverSaving = false;

const authFields = () =>
  serverDescriptor(serverAuth.value, serverHeader.value, serverTemplate.value);
const endpointFields = () => serverEndpoint(serverPort.value, serverPath.value);

// Looked up on every render rather than captured on entry. The list is not polled,
// so a save fetches it again first (`submitServerEdit`): that is what notices a
// change made in another tab before the confirm, and the backend refuses one made
// while it was open (`serverExpected`).
const currentServerPreview = () => (editingServer === null
  ? serverPreview(serverName.value, authFields(), endpointFields())
  : serverEditPreview(serversByName.get(editingServer), authFields(),
                      endpointFields()));

function renderServerPreview() {
  const custom = serverAuth.value === "custom";
  serverHeader.hidden = !custom;
  serverTemplate.hidden = !custom;
  const p = currentServerPreview();
  if (editingServer !== null) serverAdd.disabled = serverSaving || !p.ok;
  serverPreviewEl.textContent = p.text;
}

function enterServerEdit(row) {
  editingServer = row.server;
  // The name is shown but LOCKED: it is the container dialled, the secret's filename
  // and the key every tool rule points at, so changing it is revoke-and-register.
  serverName.value = row.server;
  serverName.readOnly = true;
  const preset = serverPreset(row.auth);
  serverAuth.value = preset.kind;
  serverHeader.value = preset.header;
  serverTemplate.value = preset.template;
  serverPort.value = String((row.endpoint || {}).port ?? "");
  serverPath.value = (row.endpoint || {}).path ?? "";
  serverAdd.textContent = "save changes";
  serverCancel.hidden = false;
  renderServerPreview();
  serverPort.focus();
}

function leaveServerEdit() {
  editingServer = null;
  serverName.readOnly = false;
  serverName.value = "";
  serverAuth.value = "none";
  serverHeader.value = "";
  serverTemplate.value = "";
  serverPort.value = "8082";
  serverPath.value = "/mcp";
  serverAdd.textContent = "register";
  serverAdd.disabled = false;
  serverCancel.hidden = true;
  renderServerPreview();
}

function renderServers(rows) {
  serversByName.clear();
  serversBody.replaceChildren();
  for (const row of rows) {
    serversByName.set(row.server, row);
    const tr = document.createElement("tr");
    const cell = text => {
      const td = document.createElement("td");
      td.textContent = text;
      tr.appendChild(td);
      return td;
    };
    cell(row.server);
    cell(row.enabled ? "enabled" : "disabled");
    cell(row.endpoint ? `:${row.endpoint.port}${row.endpoint.path}` : "");
    cell(row.auth && row.auth.type === "header"
           ? `${row.auth.header}: ${row.auth.template}` : "none");
    const cred = credentialState(inventory[row.server], Date.now());
    const credTd = cell(cred.text);
    credTd.dataset.credServer = row.server;
    credTd.className = `cred-${cred.state}`;
    cell(String(row.tool_rules));
    const actions = document.createElement("td");
    for (const [cls, label] of [["edit", "edit"],
                                ["toggle", row.enabled ? "disable" : "enable"],
                                ["revoke", "revoke"]]) {
      const b = document.createElement("button");
      b.className = cls;
      b.dataset.server = row.server;
      b.textContent = label;
      actions.appendChild(b);
    }
    tr.appendChild(actions);
    serversBody.appendChild(tr);
  }
  document.getElementById("servercount").textContent =
    rows.length ? `${rows.length} registered` : "";
  serversEmpty.hidden = !(serversFailed || rows.length === 0);
  serversEmpty.textContent = serversFailed
    ? "This list did not refresh — the control plane did not answer. What is shown " +
      "may no longer be what the gateway is dialling."
    : (rows.length ? "" :
       "No servers registered, so the gateway dials nothing. Register the container " +
       "name declared in mcp-servers.yml, or in a project of your own for a server " +
       "outside the catalogue.");
  // The tool-policy picker below reads THIS map for its server list, and the tool
  // rules table shows the rules of the server that list has selected. The refreshes
  // race on load — so both are redrawn here rather than left to wait for whichever
  // poll happens to run next. Without it, arriving before the servers did leaves a
  // form that says nothing is registered after everything is, over an empty table.
  renderToolPolicy();
  if (editingServer !== null) renderServerPreview();
}

export async function refreshServers() {
  const overtaken = askServers();
  try {
    const res = await fetch("/api/mcp/servers");
    // `res.ok` first, for the reason refreshRules checks it: a 4xx body that parses
    // would render as an empty but SUCCESSFUL list — "no servers registered" is a
    // sentence this page must not say when it simply failed to ask.
    if (!res.ok) throw new Error(String(res.status));
    const rows = await res.json();
    if (overtaken()) return;
    serversFailed = false;
    renderServers(rows);
  } catch (e) {
    if (overtaken()) return;
    serversFailed = true;
    renderServers([...serversByName.values()]);
  }
}

// The current state of one server, fetched rather than remembered: the list is not
// polled, so what this page holds may predate a change made in another tab, and an
// edit made against the old copy is refused. When a later read overtook this one,
// what stands is that read's answer or failure, the newer of the two.
// Null, after an alert, when the list could not be fetched or the server is gone.
async function freshServer(server) {
  await refreshServers();
  if (serversFailed) {
    window.alert("Could not reach the control plane, so nothing was changed.");
    return null;
  }
  const row = serversByName.get(server);
  if (!row) window.alert(`${server} is no longer registered; nothing was changed.`);
  return row || null;
}

// The edit half of that submit: the confirm names the transition against the
// server as it is now, and success leaves edit mode.
async function submitServerEdit() {
  const server = editingServer;
  serverSaving = true;
  serverAdd.disabled = true;
  try {
    const row = await freshServer(server);
    // The form may have moved to another server, or been cancelled, while the fetch
    // was out. Its fields are no longer about `server` then, so nothing is sent.
    if (editingServer !== server) return;
    // The preview is rebuilt from the fresh row; if that changed what saving would
    // do, the operator reads the new preview instead of confirming the old one.
    const p = currentServerPreview();
    if (!row || !p.ok ||
        !window.confirm(`${p.text}\n\nSave this change to ${row.server}?`)) return;
    const res = await fetch(`/api/mcp/servers/${encodeURIComponent(server)}/edit`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(serverSaveBody(row, authFields(), endpointFields())) });
    const answer = await res.json().catch(() => ({}));
    if (!res.ok || !answer.ok) {
      window.alert(`Could not save: ${answer.detail || res.status}`);
      refreshServers();
      return;
    }
    // Only if the form is still on this server: an edit opened on another row while
    // this was in flight is the operator's newer intent.
    if (editingServer === server) leaveServerEdit();
    refreshServers();
  } catch (e) {
    window.alert("Could not save: the control plane is unreachable.");
  } finally {
    serverSaving = false;
    renderServerPreview();
  }
}

function mountServers() {
  serversBody = document.getElementById("servers");
  serversEmpty = document.getElementById("servers-empty");
  serverForm = document.getElementById("server-form");
  serverName = document.getElementById("server-name");
  serverAuth = document.getElementById("server-auth");
  serverHeader = document.getElementById("server-header");
  serverTemplate = document.getElementById("server-template");
  serverPort = document.getElementById("server-port");
  serverPath = document.getElementById("server-path");
  serverPreviewEl = document.getElementById("server-preview");
  serverAdd = document.getElementById("server-add");
  serverCancel = document.getElementById("server-cancel");

  serverAuth.addEventListener("change", renderServerPreview);
  serverName.addEventListener("input", renderServerPreview);
  serverHeader.addEventListener("input", renderServerPreview);
  serverTemplate.addEventListener("input", renderServerPreview);
  serverPort.addEventListener("input", renderServerPreview);
  serverPath.addEventListener("input", renderServerPreview);
  // Nothing has been sent, so there is nothing to undo and no confirm to ask for.
  serverCancel.addEventListener("click", leaveServerEdit);

  serverForm.addEventListener("submit", async ev => {
    ev.preventDefault();
    if (editingServer !== null) {
      await submitServerEdit();
      return;
    }
    const name = serverName.value.trim();
    if (!SERVER_NAME_RE.test(name)) return;
    const body = JSON.stringify(
      Object.assign({ server: name }, authFields(), endpointFields()));
    try {
      const res = await fetch("/api/mcp/servers", {
        method: "POST", headers: { "Content-Type": "application/json" }, body });
      const answer = await res.json().catch(() => ({}));
      if (!res.ok || !answer.ok) {
        // Verbatim. The refusals here are worth reading rather than collapsing: 409
        // says it is already registered and points at edit, and 400 says exactly which
        // half of the descriptor is malformed.
        window.alert(`Could not register: ${answer.detail || res.status}`);
        return;
      }
    } catch (e) {
      window.alert("Could not register: the control plane is unreachable.");
      return;
    }
    serverName.value = "";
    renderServerPreview();
    refreshServers();
  });

  serversBody.addEventListener("click", async ev => {
    const editBtn = ev.target.closest("button.edit");
    if (editBtn) {
      const editRow = serversByName.get(editBtn.dataset.server);
      if (editRow) enterServerEdit(editRow);
      return;
    }
    const btn = ev.target.closest("button.toggle, button.revoke");
    if (!btn) return;
    let row = serversByName.get(btn.dataset.server);
    if (!row) return;
    const name = encodeURIComponent(row.server);
    const revoking = btn.classList.contains("revoke");
    // What the button SAID, which is the operator's intent.
    const enable = !row.enabled;
    const disabling = !revoking && !enable;
    if (revoking &&
        !window.confirm(
          `Revoke ${row.server}? The gateway stops dialling it, after one request ` +
          `ending any session it kept. Its tool rules are ` +
          `not deleted — the backend refuses this while any still name it.`)) {
      return;
    }
    btn.disabled = true;
    // Enabling widens and asks no confirm, so it sends the row that was clicked: a server
    // reconfigured since (`serverExpected`'s fields) is refused, never enabled at an
    // endpoint or auth the operator has not seen.
    // Disabling narrows, so a stale row must not stop it, nor write its old
    // configuration back: it sends the server as it is now.
    if (disabling) {
      row = await freshServer(row.server);
      if (!row) return;
    }
    try {
      const res = revoking
        ? await fetch(`/api/mcp/servers/${name}/revoke`, { method: "POST" })
        // The descriptor is ECHOED BACK, and it has to be. `ServerEditRequest` takes
        // the TARGET state with `auth_type` defaulting to "none", so an edit carrying
        // only `enabled` would silently strip a server's auth — the next enumeration
        // would send no credential and the 401 would read like a policy problem.
        : await fetch(`/api/mcp/servers/${name}/edit`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify(serverEditBody(row, enable)) });
      const answer = await res.json().catch(() => ({}));
      if (!res.ok || !answer.ok) {
        // 409 on revoke is the one an operator most needs to read: it names how many
        // rules still point at the server and tells them to disable instead.
        window.alert(`Could not ${revoking ? "revoke" : "update"}: ` +
                     `${answer.detail || res.status}`);
        btn.disabled = false;
        // The refusal may be that the server moved (409), so show what it is now.
        refreshServers();
        return;
      }
    } catch (e) {
      window.alert("Could not reach the control plane.");
      btn.disabled = false;
      return;
    }
    refreshServers();
    // A pin on a disabled server decides nothing, so the pins read differently now.
    refreshToolPins();
  });
}

// ── tool policy: the table and its form ──────────────────────────────────────
// The half of this view that actually decides. The servers table above says which
// servers the gateway may dial; this says what may be called on them, and until a
// row exists here an enabled server with a working credential still answers nothing.
let toolRulesBody, toolRulesEmpty, toolRuleForm, toolRuleServer, toolRuleTool,
    toolRuleAction, toolRuleAdd, toolRuleNote, toolRulePreviewEl, toolRuleCountEl;

// Null until the first good answer, so "not loaded" never reads as "no rules".
let toolRules = null;
let toolRulesById = new Map();
let toolRulesFailed = false;
const askToolRules = answerOrder();
let toolRulesLoaded = false;
let inventory = {};
let inventoryFailed = false;
const askInventory = answerOrder();

export function serverCredentialState(server, nowMs) {
  return credentialState(inventory[server] || null, nowMs);
}

function renderServerCredentials() {
  if (!serversBody) return;
  const now = Date.now();
  for (const td of serversBody.querySelectorAll("td[data-cred-server]")) {
    const cred = credentialState(inventory[td.dataset.credServer], now);
    td.textContent = cred.text;
    td.className = `cred-${cred.state}`;
  }
}
// What the last submit came back with, while it stands — the split the egress form
// draws between "what this click would do" and "what the last one did", including the
// refusals this page deliberately does not mirror. Shown beside the preview rather
// than over it, since this form has no confirm (toolPreviewShown).
let toolNotice = null;
// Who chose the tool the picker shows: see toolPick.
let toolOrigin = "provisional";

function renderToolServerOptions() {
  const chosen = toolRuleServer.value;
  const rows = [...serversByName.values()];
  toolRuleServer.replaceChildren();
  for (const row of rows) {
    const opt = document.createElement("option");
    opt.value = row.server;
    // The disabled state rides on the option rather than being left to be read off
    // the table above: a rule written for a server the gateway has stopped dialling
    // decides nothing, and this form is where that is about to happen.
    opt.textContent = row.enabled ? row.server : `${row.server} (disabled)`;
    toolRuleServer.appendChild(opt);
  }
  // Keep the operator's choice across a refresh; otherwise a poll landing mid-edit
  // silently re-points the rule they are composing at another server.
  if (chosen && rows.some(r => r.server === chosen)) toolRuleServer.value = chosen;
}

// The whole tool-policy block, in the one order that is right: the server options
// first, since the table and the picker both read the select's value, and a rebuild
// can change it (servers arriving after the rules, the selected server revoked).
function renderToolPolicy() {
  renderToolServerOptions();
  renderToolRules();
  renderToolPicker();
}

function renderToolPicker() {
  const choices = toolChoices(toolRuleServer.value, inventory, toolRules);
  const chosen = toolRuleTool.value;
  toolRuleTool.replaceChildren();
  const group = (label, items) => {
    if (!items.length) return;
    const optgroup = document.createElement("optgroup");
    optgroup.label = label;
    for (const item of items) {
      const opt = document.createElement("option");
      opt.value = item.tool;
      // `textContent`, and the whole table below is built the same way: every string
      // here is SERVER-AUTHORED. An escaped template would be correct too, right up
      // until someone edits it — this cannot be got wrong later.
      opt.textContent = item.action
        ? `${item.tool} — ${item.action}${item.readOnly ? ", read-only" : ""}`
          + `${item.argsChanged ? `, ${item.argsChanged}` : ""}`
        : `${item.tool}${item.readOnly ? " — read-only" : ""}`;
      optgroup.appendChild(opt);
    }
    toolRuleTool.appendChild(optgroup);
  };
  // Unruled FIRST, which is the point of the join rather than a sorting preference:
  // those are the tools denied today, and the only ones a new rule can be written
  // for at all. Until the rules have loaded every tool is in this group, and the label
  // says why.
  group(toolRulesLoaded ? "no rule yet — denied" : "rules not loaded",
        choices.unruled);
  group("already ruled", choices.ruled);
  // Keep the operator's choice across a refresh; otherwise an inventory push landing
  // mid-edit silently re-points the rule they are composing at a different tool. A
  // default the page chose is not kept the same way (toolPick).
  const pick = toolPick(choices, chosen, toolOrigin, toolRulesLoaded);
  toolRuleTool.value = pick.tool;
  toolOrigin = pick.origin;
  // Empty because nothing has been reported, which is a state this form cannot write
  // its way out of — there is no free-text path, deliberately (see index.html). The
  // control is disabled rather than left as an empty box that looks clickable.
  toolRuleTool.disabled = choices.names.length === 0;
  // Both of these are facts about this PAGE rather than about a server, which is why
  // they are appended here instead of inside the pure helper — it would have to be
  // told about registration and about polling to say either.
  //
  // With nothing registered, "pick a server" is advice that cannot be taken, and the
  // backend would refuse the rule anyway: it will not write policy about a server
  // nobody registered. Say what to do instead.
  toolRuleNote.textContent = serversByName.size === 0
    ? "No servers are registered, so there is no tool to write a rule about. "
      + "Register one above first."
    : inventoryFailed
      ? `${choices.note} This list did not refresh — the control plane did not `
        + `answer, so what a server exposes may have changed.`
      : choices.note;
  renderToolRulePreview();
}

function renderToolRulePreview() {
  const p = toolRulePreview(toolRuleServer.value, toolRuleTool.value,
                            toolRuleAction.value, toolRules);
  // With no servers registered the backend refuses every rule this form could
  // produce — it will not write policy about a server nobody registered — so the
  // button is off and the note above says why. The same goes for a server that has
  // reported no tools: there is nothing the picker could have selected.
  toolRuleAdd.disabled = !p.ok || serversByName.size === 0 || toolRuleTool.disabled;
  const shown = toolPreviewShown(toolNotice, p);
  toolRulePreviewEl.hidden = !shown.text;
  // Colour is never the only cue here either; the wording carries the direction.
  toolRulePreviewEl.className = "empty" + (shown.wild ? " wild" : "");
  toolRulePreviewEl.textContent = shown.text;
}

function renderToolRules() {
  const server = toolRuleServer.value;
  const { rows, total, label } = toolRulesShown(toolRules, server);
  // Keyed by id so the click handler works from the ROW rather than parsing it back
  // out of the DOM — the same reason the egress table keeps `rulesById`. The drawn
  // rows only, so a button can act only on a rule that is on screen.
  toolRulesById = new Map(rows.map(r => [String(r.id), r]));
  toolRulesBody.replaceChildren();
  for (const row of rows) {
    const tr = document.createElement("tr");
    const cell = (value, cls) => {
      const td = document.createElement("td");
      td.textContent = value;
      if (cls) td.className = cls;
      tr.appendChild(td);
    };
    cell(row.server);
    cell(row.tool);
    const actionCell = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = `tag ${row.action}`;
    tag.textContent = row.action;
    actionCell.appendChild(tag);
    const first = runFirstState(row, inventory[row.server]);
    if (first.label) {
      const note = document.createElement("span");
      note.className = first.inert ? "ts" : "runfirst";
      note.textContent = ` ${first.label}`;
      actionCell.appendChild(note);
    }
    tr.appendChild(actionCell);
    cell(toolExposed(inventory[row.server], row.tool), "ts");
    cell(row.created_at ? fmtStamp(row.created_at) : "", "ts");
    const actions = document.createElement("td");
    // The two actions this rule is NOT, rather than an edit mode: a tool rule's
    // identity is (server, tool) and only the action can change, so promoting one
    // between deny, ask and allow IS the whole edit. A form standing in for the row
    // would be a second place for that to be got wrong.
    for (const target of ["deny", "ask", "allow"]) {
      if (target === row.action) continue;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "edit";
      button.dataset.rule = String(row.id);
      button.dataset.action = target;
      button.textContent = `→ ${target}`;
      actions.appendChild(button);
    }
    if (first.shown) {
      const toggle = document.createElement("button");
      toggle.type = "button";
      toggle.className = "edit runfirst";
      toggle.dataset.rule = String(row.id);
      toggle.dataset.action = row.action;
      toggle.dataset.runFirst = String(first.next);
      toggle.textContent = first.button;
      actions.appendChild(toggle);
    }
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "revoke";
    revoke.dataset.rule = String(row.id);
    revoke.textContent = "revoke";
    actions.appendChild(revoke);
    tr.appendChild(actions);
    toolRulesBody.appendChild(tr);
  }
  toolRuleCountEl.textContent = label;
  renderListStatus(toolRulesEmpty, toolRulesStatus(rows.length, toolRulesFailed,
                                                   toolRulesLoaded, server, total));
}

export async function refreshToolRules() {
  const overtaken = askToolRules();
  try {
    const res = await fetch("/api/mcp/rules");
    // `res.ok` first, for the reason refreshRules checks it: a 4xx body that parsed
    // would render as an empty but SUCCESSFUL policy — and an empty tool policy is a
    // sentence meaning "everything is denied", which must not be said on a failure.
    if (!res.ok) throw new Error(String(res.status));
    const rows = await res.json();
    if (overtaken()) return;
    toolRules = rows;
    toolRulesFailed = false;
    toolRulesLoaded = true;
  } catch (e) {
    if (overtaken()) return;
    // Keeps the rows and SAYS SO. A tool-policy table that quietly stops refreshing
    // misstates what the gateway is letting through, which is the one question this
    // view exists to answer.
    toolRulesFailed = true;
  }
  // The picker reads the full `toolRules`, never the drawn rows, for its join and its
  // conflict check, so a rule that appeared elsewhere shows up there rather than
  // waiting to surface as a 409.
  renderToolPolicy();
}

export async function refreshInventory() {
  const overtaken = askInventory();
  try {
    const res = await fetch("/api/mcp/inventory");
    if (!res.ok) throw new Error(String(res.status));
    const answer = await res.json();
    if (overtaken()) return;
    inventory = answer;
    inventoryFailed = false;
  } catch (e) {
    if (overtaken()) return;
    // The last picture stands. Unlike the rules above, nothing here decides
    // anything — the inventory only adds context — so a failed poll costs accuracy
    // in the picker and in the "exposed" column. The NOTE is where that is said;
    // the column cannot carry it without a fourth value meaning "stale", which
    // would be a distinction nobody could act on differently from "unknown".
    inventoryFailed = true;
  }
  renderServerCredentials();
  renderToolPolicy();
}

function mountToolPolicy() {
  toolRulesBody = document.getElementById("toolrules");
  toolRulesEmpty = document.getElementById("toolrules-empty");
  toolRuleForm = document.getElementById("toolrule-form");
  toolRuleServer = document.getElementById("toolrule-server");
  toolRuleTool = document.getElementById("toolrule-tool");
  toolRuleAction = document.getElementById("toolrule-action");
  toolRuleAdd = document.getElementById("toolrule-add");
  toolRuleNote = document.getElementById("toolrule-note");
  toolRulePreviewEl = document.getElementById("toolrule-preview");
  toolRuleCountEl = document.getElementById("toolrulecount");

  // Any edit invalidates the last submit's verdict — leaving it up would attach a
  // refusal to a rule that is no longer the one on screen. The table follows the
  // server select, so a change redraws it with the picker.
  for (const el of [toolRuleServer, toolRuleAction]) {
    el.addEventListener("change", () => { toolNotice = null; renderToolPolicy(); });
  }
  // The one change that makes the tool the operator's choice.
  toolRuleTool.addEventListener("change", () => {
    toolNotice = null;
    toolOrigin = "operator";
    renderToolPicker();
  });

  toolRuleForm.addEventListener("submit", async ev => {
    // Always, for the reason the egress form gives: `form-action 'none'` in the CSP
    // makes the native submit a fail-closed backstop rather than a broken form.
    ev.preventDefault();
    const p = toolRulePreview(toolRuleServer.value, toolRuleTool.value,
                              toolRuleAction.value, toolRules);
    if (!p.ok) return;
    // NO CONFIRM STEP, and dropping it was a correction rather than a relaxation. The
    // egress form confirms because its pattern is DERIVED — `example.com` and
    // `*.example.com` are different grants and the controls do not say which you picked,
    // so the dialog is the first place the breadth is visible. Nothing here is derived:
    // the server and the tool are chosen from two lists, the action from a third, and
    // `#toolrule-preview` renders this exact sentence live, BEFORE the click. A modal
    // repeating it afterwards asked the operator to read the same text twice and moved
    // the disclosure to the wrong side of the decision.
    //
    // The friction that remains is on the TABLE, where a row action is a single click
    // with no preview beside it, and only when that click widens — see the handler
    // below. Ruling a long tool list is mostly `deny` and `ask`, and neither should cost
    // a dialog.
    toolRuleAdd.disabled = true;
    const sentRule = `${p.action} rule for ${p.tool} on ${p.server}`;
    try {
      const res = await fetch("/api/mcp/rules", {
        method: "POST", headers: { "content-type": "application/json" },
        // Straight off the PREVIEW, never re-read from the controls: what was
        // confirmed has to be what is sent, which is the same single-derivation
        // discipline the egress form follows for its pattern and class.
        body: JSON.stringify({ server: p.server, tool: p.tool, action: p.action }) });
      const body = await res.json().catch(() => ({}));
      if (addAnswerLost(res, body)) {
        toolNotice = maybeAddedNotice(sentRule);
      } else if (!res.ok) {
        // Verbatim. The refusals worth reading rather than collapsing into "failed"
        // are 400 (a tool name this page did not mirror a check for), and 409 — a rule
        // appeared under us, so the table on screen was stale.
        toolNotice = { bad: true,
                       text: `Not added: ${body.detail
                                           || `the control plane answered ${res.status}`}` };
      } else if (body.created === false) {
        // A 200 that wrote nothing, because the same rule arrived between the preview
        // and the click. Reported rather than read as a write.
        toolNotice = { bad: false,
                       text: `${body.tool} on ${body.server} was already a standing `
                           + `${body.action} rule; nothing was written.` };
      } else {
        toolNotice = { bad: false,
                       text: `Added: ${body.tool} on ${body.server} now `
                           + `${body.action}s.` };
      }
    } catch (e) {
      toolNotice = maybeAddedNotice(sentRule);
    }
    toolRuleAdd.disabled = false;
    await refreshToolRules();
    // The servers table counts rules per server, so it is stale the moment this lands.
    refreshServers();
    refreshToolPins();
  });

  // Delegated, because the table is replaced wholesale on every refresh — a handler
  // bound per button would be lost with the row it was bound to.
  toolRulesBody.addEventListener("click", async ev => {
    const btn = ev.target.closest("button.edit, button.revoke");
    if (!btn) return;
    const row = toolRulesById.get(btn.dataset.rule);
    if (!row) return;
    const revoking = btn.classList.contains("revoke");
    // The run-first toggle keeps the action and sends the flag; an action button sends
    // no flag, and the backend clears it when the rule leaves `ask`.
    const toggling = btn.classList.contains("runfirst");
    const p = revoking ? toolRevokePreview(row)
      : toggling ? runFirstPreview(row, inventory[row.server])
      : toolEditPreview(row, btn.dataset.action);
    if (!revoking && !p.ok) return;
    // CONFIRMED ONLY WHEN THE CLICK WIDENS, which `toolEditPreview` already computes as
    // `danger` — `toolRank(to) > toolRank(from)`, so deny→ask counts as well as anything
    // →allow. The direction is the whole criterion: a row button is one click with no
    // preview beside it, so the dialog is this path's only disclosure, and it is worth
    // spending exactly where capability increases.
    //
    // Revoking never asks, and that is not an omission. Removing a tool rule returns the
    // tool to unconfigured, which DENIES — `toolRevokePreview` exists as its own function
    // because this is the one place the tool surface differs from the egress one, where
    // removing a block returns a host to being HELD and therefore to being approvable.
    // Narrowing does not need a guard rail.
    if (!revoking && p.danger
        && !window.confirm(`${p.text}\n\nSave this rule?`)) {
      return;
    }
    btn.disabled = true;
    const id = encodeURIComponent(String(row.id));
    try {
      // Two whole literal paths rather than one built from a ternary, which is the
      // shape the servers handler above uses and not an accident: the relay allowlist
      // is matched against the literal each `fetch` begins with, and a path assembled
      // by concatenation is invisible to the test that holds the two ends together.
      const res = revoking
        ? await fetch(`/api/mcp/rules/${id}/revoke`, { method: "POST" })
        : await fetch(`/api/mcp/rules/${id}/edit`, {
            method: "POST", headers: { "content-type": "application/json" },
            // The row this button was rendered with, so a table older than the rule
            // now holding this id is refused (409) rather than edits that rule.
            body: JSON.stringify({ action: btn.dataset.action,
                                   ...(toggling
                                     ? { run_first: btn.dataset.runFirst === "true" }
                                     : {}),
                                   expected_server: row.server, expected_tool: row.tool,
                                   expected_action: row.action }) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        // 404 and 409 are the ones worth reading: the rule was revoked or changed in
        // another tab, so the table on screen is stale and retrying cannot help.
        window.alert(`Could not ${revoking ? "revoke" : "update"}: ` +
                     `${body.detail || res.status}`);
        btn.disabled = false;
        return;
      }
    } catch (e) {
      window.alert("Could not reach the control plane.");
      btn.disabled = false;
      return;
    }
    await refreshToolRules();
    refreshServers();
    // A pin decides only while its rule asks, so moving the rule moves the pins.
    refreshToolPins();
  });
}

// ── pinned allows: the table ─────────────────────────────────────────────────
// Beside the rules they sit under, and in a table of their own for the reason the
// live leases are not rows of the standing policy: a pin is a narrower allow on top
// of one rule, and a tool can have several.
let toolPinsBody, toolPinsEmpty, toolPinCountEl;
let toolPins = [];
let toolPinsById = new Map();
let toolPinsFailed = false;
const askToolPins = answerOrder();
let toolPinsLoaded = false;
function renderToolPins(rows) {
  toolPinsById = new Map(rows.map(r => [String(r.id), r]));
  toolPinsBody.replaceChildren();
  for (const row of rows) {
    const tr = document.createElement("tr");
    const cell = (value, cls) => {
      const td = document.createElement("td");
      td.textContent = value;
      if (cls) td.className = cls;
      tr.appendChild(td);
      return td;
    };
    cell(row.server);
    cell(row.tool);
    // The values came from an agent's payload, so textContent, as on the card.
    const shown = pinText(row.pins_json);
    const pinnedCell = document.createElement("td");
    const code = document.createElement("code");
    code.textContent = shown.text;
    pinnedCell.appendChild(code);
    if (shown.escaped) {
      const note = document.createElement("div");
      note.className = "note";
      note.textContent = "non-ASCII spelled out";
      pinnedCell.appendChild(note);
    }
    const reach = document.createElement("div");
    reach.className = "note";
    reach.textContent = `answers ${pinReach(row)}`;
    pinnedCell.appendChild(reach);
    tr.appendChild(pinnedCell);
    const state = pinState(row);
    const stateCell = document.createElement("td");
    const tag = document.createElement("span");
    tag.className = `tag ${state.live ? "allow" : "inert"}`;
    tag.textContent = state.live ? "live" : "inert";
    stateCell.append(tag, ` ${state.text}`);
    tr.appendChild(stateCell);
    // `data-expires` lets the one-second tick move it, as in the leases table.
    const left = pinExpiry(row.expires_at, Date.now());
    const leftCell = cell(left.text,
                          left.timed ? `lease-left${left.urgent ? " urgent" : ""}` : "");
    if (left.timed) {
      leftCell.dataset.expires = String(row.expires_at);
      leftCell.dataset.pin = String(row.id);
    }
    cell(row.created_at ? fmtStamp(row.created_at) : "", "ts");
    // Not a revoke-time confirm: taking a pin back only sends its calls to a card.
    const actions = document.createElement("td");
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "revoke";
    revoke.dataset.pin = String(row.id);
    revoke.textContent = "revoke";
    actions.appendChild(revoke);
    tr.appendChild(actions);
    toolPinsBody.appendChild(tr);
  }
  toolPinCountEl.textContent =
    rows.length ? `· ${rows.length} pin${rows.length === 1 ? "" : "s"}` : "· none";
  renderListStatus(toolPinsEmpty,
                   toolPinsStatus(rows.length, toolPinsFailed, toolPinsLoaded));
}

// The expiry cells, as `updateLeaseCountdowns` moves the leases'. The table is
// redrawn only when a lapsed row is due a refetch (`pinLapsesDue`).
const pinLapsesAsked = new Map();
export function updatePinCountdowns() {
  const now = Date.now();
  const cells = [];
  for (const cell of toolPinsBody.querySelectorAll("td.lease-left")) {
    const left = pinExpiry(cell.dataset.expires, now);
    cell.textContent = left.text;
    cell.classList.toggle("urgent", left.urgent);
    cells.push({ key: `${cell.dataset.pin}@${cell.dataset.expires}`,
                 lapsed: left.lapsed });
  }
  // Only the rows on screen are remembered, so the map is no longer than the table.
  const shown = new Set(cells.map(c => c.key));
  for (const key of pinLapsesAsked.keys()) {
    if (!shown.has(key)) pinLapsesAsked.delete(key);
  }
  const due = pinLapsesDue(cells, pinLapsesAsked, now);
  for (const key of due) pinLapsesAsked.set(key, now);
  if (due.length) refreshToolPins();
}

export async function refreshToolPins() {
  const overtaken = askToolPins();
  try {
    const res = await fetch("/api/mcp/pins");
    // `res.ok` first, as for the rules: a refused poll rendered as an empty list
    // would say no call is answered without a card, which is the one thing a
    // failure must not say.
    if (!res.ok) throw new Error(String(res.status));
    const rows = await res.json();
    if (overtaken()) return;
    toolPins = rows;
    toolPinsFailed = false;
    toolPinsLoaded = true;
  } catch (e) {
    if (overtaken()) return;
    toolPinsFailed = true;
  }
  renderToolPins(toolPins);
}

function mountPins() {
  toolPinsBody = document.getElementById("toolpins");
  toolPinsEmpty = document.getElementById("toolpins-empty");
  toolPinCountEl = document.getElementById("toolpincount");

  toolPinsBody.addEventListener("click", async ev => {
    const btn = ev.target.closest("button.revoke");
    if (!btn) return;
    const row = toolPinsById.get(btn.dataset.pin);
    if (!row) return;
    btn.disabled = true;
    const id = encodeURIComponent(String(row.id));
    try {
      const res = await fetch(`/api/mcp/pins/${id}/revoke`, { method: "POST" });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.ok) {
        // A 404 is the ordinary race, as for a lease: the pin was revoked elsewhere,
        // or lapsed and was swept, after this table was drawn.
        window.alert(res.status === 404
          ? "That pin is already gone — it was revoked elsewhere, or expired."
          : `Could not revoke: ${body.detail || res.status}`);
        btn.disabled = false;
        refreshToolPins();
        return;
      }
    } catch (e) {
      window.alert("Could not reach the control plane.");
      btn.disabled = false;
      return;
    }
    refreshToolPins();
  });
}
