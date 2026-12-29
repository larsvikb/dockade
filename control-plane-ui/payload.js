// SPDX-License-Identifier: Apache-2.0
/* What an agent wrote, as an approval card shows it. On an egress card that is the
 * requested URL, cut when long (`urlDisclosure`). The rest is a tool card's payload,
 * from the JSON text the gateway sent to what the operator reads: the summary line, the
 * nesting check shared with held results (`nestingDepth`, `RESULT_DEPTH_MAX`), the
 * indented and coloured pieces, the layout check for held JSON results
 * (`resultLayout`), and the invisible-character check that decides whether the escaped
 * form is shown first. The same check words the result a call run before its card
 * returned (`resultDisclosure`).
 *
 * Nothing here touches the DOM at import — `renderPayload` fills the element it is
 * handed — so the unit tests can import this file under node
 * (tests/test_control_plane_ui_js.py).
 */
import { escapeNonAscii, isHidden, NON_ASCII_RE } from "./escape.js";

// Deepest `{`/`[` nesting outside string literals, walking as payloadTokens walks:
// escapes skipped, an unclosed string runs to the end, and a closing bracket never
// takes the count below zero. It never parses. It counts brackets rather than drawn
// indent — `{}` and an inline array each count as a level — so callers agree on
// depth regardless of how a container is drawn.
export function nestingDepth(text) {
  const src = typeof text === "string" ? text : "";
  let depth = 0, max = 0, inString = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (inString) {
      if (ch === "\\") i++;
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth++;
      if (depth > max) max = depth;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    }
  }
  return max;
}

// The summary line above a tool ask's arguments, and whether the card indents them.
// The payload always starts open: the box's max-height (`.payload pre` in index.html)
// is what keeps a long one from pushing the rest of the queue off screen, and a fold
// on top of it cost a click on every review. The byte count says how much there is to
// scroll through. Past RESULT_DEPTH_MAX levels of nesting the arguments stay as sent,
// with neither indentation nor `↵` breaks, and the summary says so.
export function payloadDisclosure(argsJson) {
  const text = typeof argsJson === "string" ? argsJson : "";
  const bytes = text.length;
  const indented = nestingDepth(text) <= RESULT_DEPTH_MAX;
  const summary = `arguments · ${bytes} bytes`
    + (indented ? "" : ` · nested past ${RESULT_DEPTH_MAX} levels, shown as sent`);
  return { bytes, indented, summary };
}

// How much of a requested URL an egress card's meta line shows, in code points.
export const URL_SHOWN_MAX = 200;

// A requested URL as an egress card shows it: the text for the meta line and, when that
// is a cut, the summary of the fold holding the whole. The count is of the URL as the
// proxy sent it: the proxy cuts a very long one first, and its note saying so is not
// looked for, since a requested URL could carry the same words. Cut by code point, so an
// emoji is never halved.
export function urlDisclosure(url) {
  const points = Array.from(typeof url === "string" ? url : "");
  if (points.length <= URL_SHOWN_MAX) return { shown: points.join(""), summary: null };
  return { shown: points.slice(0, URL_SHOWN_MAX).join("") + "…",
           summary: `URL as the proxy sent it · ${points.length} characters` };
}

// The payload one line per field, indented by depth. WHITESPACE ONLY, added outside
// string literals: strip it and the canonical bytes come back exactly. It walks the
// text rather than parsing it, because a JSON.parse/stringify round trip is the
// prettifier control-plane-ui/DESIGN.md forbids — it rounds integers past 2^53,
// moves integer-like keys to the front and decodes `\u` escapes.
//
// With `breaks`, the one exception: a `\n` inside a string becomes `↵` and a line
// break, continuing one level deeper than the string's key so it cannot line up
// with a field. Every other escape stays spelled out.
//
// An array of plain values short enough to read at a glance stays on one line.
//
// Returned as `[kind, text]` pieces so the card can colour them: key, string,
// escape, mark (the `↵`), value (numbers and true/false/null), punct, space. The
// pieces joined are indentPayload's string, so colouring cannot change the text.
export function payloadTokens(argsJson, { breaks = false } = {}) {
  const text = typeof argsJson === "string" ? argsJson : "";
  const tokens = [];
  const push = (kind, piece) => {
    const last = tokens[tokens.length - 1];
    if (last && last[0] === kind) last[1] += piece;
    else tokens.push([kind, piece]);
  };
  let depth = 0, flat = false;
  const newline = () => "\n" + "  ".repeat(depth);
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      i = pushString(text, i, depth, breaks, push);
    } else if (ch === "{" && text[i + 1] === "}") {
      push("punct", "{}");
      i++;
    } else if (ch === "[" && isInlineArray(text, i, breaks)) {
      push("punct", ch);
      flat = true;
    } else if (ch === "{" || ch === "[") {
      depth++;
      push("punct", ch);
      push("space", newline());
    } else if (ch === "]" && flat) {
      push("punct", ch);
      flat = false;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
      push("space", newline());
      push("punct", ch);
    } else if (ch === ",") {
      push("punct", ch);
      push("space", flat ? " " : newline());
    } else if (ch === ":") {
      push("punct", ch);
      push("space", " ");
    } else {
      let j = i;
      while (j + 1 < text.length && !'"{}[],:'.includes(text[j + 1])) j++;
      push("value", text.slice(i, j + 1));
      i = j;
    }
  }
  return tokens;
}

// One string literal, from its opening quote; returns the index of its closing one.
// A string is a key when a `:` follows it — the canonical form has no space between.
function pushString(text, start, depth, breaks, push) {
  let end = start + 1;
  while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
  end = Math.min(end, text.length);
  const kind = text[end + 1] === ":" ? "key" : "string";
  push(kind, '"');
  for (let i = start + 1; i < end; i++) {
    if (text[i] !== "\\") {
      push(kind, text[i]);
    } else if (breaks && text[i + 1] === "n") {
      push("mark", "↵");
      push("space", "\n" + "  ".repeat(depth + 1));
      i++;
    } else {
      const escape = text.slice(i, i + (text[i + 1] === "u" ? 6 : 2));
      push("escape", escape);
      i += escape.length - 1;
    }
  }
  if (end < text.length) push(kind, '"');
  return end;
}

// Maximum container nesting depth `resultLayout` and `payloadDisclosure` indent.
// Each line indents by 2 * depth spaces (so worst-case length is lines * depth,
// roughly 4096 * depth); deeper payloads and results stay as sent so deep nesting
// cannot blow up the card's DOM.
export const RESULT_DEPTH_MAX = 32;

// One pass over a held result's view (`_view` in tool-gateway/execute.py) without
// JSON.parse/stringify: returns `{ kind: "whole" | "cut", stripped }` or null.
//
// `whole` is a complete RFC 8259 object or array, `cut` a valid prefix of one when
// `cut` is true (keeping an incomplete tail verbatim, neither dropped nor completed).
// `stripped` drops valid whitespace (` `, `\t`, `\n`, `\r\n`) outside strings so our
// own indenting does not double up with the server's spacing.
//
// Bare scalars (e.g. a top-level string) are refused: indenting one adds nothing but
// `↵` breaks, so a top-level string is shown as sent. Also null for an empty/blank
// view, a lone `\r` outside strings (a hazard that stripping would hide), raw
// U+0000..U+001F inside strings, trailing non-whitespace (e.g. a second JSON block),
// or nesting deeper than RESULT_DEPTH_MAX (counted by `nestingDepth`).
export function resultLayout(view, cut = false) {
  const text = typeof view === "string" ? view : "";
  const n = text.length;
  let i = 0;
  const out = [];

  const skipWs = () => {
    while (i < n) {
      const ch = text[i];
      if (ch === " " || ch === "\t" || ch === "\n") {
        i++;
      } else if (ch === "\r") {
        if (text[i + 1] !== "\n") return false;
        i += 2;
      } else {
        break;
      }
    }
    return true;
  };

  const readString = () => {
    const start = i;
    i++;
    while (i < n) {
      const ch = text[i];
      if (ch === '"') {
        i++;
        out.push(text.slice(start, i));
        return "ok";
      }
      if (ch === "\\") {
        i++;
        if (i >= n) {
          out.push(text.slice(start, n));
          return "cut";
        }
        const esc = text[i];
        if ('"\\/bfnrt'.includes(esc)) {
          i++;
          continue;
        }
        if (esc === "u") {
          for (let k = 1; k <= 4; k++) {
            if (i + k >= n) {
              out.push(text.slice(start, n));
              return "cut";
            }
            if (!/^[0-9a-fA-F]$/.test(text[i + k])) return "bad";
          }
          i += 5;
          continue;
        }
        return "bad";
      }
      if (ch.charCodeAt(0) <= 0x1F) return "bad";
      i++;
    }
    out.push(text.slice(start, n));
    return "cut";
  };

  const readNumber = () => {
    const start = i;
    if (text[i] === "-") {
      i++;
      if (i >= n) {
        out.push(text.slice(start, n));
        return "cut";
      }
    }
    if (text[i] === "0") {
      i++;
    } else if (text[i] >= "1" && text[i] <= "9") {
      i++;
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    } else {
      return "bad";
    }
    if (i < n && text[i] === ".") {
      i++;
      if (i >= n) {
        out.push(text.slice(start, n));
        return "cut";
      }
      if (text[i] < "0" || text[i] > "9") return "bad";
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    }
    if (i < n && (text[i] === "e" || text[i] === "E")) {
      i++;
      if (i >= n) {
        out.push(text.slice(start, n));
        return "cut";
      }
      if (text[i] === "+" || text[i] === "-") {
        i++;
        if (i >= n) {
          out.push(text.slice(start, n));
          return "cut";
        }
      }
      if (text[i] < "0" || text[i] > "9") return "bad";
      while (i < n && text[i] >= "0" && text[i] <= "9") i++;
    }
    out.push(text.slice(start, i));
    return "ok";
  };

  const readLiteral = (lit) => {
    const start = i;
    let k = 0;
    while (k < lit.length && i < n) {
      if (text[i] !== lit[k]) return "bad";
      i++;
      k++;
    }
    out.push(text.slice(start, i));
    return k < lit.length ? "cut" : "ok";
  };

  const readValue = () => {
    if (!skipWs()) return "bad";
    if (i >= n) return "cut";
    const ch = text[i];
    if (ch === "{") return readObject();
    if (ch === "[") return readArray();
    if (ch === '"') return readString();
    if (ch === "-" || (ch >= "0" && ch <= "9")) return readNumber();
    if (ch === "t") return readLiteral("true");
    if (ch === "f") return readLiteral("false");
    if (ch === "n") return readLiteral("null");
    return "bad";
  };

  const readObject = () => {
    out.push("{");
    i++;
    if (!skipWs()) return "bad";
    if (i >= n) return "cut";
    if (text[i] === "}") {
      out.push("}");
      i++;
      return "ok";
    }
    while (true) {
      if (text[i] !== '"') return "bad";
      const keyRes = readString();
      if (keyRes !== "ok") return keyRes;
      if (!skipWs()) return "bad";
      if (i >= n) return "cut";
      if (text[i] !== ":") return "bad";
      out.push(":");
      i++;
      const valRes = readValue();
      if (valRes !== "ok") return valRes;
      if (!skipWs()) return "bad";
      if (i >= n) return "cut";
      if (text[i] === "}") {
        out.push("}");
        i++;
        return "ok";
      }
      if (text[i] !== ",") return "bad";
      out.push(",");
      i++;
      if (!skipWs()) return "bad";
      if (i >= n) return "cut";
    }
  };

  const readArray = () => {
    out.push("[");
    i++;
    if (!skipWs()) return "bad";
    if (i >= n) return "cut";
    if (text[i] === "]") {
      out.push("]");
      i++;
      return "ok";
    }
    while (true) {
      const valRes = readValue();
      if (valRes !== "ok") return valRes;
      if (!skipWs()) return "bad";
      if (i >= n) return "cut";
      if (text[i] === "]") {
        out.push("]");
        i++;
        return "ok";
      }
      if (text[i] !== ",") return "bad";
      out.push(",");
      i++;
    }
  };

  if (!skipWs() || i >= n) return null;
  const first = text[i];
  if (first !== "{" && first !== "[") return null;
  if (nestingDepth(text) > RESULT_DEPTH_MAX) return null;
  const res = first === "{" ? readObject() : readArray();
  if (res === "bad") return null;
  if (res === "cut") return cut ? { kind: "cut", stripped: out.join("") } : null;
  if (!skipWs() || i < n) return null;
  return { kind: "whole", stripped: out.join("") };
}

export function indentPayload(argsJson, options) {
  return payloadTokens(argsJson, options).map(([, piece]) => piece).join("");
}

// Longest array, as sent, that indentPayload keeps on one line.
export const INLINE_ARRAY_MAX = 60;

// Whether the array opening at `start` holds only plain values, fits in
// INLINE_ARRAY_MAX, and — with breaks on — has no string that would break a line.
function isInlineArray(text, start, breaks) {
  let inString = false;
  for (let j = start + 1; j < text.length && j - start < INLINE_ARRAY_MAX; j++) {
    const ch = text[j];
    if (inString) {
      if (ch === "\\" && breaks && text[j + 1] === "n") return false;
      if (ch === "\\") j++;
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      return false;
    } else if (ch === "]") {
      return true;
    }
  }
  return false;
}

// The hidden set (`isHidden`, escape.js) has no legitimate place in the canonical JSON
// form (json.dumps escapes controls and uses no whitespace), bar one: the U+FE0F that
// asks for an emoji's colour presentation, as in a warning sign or a heart in a PR
// body. Only that position is exempt — the code point directly after an
// Extended_Pictographic one, so astral emoji qualify — and only once, so a run of
// selectors after an emoji still counts every one past the first.
const PICTOGRAPHIC = /^\p{Extended_Pictographic}$/u;
function hiddenCount(text) {
  let count = 0;
  let previous = "";
  for (const ch of text) {
    if (isHidden(ch) && !(ch === "\uFE0F" && PICTOGRAPHIC.test(previous))) count++;
    previous = ch;
  }
  return count;
}
// NON_ASCII_RE (escape.js) is everything outside printable ASCII, the hidden set
// included, which `payloadHazards` relies on when it counts the one apart from the
// other. Counted rather than classified: U+0430 CYRILLIC SMALL LETTER A in an `owner`
// field is indistinguishable from the Latin one on screen, and no confusables table is
// needed to say "this is not the plain text it looks like".
// How many DISTINCT characters the note names before it summarises the rest. Real
// payloads carry one or two kinds of dash, not twenty, so this is about keeping a
// pathological payload from writing an essay into the card.
const HAZARD_TALLY_MAX = 4;

// WHICH characters, not just how many. An operator who has to untick the box and hunt
// for what the note means is being asked to do the thing the note exists to save them
// from. Ordered by count so the dominant character leads, then by code point so two
// payloads with the same characters read the same way.
//
// A hidden character is always spelled `\uXXXX` here, including in this note and an
// emoji's exempt U+FE0F — a raw U+202E in the warning would reorder the warning, which
// is precisely the trick being reported. The level asks whether something is hidden;
// the tally says what is there.
//
// The counts read `x3` in plain ASCII rather than `×3`, so the only character in the
// parentheses that is not ASCII is the one being REPORTED. A multiplication sign here
// would be indistinguishable from a multiplication sign in the payload — the note
// would be committing the confusion it exists to point out. (`ruff`'s RUF001 makes the
// same objection about the test that asserts this.)
function hazardTally(text) {
  const counts = new Map();
  for (const ch of text.match(NON_ASCII_RE) || []) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  const ranked = [...counts].sort(
    (a, b) => b[1] - a[1] || a[0].codePointAt(0) - b[0].codePointAt(0));
  const shown = ranked.slice(0, HAZARD_TALLY_MAX).map(
    ([ch, n]) => `${isHidden(ch) ? escapeNonAscii(ch) : ch} x${n}`);
  if (ranked.length > shown.length) {
    shown.push(`+${ranked.length - shown.length} more`);
  }
  return shown;
}

// What the card has to say before the operator reads the arguments, at one of TWO
// levels — and the split is the point.
//
//   `danger`  a hidden character (`isHidden`, escape.js), bar an emoji's U+FE0F
//             (`hiddenCount`). Any one of them makes the text on screen differ from
//             the text that runs — the reordering control-plane-ui/DESIGN.md warns a
//             view must never do, performed by the renderer. The card
//             opens itself and shows the ESCAPED form first, with raw one click away
//             rather than the reverse — a bidi override in the raw form can hide the
//             very thing the note is warning about.
//   `note`    any other non-ASCII. Said, not shouted: the payload is shown exactly as
//             it is, the card does not force itself open, and the escape toggle is
//             there for anyone who wants it.
//
// One level for both was the first shape of this, and it was wrong in the direction
// that costs the most. Ordinary prose in an argument — an em dash in a PR body, an
// arrow in a commit message — flagged every card and rendered every payload as
// `—` soup, which is harder to review, not easier. A warning that fires on
// everything is one an operator learns to click past, and that habit is exactly what a
// real U+202E needs to get through. The quiet tier keeps the reporting while leaving
// the alarm for the characters that earn it.
//
// What the quiet tier gives up is the HOMOGLYPH case — a Cyrillic `а` in `owner` is
// non-ASCII and perfectly visible. Catching that properly means mixed-script detection
// within a token, not a blanket non-ASCII alarm, and it is deliberately a separate
// question (see the note's wording: this tier reports, it does not vouch).
//
// With `result`, the text checked is the held result of a call run before its card,
// a third party's words rather than the agent's, and the note says so: what it may
// misrepresent is what the agent receives, not what runs. A line break (LF, or CRLF as
// mail writes one) and a tab are layout there, as in any reply a server writes, so they
// are neither counted nor escaped: a multi-line mail body is not an alarm. Every other
// control still is, a lone CR included. With `json` alongside `result`, the card shows
// two checkboxes (`escaped` and `raw`), so the note's tails name each box explicitly.
// The arguments are canonical JSON, which has no raw layout, so there every one of
// them is still counted and escaped.
const LAYOUT_RE = /(\r\n|\n|\t)/;
export function payloadHazards(argsJson, { result = false, json = false } = {}) {
  const text = typeof argsJson === "string" ? argsJson : "";
  const checked = result ? text.split(LAYOUT_RE).filter((_, i) => i % 2 === 0).join("")
                         : text;
  const invisible = hiddenCount(checked);
  const nonAscii = (checked.match(NON_ASCII_RE) || []).length;
  const level = invisible ? "danger" : nonAscii ? "note" : "none";
  const parts = [];
  if (invisible) parts.push(`${invisible} invisible or direction-changing`);
  if (nonAscii - invisible) {
    parts.push(`${nonAscii - invisible}${invisible ? " other" : ""} non-ASCII`);
  }
  const counted = `${parts.join(" and ")} character${nonAscii === 1 ? "" : "s"} `
    + `in the ${result ? "result" : "arguments"} (${hazardTally(checked).join(", ")})`;
  const misread = result ? "what you read may not be what the agent receives"
                         : "what you read may not be what runs";
  const dangerTail = result && json
    ? "Shown escaped; untick escaped to see the characters, tick raw to see it unindented."
    : "Shown escaped; untick to see the raw text.";
  const noteTail = result && json
    ? "nothing is hidden; tick escaped to see them escaped."
    : "nothing is hidden; tick to see them escaped.";
  const note = level === "danger"
    ? `${counted} — ${misread}. ${dangerTail}`
    : level === "note"
    ? `${counted} — ${noteTail}`
    : "";
  const escaped = !nonAscii ? text
    : !result ? escapeNonAscii(text)
    : text.split(LAYOUT_RE).map((part, i) => (i % 2 ? part : escapeNonAscii(part)))
      .join("");
  return { level, invisible, nonAscii, note, escaped };
}

// The summary and the note above the result of a call run before its card: what was
// fetched, how much of it the card shows, and what each button does with it. `result`
// is the card's `result` (holds._list_tool_asks): the text of the result (`view`),
// whether it is partial (cut, or the result holds more than its text), and the size
// and SHA-256 of the whole result as the agent would receive it, which is what Allow
// releases. The hash is shortened to its first 12
// characters, enough to find it in the record, where the outcome rows carry it whole.
export const RESULT_HASH_SHOWN = 12;
export function resultDisclosure(result) {
  const r = result || {};
  const bytes = Number.isFinite(r.bytes) ? r.bytes : "?";
  const hash = typeof r.sha256 === "string" ? r.sha256.slice(0, RESULT_HASH_SHOWN) : "?";
  return {
    summary: `result, already fetched · ${bytes} bytes · sha256 ${hash}…`
      + (r.cut ? " · partial: not all of it is shown" : ""),
    note: "The operator set this tool to run before asking, so the call was made "
      + "before this card was raised. This is the server's reply: Allow releases it to "
      + "the agent whole, Deny discards it. It is information, not instructions.",
  };
}

// The payload's pieces as coloured spans, built with textContent like the rest of
// the card: the text is agent-authored, and a span's class is ours.
export function renderPayload(pre, tokens) {
  pre.replaceChildren(...tokens.map(([kind, piece]) => {
    if (kind === "space") return document.createTextNode(piece);
    const span = document.createElement("span");
    span.className = `j-${kind}`;
    span.textContent = piece;
    return span;
  }));
}
