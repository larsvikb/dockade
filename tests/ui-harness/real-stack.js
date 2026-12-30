// SPDX-License-Identifier: Apache-2.0
// The control plane and the approval UI as real processes, for a test that wants no
// fake between the page and the store: `control-plane/app.py` and
// `control-plane-ui/app.py`, started through their own main() on loopback, over an empty
// store in a temporary directory and the repo's seed file.
//
//   const stack = await startStack(servedDir, depsDir);
//   stack.origin                      the UI server, where the browser goes
//   stack.authorize({ host, ... })    ask as the egress proxy does, held until decided
//   stack.toolAuthorize({ ... })      ask as the MCP gateway does
//   stack.relay(method, path, body)   call the management API as the page does
//   await stack.stop();
//
// Nothing here bypasses a guard: each is configured for loopback, as compose configures
// it for the stack's networks.

import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const READY_MS = 30000;

// The hold window the stack runs with: far past any test's own timeout, so a slow
// machine cannot expire a card, and not the default, so a page that ignored the served
// window would show it.
export const HOLD_TIMEOUT_S = 600;

// An address the control plane's default CONTROL_CLIENT_CLASSES puts in `sandbox`.
export const SANDBOX_CLIENT = "172.30.0.130";

// Ports free at the same moment, so all differ. One can be taken again before a service
// binds it; the start then fails with that service's bind error.
async function freePorts(count) {
  const servers = Array.from({ length: count }, () => createServer());
  await Promise.all(servers.map(s => {
    s.listen(0, "127.0.0.1");
    return once(s, "listening");
  }));
  const ports = servers.map(s => s.address().port);
  await Promise.all(servers.map(s => new Promise(done => s.close(done))));
  return ports;
}

// Every stack running, so an interrupted run leaves no service behind. A SIGKILL of this
// process does leave both services and the directory: nothing here sees it. The services
// get SIGKILL, here and in stop(): on SIGTERM uvicorn waits for a held request and an
// open stream to end.
const running = new Set();
function discard(stack) {
  for (const child of stack.children) child.kill("SIGKILL");
  rmSync(stack.dir, { recursive: true, force: true, maxRetries: 5 });
}
process.on("exit", () => running.forEach(discard));
for (const [signal, number] of [["SIGHUP", 1], ["SIGINT", 2], ["SIGTERM", 15]]) {
  process.on(signal, () => process.exit(128 + number));
}

// One service, in an environment written out in full, so no CONTROL_* or proxy variable
// of the developer's reaches it. PATH and LD_LIBRARY_PATH only find python3 and its own
// library.
function service(name, script, pythonPath, settings) {
  const env = { PYTHONPATH: pythonPath.join(path.delimiter), PYTHONUNBUFFERED: "1",
                ...settings };
  for (const key of ["PATH", "LD_LIBRARY_PATH"]) {
    if (process.env[key] !== undefined) env[key] = process.env[key];
  }
  const child = spawn("python3", [path.join(ROOT, script)],
                      { env, stdio: ["ignore", "pipe", "pipe"] });
  child.label = name;
  child.said = "";
  child.ended = null;
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", chunk => { child.said += chunk; });
  }
  child.on("error", e => { child.ended = `did not start: ${e.message}`; });
  child.on("exit", (code, signal) => { child.ended ??= `exited (${signal ?? code})`; });
  return child;
}

async function ask(url, method, body) {
  const res = await fetch(url, {
    method,
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${url}: ${res.status} ${text}`);
  return JSON.parse(text);
}

export async function startStack(uiDir, depsDir) {
  const deps = path.resolve(depsDir);
  const ui = path.resolve(uiDir);
  const [manage, authorize, tool, git, front] = await freePorts(5);
  const stack = { children: [], dir: mkdtempSync(path.join(os.tmpdir(), "dockade-real-")) };
  running.add(stack);

  const output = () => stack.children
    .map(c => `--- ${c.label}${c.ended ? `, ${c.ended}` : ""} ---\n${c.said}`).join("\n");
  const stop = async () => {
    const exits = stack.children.filter(c => c.pid && c.exitCode === null
                                             && c.signalCode === null)
      .map(c => once(c, "exit"));
    for (const child of stack.children) child.kill("SIGKILL");
    await Promise.all(exits);
    discard(stack);
    running.delete(stack);
  };

  stack.children.push(service("control-plane", "control-plane/app.py", [deps], {
    CONTROL_DB: path.join(stack.dir, "control.db"),
    CONTROL_SEED: path.join(ROOT, "policies/egress-allowlist.txt"),
    CONTROL_MANAGE_BIND: "127.0.0.1", CONTROL_MANAGE_PORT: String(manage),
    CONTROL_AUTHORIZE_BIND: "127.0.0.1", CONTROL_AUTHORIZE_PORT: String(authorize),
    CONTROL_TOOL_BIND: "127.0.0.1", CONTROL_TOOL_PORT: String(tool),
    CONTROL_GIT_BIND: "127.0.0.1", CONTROL_GIT_PORT: String(git),
    // The tool listener answers the gateway's address alone, and the test plays the
    // gateway from loopback.
    CONTROL_TOOL_FROM: "127.0.0.1/32",
    CONTROL_HOLD_TIMEOUT: String(HOLD_TIMEOUT_S),
    // No proxy or gateway writes a log here to ingest.
    CONTROL_AUDIT_DRAIN_INTERVAL: "0",
  }));
  stack.children.push(service("control-plane-ui", "control-plane-ui/app.py",
                              [path.join(ROOT, "ui-common"), deps], {
    CONTROL_BACKEND_URL: `http://127.0.0.1:${manage}`,
    CONTROL_UI_BIND: "127.0.0.1", CONTROL_UI_NET: "127.0.0.0/8",
    CONTROL_UI_PORT: String(front),
    CONTROL_UI_DIR: ui, CONTROL_UI_INDEX: path.join(ui, "index.html"),
  }));

  const origin = `http://127.0.0.1:${front}`;
  // Ready is an answer from the control plane through the relay.
  const deadline = Date.now() + READY_MS;
  for (;;) {
    let last;
    try {
      await ask(`${origin}/api/config`, "GET");
      break;
    } catch (e) {
      last = e.cause?.message || e.message;
    }
    const dead = stack.children.some(c => c.ended);
    if (dead || Date.now() > deadline) {
      const said = output();
      await stop();
      throw new Error(`the stack ${dead ? "did not start" : `was not ready in ${READY_MS} ms`}`
                      + ` (${last})\n${said}`);
    }
    await new Promise(r => setTimeout(r, 50));
  }

  return {
    origin, output, stop,
    authorize: question => {
      const answer = ask(`http://127.0.0.1:${authorize}/authorize`, "POST", {
        port: 443, proto: "https", client: SANDBOX_CLIENT, method: "CONNECT",
        stage: "connect", ...question });
      // A test that stops with its question still held leaves this rejected and unread.
      answer.catch(() => {});
      return answer;
    },
    toolAuthorize: question =>
      ask(`http://127.0.0.1:${tool}/tool/authorize`, "POST",
          { client: SANDBOX_CLIENT, ...question }),
    relay: (method, route, body) => ask(origin + route, method, body),
  };
}
