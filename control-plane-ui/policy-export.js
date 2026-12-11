// SPDX-License-Identifier: Apache-2.0
/* Whole-policy JSON download across the Policy and Tools tabs
 * (control-plane/DESIGN.md, "The policy export"). Saved as the bytes served, never
 * parsed and re-serialized.
 *
 * No DOM at import, so the unit tests import this file under node
 * (tests/test_control_plane_ui_js.py).
 */

// The name the policy export is saved under, dated by the page's LOCAL day at
// `nowMs`: the day the operator saved it, which is what they will look for.
export function exportFileName(nowMs) {
  const d = new Date(nowMs);
  const pad = n => String(n).padStart(2, "0");
  return `dockade-policy-${d.getFullYear()}-${pad(d.getMonth() + 1)}-`
    + `${pad(d.getDate())}.json`;
}

// ── DOM wiring (called by start()) ───────────────────────────────────────────

async function exportPolicy(button, status) {
  button.disabled = true;
  status.textContent = "";
  try {
    const res = await fetch("/api/policy/export");
    if (!res.ok) {
      status.textContent =
        `Could not export: the control plane answered HTTP ${res.status}.`;
      return;
    }
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = exportFileName(Date.now());
    document.body.append(link);
    link.click();
    link.remove();
    // Revoked later rather than now, as a precaution: the browser reads the blob after
    // the click, and the delay leaves it time to.
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) {
    status.textContent = "Could not export: the control plane is unreachable.";
  } finally {
    button.disabled = false;
  }
}

function wireExport(button, status) {
  button.addEventListener("click", () => exportPolicy(button, status));
}

export function mountPolicyExport() {
  wireExport(
    document.getElementById("policy-export"),
    document.getElementById("policy-export-status"),
  );
  wireExport(
    document.getElementById("mcp-export"),
    document.getElementById("mcp-export-status"),
  );
}
