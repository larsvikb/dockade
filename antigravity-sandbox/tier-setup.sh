#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Tier-1 (Antigravity, agy) setup hook. Invoked as root by the shared entrypoint,
# before the firewall is armed and before the drop to the non-root sandbox user — and
# it hands itself to that user at once, because nothing here needs root: every write
# lands in the config volume or the agent's home (see the entrypoint's contract).
#
# Three things, each rewritten on every boot from what the image bakes in
# /etc/antigravity, so the effective config always matches the repo and an in-session
# edit lasts until the next boot that writes it: this container's for the two per
# container, any sibling's for the settings. The one exception is the workspace trust
# agy records in the settings, carried over. None is a containment control: the agent
# owns all of them, and what makes that harmless is the firewall and the proxy, not
# these files.
#
#   - agy's user settings, ~/.gemini/antigravity-cli/settings.json, which lies in
#     the config volume. They are the image's, plus the old file's top-level
#     trustedWorkspaces, with the operator's own ~/.config/dockade/agy/settings.json
#     merged over them when the launcher mounted one. agy writes the workspaces the
#     operator trusts into that key, and without it asks again on every boot; only
#     paths under /workspace/ with no control characters and within Linux path/name
#     byte limits are carried (bad entries are dropped, not repaired), deduplicated
#     and capped at the last 1000 entries (since agy appends new trusts at the end).
#     Every other key the old file held is dropped. The image's are:
#       enableTerminalSandbox false — agy's own terminal sandbox cannot start under
#         this container's dropped capabilities and no-new-privileges, and where it
#         is on, every command fails (NOTES.md). The container is the boundary.
#       agentMode "" — the mode agy's docs call default, which reviews a command or
#         an edit before it runs; agy-yolo is the opt-in that does not. agy makes
#         Auto the default where an account offers it, and Auto approves commands
#         because agy counts its own sandbox as the boundary, which here is off.
#       a read_file allow on /refs — the reference mounts read without an ask, as
#         in every tier (DESIGN.md, "Reference mounts"); the mount's `:ro` is what
#         keeps them read-only.
#       mcp(gateway/*) in permissions.allow — removes plain agy's duplicate local
#         prompt on gateway MCP calls while the gateway keeps auditing and
#         enforcing allow/ask/deny per tool; mistake-prevention only, not
#         containment.
#       statusLine — the status line Claude's tier shows, from the root-owned
#         /etc/antigravity/statusline.sh (sandbox-common/statusline.sh), which
#         makes no network call. Cosmetic, as in claude-sandbox.
#     Every sibling shares the volume, so whichever booted last wrote the file; they
#     all write the same one from one image, one config home and the trust the file
#     already held, and each writes it beside the old one and renames it over, the
#     merge too, so a sibling's agy starting at that moment reads a whole file, old
#     or new.
#   - the gateway entry, ~/.gemini/config/mcp_config.json, PER CONTAINER: it carries
#     this boot's sandbox id, which siblings must never share. User-owned, unlike
#     Claude's root-owned pointer, because agy takes no flag naming an MCP config
#     file; it reads this path, and <workspace>/.agents/mcp_config.json beside it.
#   - the instructions, ~/.gemini/AGENTS.md, one of agy's user-level rule files,
#     with the operator's own appended when the launcher mounted any. Per
#     container, since they hold nothing a sibling differs in.

USERNAME=sandbox
CONFIG_DIR="${SANDBOX_CONFIG_DIR:-/config}"
# Where the image bakes the templates; tests/test_antigravity_setup.py points it at a
# temp dir.
IMAGE_DIR=/etc/antigravity

# Root has nothing to do here. Re-exec as the sandbox user before the first write, so
# a symlink an agent planted in the shared volume can lead only to places the agent
# could already write.
if [ "$(id -u)" -eq 0 ]; then
    exec gosu "$USERNAME" "$0" "$@"
fi

# The volume halves of agy's state: ~/.gemini/antigravity-cli (the login token,
# settings, logs, conversations) and ~/.config/antigravity (a credential scope
# file), each a link the image bakes into the volume. A link or a stray file where a
# target belongs is not the directory agy expects, so clear it and make a real one; a
# real directory from an earlier boot is kept, with the login in it.
for dir in antigravity-cli antigravity; do
    if [ -L "$CONFIG_DIR/$dir" ] || \
       { [ -e "$CONFIG_DIR/$dir" ] && [ ! -d "$CONFIG_DIR/$dir" ]; }; then
        rm -f "$CONFIG_DIR/$dir"
    fi
    install -d -m 0700 "$CONFIG_DIR/$dir"
done

settings="$CONFIG_DIR/antigravity-cli/settings.json"
# The trust to carry: always one JSON array, empty when the old file is not a regular
# file holding exactly one object whose trustedWorkspaces is an array. A FIFO would
# block jq, and the timeout covers one an agent swaps in after the -f test; a file a
# sibling's agy is writing may be half-done: either way the boot goes on with the
# image's settings alone. Each entry kept is a string naming a path under /workspace/
# in normal form (no empty, "." or ".." segment, so no trailing "/" either), holding
# no control characters (U+0000-U+001F, U+007F, U+0080-U+009F) and within Linux byte
# limits (<= 4095 bytes overall, <= 255 bytes per segment); non-matching entries are
# dropped rather than repaired, so equal paths stay equal strings for de-duplication.
# After filtering and de-duplication, at most the last 1000 entries are kept, matching
# agy's append order (NOTES.md, "trustedWorkspaces order (agy 1.5.31, 2026-12-18)").
# shellcheck disable=SC2016  # jq's variables, not the shell's
TRUST_JQ='
def under_workspace:
  (test("[\u0000-\u001f\u007f-\u009f]") | not)
  and utf8bytelength <= 4095
  and (split("/") | length >= 3 and .[0] == "" and .[1] == "workspace"
    and all(.[2:][]; . != "" and . != "." and . != ".." and utf8bytelength <= 255));
if length == 1 and (.[0] | type) == "object"
   and (.[0].trustedWorkspaces | type) == "array"
then (reduce (.[0].trustedWorkspaces[] | strings | select(under_workspace)) as $p
        ({a: [], s: {}}; if .s[$p] then . else .a += [$p] | .s[$p] = true end)
      | .a[-1000:])
else [] end'
trusted='[]'
if [ -f "$settings" ] && [ ! -L "$settings" ]; then
    trusted="$(timeout 5 jq -cs "$TRUST_JQ" -- "$settings" 2>/dev/null)" || trusted='[]'
fi
# Added under the image's settings, so a trustedWorkspaces the image sets would win,
# and left out when there is nothing to carry. On stdin, not as an argument, which
# a long list would push past the kernel's limit on one.
printf '%s\n' "$trusted" | jq --slurpfile image "$IMAGE_DIR/settings.json" \
    'if . == [] then $image[0] else {trustedWorkspaces: .} + $image[0] end' \
    | install -m 0600 /dev/stdin "$settings.tmp.$$"
mv -f "$settings.tmp.$$" "$settings"
# Then the operator's own, from ~/.config/dockade/agy/settings.json on the host,
# merged over it. The permission lists and the top-level trustedWorkspaces only
# grow, so the image's entries stay.
OPERATOR_SETTINGS_SPEC='{
  "lists": [["permissions", "allow"], ["permissions", "deny"], ["permissions", "ask"],
            ["trustedWorkspaces"]],
  "list_maps": [],
  "dropped": {}
}'
# shellcheck source=sandbox-common/operator-settings.sh
source /usr/local/lib/dockade/operator-settings.sh
merge_operator_settings "/operator/settings.json" "$settings" "$OPERATOR_SETTINGS_SPEC"

install -d -m 0700 "$HOME/.gemini" "$HOME/.gemini/config"
install -m 0644 "$IMAGE_DIR/AGENTS.md.template" "$HOME/.gemini/AGENTS.md"
# Then the operator's own, from ~/.config/dockade/agy/AGENTS.md on the host, when the
# launcher mounted one, under a heading after the baked text. Per container, like the
# file it is appended to. /operator is nowhere agy looks for rules on its own, so it
# loads once.
# shellcheck source=sandbox-common/operator-instructions.sh
source /usr/local/lib/dockade/operator-instructions.sh
append_operator_instructions "/operator/AGENTS.md" "$HOME/.gemini/AGENTS.md"

# ---------------------------------------------------------------------------
# The MCP gateway  ->  ~/.gemini/config/mcp_config.json
# ---------------------------------------------------------------------------
# Removed first, unconditionally: written only when the launcher found a gateway,
# so a file left by an earlier boot of this container would point the session at an
# address that may no longer answer.
#
# BY ADDRESS, as Claude's entry is: the launcher resolved it for the firewall's /32
# grant, and reusing that value keeps the config and the grant on one address.
#
# THE SANDBOX ID: minted on every boot, by the pipeline claude-sandbox/tier-setup.sh
# uses, and sent as `X-Dockade-Sandbox` in the entry's `headers`, which agy sends on
# every request to the gateway (NOTES.md). A card shows its first 8, printed below;
# what it is and is not: DESIGN.md, "A card names its sandbox by an id the sandbox
# mints". The key is `gateway`, the gateway's own name, as in Claude's entry.
MCP_CONFIG="$HOME/.gemini/config/mcp_config.json"
rm -f "$MCP_CONFIG"
if [[ "${TOOL_GATEWAY_IP:-}" =~ ^[0-9.]+$ ]]; then
    url="http://${TOOL_GATEWAY_IP}:${TOOL_GATEWAY_PORT:-8100}/mcp"
    SANDBOX_ID="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    jq -n --arg url "$url" --arg id "$SANDBOX_ID" \
        '{mcpServers: {gateway: {url: $url, headers: {"X-Dockade-Sandbox": $id}}}}' \
        | install -m 0600 /dev/stdin "$MCP_CONFIG"
    echo "  MCP gateway -> $url"
    echo "  Sandbox id  -> ${SANDBOX_ID:0:8} (the prefix this sandbox's approval cards show)"
fi
