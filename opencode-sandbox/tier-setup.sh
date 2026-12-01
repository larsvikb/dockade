#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Tier-2 (opencode) setup hook. Invoked as root by the shared entrypoint, before
# the firewall is armed and before the drop to the non-root sandbox user — and it
# hands itself to that user at once, because nothing here needs root: every write
# lands in the config volume or the agent's home (see the entrypoint's contract).
#
# Materializes the opencode provider config pointing at the local inference
# service. Same rationale as tier 1's hook: this is DECLARATIVE CONFIG DERIVED
# FROM THE IMAGE, not mutable state, so it is rewritten authoritatively on every
# boot from the baked template, with the operator's own opencode.json merged over
# it. Wiping the config volume never loses it, and any in-session agent edits are
# transient by design.
#
# It is emphatically NOT a containment control — the agent can rewrite it, and a
# rewritten baseURL buys nothing: the firewall permits exactly one destination,
# so pointing opencode elsewhere yields a rejected connection, not egress. That
# is the "capability, not configuration" split in miniature.
#
# The same file's `tools` map is there for CONTEXT, not for governance. A `false`
# entry becomes a deny rule that `Permission.visibleTools` applies before the
# request is built, so the tool's schema never reaches the model — the saving is
# prompt tokens, not privilege. That matters on a 24k window whose base prompt
# already takes over a third of it, and where tool descriptions are the largest
# single part of it. The five disabled tools are the ones with no capability
# behind them: webfetch and websearch need egress this tier does not have, lsp
# needs a language server the image does not install and cannot fetch, and task
# spawns a subagent that re-prefills a whole base prompt on hardware where that
# costs ~36 s. todowrite is the one exception — it works; it is dropped because
# a 9B model on a short local session gets less from it than its description
# costs. None of this stops the agent re-enabling them, and none of it needs to.
#
# Two traps if this list is ever edited. `write` and `patch` normalize to the
# `edit` permission, which `edit`, `write` and `apply_patch` all share, so no one
# of those three can be disabled alone. And opencode itself parses this file as
# JSONC, but `make consistency` reads it with Python's `json.load` — so it stays
# comment-free JSON, which is why this rationale lives here.
#
# The `permission` entry for external directories lets the agent read the operator's
# reference mounts (/refs/<name>, read-only) without an ask per file: they lie
# outside the working directory, and opencode asks for every path there by
# default. Ergonomics, not a widening: the mount's `:ro` is the write boundary, and
# approving the ask reached the same files before. It is the deprecated top-level
# `permission` and not v2's `permissions`, because the schema `$schema` pins
# validates the first and a v2 key is silently inert (opencode-sandbox/NOTES.md).
# Tier 1 grants the same read in its user settings template; the reasoning for both
# is DESIGN.md's "Reference mounts" section.

USERNAME=sandbox
CONFIG_DIR="${SANDBOX_CONFIG_DIR:-/config}"

# Root has nothing to do here. Re-exec as the sandbox user before the first write,
# so a symlink an agent planted in the shared volume — between boots, or from a
# sibling sandbox while this one boots — can lead only to places the agent could
# already write. The check-then-act guard this replaces narrowed that window as
# root; running as the user removes it.
if [ "$(id -u)" -eq 0 ]; then
    exec gosu "$USERNAME" "$0" "$@"
fi

# $CONFIG_DIR is a persistent volume the agent owns. A symlink or a stray file at
# this path is not the directory the installs below expect, so clear it and create
# a real one; a real directory from a previous boot is kept. Hygiene now, not a
# privilege matter: whatever a link points at, this user could write there anyway.
if [ -L "$CONFIG_DIR/opencode" ] || \
   { [ -e "$CONFIG_DIR/opencode" ] && [ ! -d "$CONFIG_DIR/opencode" ]; }; then
    rm -f "$CONFIG_DIR/opencode"
fi
install -d -m 0755 "$CONFIG_DIR/opencode"
install -m 0644 /etc/opencode/opencode.json "$CONFIG_DIR/opencode/opencode.json"
# Then the operator's own, from ~/.config/dockade/opencode/opencode.json on the
# host, when the launcher mounted one, merged over it. Plain JSON only, though
# opencode reads comments: one merge serves every tier. No list grows here, since
# the template holds none, and nothing is dropped: an `mcp` entry is this tier's
# only way to a server, as no gateway reaches it.
OPERATOR_SETTINGS_SPEC='{"lists": [], "list_maps": [], "dropped": {}}'
# shellcheck source=sandbox-common/operator-settings.sh
source /usr/local/lib/dockade/operator-settings.sh
merge_operator_settings "/operator/opencode.json" "$CONFIG_DIR/opencode/opencode.json" "$OPERATOR_SETTINGS_SPEC"

# AGENTS.md beside it, on the same terms. This is opencode's instruction file:
# the session path (opencode/src/session/instruction.ts) reads
# `join(global.config, "AGENTS.md")` FIRST and stops at the first global match —
# `~/.claude/CLAUDE.md` is the next slot, not an addition — then walks the project
# tree (AGENTS.md, else CLAUDE.md, else CONTEXT.md). So the global config dir,
# symlinked below, is where a container-wide one belongs, and a workspace file
# stacks on top of it rather than replacing it.
#
# There IS a top-level `instructions` array that could name a path instead
# (absolute, `~/`-relative, or a URL, fetched with a 5s timeout — useless here).
# Not used, because discovery needs no config at all: the agent owns this volume
# and can rewrite opencode.json, and an instruction file that only loads while a
# config key survives is the weaker of the two. Neither is a control either way.
#
# The baked content is this tier's CAPABILITY facts. It shares with tier 1's
# CLAUDE.md only the facts every tier shares (/workspace live, not root), which come
# from one source; the rest of tier 1's text, its longest bullet the governed proxy's,
# is false here, where there is neither a proxy nor egress. Shorter, too, and for a
# reason beyond taste — the window here is 24k (opencode.json) with a base prompt
# already taking over a third of it, so every line here is paid for out of what is
# left. Edited in opencode-sandbox/instructions.md and rendered (make instructions).
install -m 0644 /etc/opencode/AGENTS.md.template "$CONFIG_DIR/opencode/AGENTS.md"
# Then the operator's own, from ~/.config/dockade/opencode/AGENTS.md on the host,
# when the launcher mounted one, under a heading after the baked text; paid for out
# of the same window. /operator is not a path opencode searches, so it loads once.
# shellcheck source=sandbox-common/operator-instructions.sh
source /usr/local/lib/dockade/operator-instructions.sh
append_operator_instructions "/operator/AGENTS.md" "$CONFIG_DIR/opencode/AGENTS.md"

# opencode reads its user-scope config from ~/.config/opencode (the XDG default;
# nothing here overrides it). Symlink that at the persistent volume so session
# state survives container churn, and so the config above is the one it loads.
install -d -m 0755 "$HOME/.config"
ln -sfn "$CONFIG_DIR/opencode" "$HOME/.config/opencode"
