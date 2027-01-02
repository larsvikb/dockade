#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# Runs as root. Sets up the network boundary, then drops to the non-root
# sandbox user for everything else.
#
# SHARED BY EVERY SANDBOX TIER (each *-sandbox/ image). Everything here
# is tier-agnostic: config ownership, git identity, the firewall, the capability
# assertion, and the privilege drop. Anything specific to one agent belongs in
# that image's /usr/local/bin/tier-setup.sh hook (invoked below), NOT here.

USERNAME=sandbox
export HOME=/home/$USERNAME
export USER=$USERNAME

# The config dir is a mounted volume; ensure the sandbox user owns it. Claude's
# tier names it via CLAUDE_CONFIG_DIR; SANDBOX_CONFIG_DIR is the tier-agnostic name.
SANDBOX_CONFIG_DIR="${SANDBOX_CONFIG_DIR:-${CLAUDE_CONFIG_DIR:-/config}}"
export SANDBOX_CONFIG_DIR
chown -R "$USERNAME:$USERNAME" "$SANDBOX_CONFIG_DIR" 2>/dev/null || true

# Per-tier setup hook: baked root-owned by each image, invoked as root BEFORE the
# firewall and the privilege drop. This is where agent-specific declarative config
# is materialized (for example Claude's user settings, or opencode's provider
# config). Optional — a tier that needs nothing simply ships no hook.
#
# THE HOOK'S CONTRACT: root touches only the image layer (/etc), and everything
# written into the config volume or the agent's home is written AS THE SANDBOX
# USER — each hook re-execs itself through gosu for that half. The volume is
# agent-owned and shared by every concurrent sandbox of the tier, so a sibling's
# agent can be rearranging it while this boot runs; a root process writing there
# follows whatever symlink it finds, and a check-then-act guard only narrows the
# window. Writing as the user closes it: a symlink can then lead only to places the
# agent could already write. The root-owned artefacts (Claude's gateway pointer,
# launch settings and managed note) live in /etc for the life of the container and
# never in the volume — where any fact about one launch belongs, since the volume is
# every sibling's. Reading the volume, or a mount a sibling can write, is the user's
# half too: Claude's hook's root phase has the user render its launch settings.
if [ -x /usr/local/bin/tier-setup.sh ]; then
    /usr/local/bin/tier-setup.sh
fi

# Git identity comes from the host at launch (forwarded as env by the launcher),
# not baked into the image — keeping the tree host-agnostic.
# Materialize it into the sandbox user's global git config each boot, alongside the
# shared, non-personal defaults baked in ~/.gitconfig (init.defaultBranch, pull.rebase).
# Absent -> skip; git errors only at commit time. See DESIGN.md.
# From /, not the working directory /workspace/<folder-name>: even `--global` looks
# for a repo first, and a host-made worktree's .git file names a host path, which is
# fatal.
if [ -n "${GIT_USER_NAME:-}" ] && [ -n "${GIT_USER_EMAIL:-}" ]; then
    gosu "$USERNAME" git -C / config --global user.name "$GIT_USER_NAME"
    gosu "$USERNAME" git -C / config --global user.email "$GIT_USER_EMAIL"
fi

# Network boundary: default-deny firewall with a whitelist. This is the real
# egress boundary — not client-side settings — so it always runs; there is no
# opt-out. `set -e` makes a failure here abort before the agent starts (this
# runs before the privilege drop below), i.e. the container fails closed rather
# than launching a yolo agent with no boundary. In governed mode it also writes
# the git service's github.com rewrites into /etc/gitconfig, beside that
# service's grant, so the two cannot be had apart.
/usr/local/bin/init-firewall.sh

# Load-bearing invariant: the non-root agent must hold NO Linux capabilities. The
# whole containment model assumes it cannot run iptables (NET_ADMIN) to tear down
# the firewall, or otherwise re-privilege. By design this holds — the gosu
# setuid->non-root transition clears the permitted/effective/ambient cap sets,
# Docker grants no ambient caps, and no-new-privileges blocks re-elevation — but
# this is THE property everything else rests on, so assert it here rather than
# trust it silently. We probe a process spawned exactly the way the agent is
# (`gosu "$USERNAME" ...`), so its /proc/self/status reflects the agent's caps.
# CapEff/CapPrm/CapAmb are the sets that actually grant or preserve capability;
# CapBnd (bounding) may legitimately still list the added caps and is not by
# itself exploitable under no-new-privileges. Fail closed on any non-zero set.
#
# The probe is a condition, not a bare assignment: set -e would end the boot on a
# failing probe without a word, and a probe that read nothing would leave the loop
# below nothing to check. Both are FATAL here.
if ! agent_caps="$(gosu "$USERNAME" grep -E '^Cap(Eff|Prm|Amb):' /proc/self/status | awk '{print $2}')"; then
    echo "FATAL: could not read the sandbox user's Linux capabilities (the probe exited non-zero)." >&2
    echo "       The containment model requires the agent to hold none — refusing to start." >&2
    exit 1
fi
if [ -z "$agent_caps" ]; then
    echo "FATAL: could not read the sandbox user's Linux capabilities (the probe read no Cap set)." >&2
    echo "       The containment model requires the agent to hold none — refusing to start." >&2
    exit 1
fi
for cap in $agent_caps; do
    if [ "$cap" != "0000000000000000" ]; then
        echo "FATAL: sandbox user would start with Linux capabilities (Eff/Prm/Amb: $agent_caps)." >&2
        echo "       The containment model requires the agent to hold none — refusing to start." >&2
        echo "       See DESIGN.md; check --cap-add / ambient caps / no-new-privileges." >&2
        exit 1
    fi
done

# Set the initial terminal title to `<tier>@.<last-octet>` on interactive starts,
# matching statusline.sh's suffix (see its header for why the last octet identifies
# a sandbox on sandbox-net). One place serves every tier; a boot that refuses above
# never runs this, and a failed lookup or write must not abort one that passed.
set_initial_title() {
    [ -t 1 ] || return 0
    local tier="${SANDBOX_TIER:-}"
    [[ "$tier" =~ ^[a-z]+$ ]] || return 0
    local addr="" out=""
    if out="$(hostname -I)"; then
        read -r addr _ <<< "$out"
    fi
    [[ "$addr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || addr=""
    printf '\033]0;%s\007' "${tier}${addr:+@.${addr##*.}}"
}
set_initial_title 2>/dev/null || true

# Drop privileges and run the requested command as the sandbox user.
exec gosu "$USERNAME" "$@"
