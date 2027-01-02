#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Shared launcher plumbing for every sandbox tier.
#
# Sourced by each run-*-sandbox.sh launcher (DESIGN.md's tier table, under
# "Tier 2, and what it shares with tier 1", has one row each). This file owns the
# mechanics that MUST NOT differ between tiers — above all the workspace safety
# guard, which is the single deliberate writable host coupling and the place where a
# copy-paste divergence would do the most damage.
#
# What deliberately does NOT live here: each tier's capability profile (which
# credentials, which egress, which sibling services it may reach). Those stay in
# the per-tier launcher, short and adjacent, so a reviewer can read the whole
# grant in one place. Shared plumbing, divergent capability — that split is the
# point. The wiring a governed tier uses to reach the data plane is plumbing and
# lives here (sc_governed_egress); the decision to use it stays in the launcher.
#
# Functions set well-known globals rather than echoing, because several return
# bash ARRAYS (docker run flags) which cannot survive command substitution.
# Every such global is named in the function's comment.

# Repo root — the build context for sandbox images (see sc_build_image).
SANDBOX_REPO_ROOT="$(CDPATH='' cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=sandbox-common/credential-names.sh
source "$SANDBOX_REPO_ROOT/sandbox-common/credential-names.sh"

# ---------------------------------------------------------------------------
# Image build
# ---------------------------------------------------------------------------
# sc_build_image <image_tag> <image_dir> [--no-cache] [build_arg...]
#
# Context is the REPO ROOT, not <image_dir>, so the Dockerfile can COPY the
# shared sandbox-common/ scripts (a build context cannot reach outside itself).
# .dockerignore keeps that context small.
#
# The sandbox user is built to match the host uid/gid so bind-mounted workspaces
# are writable from both sides (avoids the drvfs/uid mismatch on WSL). Rebuild
# after switching hosts if the host uid differs.
sc_build_image() {
    local image_tag="$1" image_dir="$2" no_cache="${3:-}"
    local cache_args=() extra_args=("${@:4}")
    [[ "$no_cache" == "--no-cache" ]] && cache_args+=(--no-cache)
    echo "Building $image_tag (sandbox user uid/gid $(id -u)/$(id -g))..."
    docker build -t "$image_tag" \
        ${cache_args[@]+"${cache_args[@]}"} \
        --build-arg USER_UID="$(id -u)" \
        --build-arg USER_GID="$(id -g)" \
        ${extra_args[@]+"${extra_args[@]}"} \
        -f "$SANDBOX_REPO_ROOT/$image_dir/Dockerfile" \
        "$SANDBOX_REPO_ROOT"
}

# ---------------------------------------------------------------------------
# JDK variant  ->  sets SC_IMAGE, SC_BUILD_ARGS (array)
# ---------------------------------------------------------------------------
# sc_jdk_variant <base_tag>
#
# SANDBOX_JDK=<major> asks for Claude's image's JDK variant: the Dockerfile's ARG
# JDK, built and run under <base_tag>-jdk<major>, so it and the default image never
# overwrite each other and a missing variant is built rather than the default
# reused. Unset or empty, the tag and the build are the default's. Anything but a
# major version is refused, since it becomes part of an apt package name.
# shellcheck disable=SC2034  # both globals are consumed by the sourcing launcher
sc_jdk_variant() {
    SC_IMAGE="$1"
    SC_BUILD_ARGS=()
    [[ -n "${SANDBOX_JDK:-}" ]] || return 0
    if [[ ! "$SANDBOX_JDK" =~ ^[1-9][0-9]*$ ]]; then
        echo "REFUSING SANDBOX_JDK='$SANDBOX_JDK': it takes a JDK major version, such as 21." >&2
        exit 1
    fi
    SC_IMAGE="$1-jdk$SANDBOX_JDK"
    SC_BUILD_ARGS=(--build-arg "JDK=$SANDBOX_JDK")
}

# ---------------------------------------------------------------------------
# Workspace safety guard  ->  sets SC_WORKSPACE
# ---------------------------------------------------------------------------
# The workspace is bind-mounted RW with the sandbox user matched to the host uid,
# so the agent gets full read/write to whatever this resolves to — and anything it
# writes there (git hooks, build scripts, .envrc, editor task files) later runs
# OUTSIDE the sandbox when the host next touches the repo. Mounting a home
# directory or the filesystem root would hand the agent host credentials
# (~/.ssh, ~/.aws, ...) plus a boundary-crossing foothold, defeating the point of
# the sandbox.
#
# So: hard-refuse the clearly-dangerous roots, and warn (non-fatal) when
# credential material, or a socket or FIFO near the top, lives inside the chosen
# workspace. Override the hard refusal with ALLOW_UNSAFE_WORKSPACE=1 for the rare
# deliberate case — a conscious, visible choice, in keeping with the "no silent
# unsafe defaults" ethos.
# The override passes this guard only: the folder must still be one
# sc_workspace_mount can name, which `/` never is.
#
# This applies to EVERY tier. A tier-2 agent has no egress, but it still writes to
# the host filesystem, and host-side execution of what it writes is the risk here.
# A Windows user profile is a home directory by another name: AppData holds browser
# profiles and credential stores, and the Startup folder runs whatever is written
# there at the next login. On WSL it is mounted at /mnt/c/Users/<name>, nowhere near
# $HOME, so the home-directory checks never see it. Recognised by what is IN it
# rather than where it is — every profile root holds NTUSER.DAT, the user's registry
# hive — which holds for any automount root, any drive letter, WSL 1 or 2, and a
# Windows disk mounted on plain Linux. Prints the reason to refuse, or nothing.
# Looks only at the directory and a fixed shape below it (a Users folder, a drive
# root, a mount root holding drives), so it never walks an ordinary project tree.
_sc_windows_profile_reason() {
    local dir="$1" pattern match
    if [[ -e "$dir/NTUSER.DAT" ]]; then
        echo "that is a Windows user profile."
        return 0
    fi
    for pattern in "$dir/*/NTUSER.DAT" "$dir/Users/*/NTUSER.DAT" \
                   "$dir/*/Users/*/NTUSER.DAT"; do
        match="$(compgen -G "$pattern" | head -n 1 || true)"
        if [[ -n "$match" ]]; then
            echo "a Windows user profile (${match%/NTUSER.DAT}) is inside it."
            return 0
        fi
    done
}

# A host unix socket in a mounted directory can be connected to from inside, read-only
# or not, and the sandbox user has the host's uid: a tmux server or an ssh-agent there
# is host command execution. Prints the reason to refuse, or nothing.
# /tmp also holds ordinary scratch directories, so only it and what holds it are
# refused; /run, /mnt/wslg (WSLg's sockets, on a WSL host) and $XDG_RUNTIME_DIR hold
# nothing anyone means to hand over.
_sc_runtime_dir_reason() {
    local real="$1" runtime holds_scratch
    for runtime in /tmp /run /var/run /mnt/wslg ${XDG_RUNTIME_DIR:+"$XDG_RUNTIME_DIR"}; do
        [[ -d "$runtime" ]] || continue
        # Asked before resolving, and by identity: /tmp can be a symlink, and
        # $XDG_RUNTIME_DIR another spelling of it.
        holds_scratch=false
        [[ ! "$runtime" -ef /tmp ]] || holds_scratch=true
        # Left empty when it fails, which refuses every path below.
        _sc_real_dir -L "$runtime" || holds_scratch=false
        runtime="$_SC_REAL_DIR"
        if [[ "$real" == "$runtime" || ( "$holds_scratch" == false && "$real" == "$runtime"/* ) ]]; then
            echo "that is $runtime, where host processes keep their sockets."
            return 0
        elif [[ "$runtime" == "$real"/* ]]; then
            echo "$runtime, where host processes keep their sockets, is inside it."
            return 0
        fi
    done
}

# _sc_real_dir <-L|-P> <dir>  ->  sets _SC_REAL_DIR
# Resolves <dir> physically, entered with that `cd` mode: under -P a `..` after a link
# leaves the link's target, under -L the link's own directory. Returns non-zero with
# _SC_REAL_DIR empty when it cannot be entered. A global, not output to capture:
# $(...) drops a trailing newline from a name, which leaves a sibling's, so the marker
# goes after it, and only on success.
_sc_real_dir() {
    _SC_REAL_DIR=""
    local real
    real="$(CDPATH='' cd "$1" "$2" && pwd -P && printf x)" || return 1
    _SC_REAL_DIR="${real%$'\nx'}"
}

# _sc_walk_path <absolute_path>
# Resolves <path> physically, component by component, without needing it to exist.
# Prints a NUL-terminated record, since a name can hold a newline, for every location
# it reaches by name, each its canonical parent plus its own name: "dir <location>"
# for a directory it enters, "link <location>" for a symlink it follows, and "stop
# <location>" for the component it stops at, which is missing, is not a directory,
# cannot be entered, or is the link past the 40th (a loop); none of these is an error.
# Then "end <path>": the canonical prefix the walk reached, plus whatever was left
# when it stopped, normalised by name alone. A `..` after the stop does not resume it,
# so a link past one is not seen until the missing component exists. A `..` only
# returns to a location already printed, so the records name every place on the route,
# up to the stop, that a later swap could redirect.
_sc_walk_path() {
    local cur="" next comp target rest="$1" hops=0 stopped=false
    while [[ -n "$rest" ]]; do
        comp="${rest%%/*}"
        if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
        case "$comp" in
            ""|.) continue ;;
            ..) cur="${cur%/*}"; continue ;;   # physical: cur is canonical until the stop
        esac
        next="$cur/$comp"
        if [[ "$stopped" == true ]]; then
            cur="$next"
        elif [[ -L "$next" ]] && ((hops < 40)) && target="$(readlink "$next" && printf x)"; then
            hops=$((hops + 1))
            printf 'link %s\0' "$next"
            target="${target%$'\nx'}"
            [[ "$target" != /* ]] || cur=""
            rest="$target/$rest"
        elif [[ -d "$next" && -x "$next" && ! -L "$next" ]]; then
            printf 'dir %s\0' "$next"
            cur="$next"
        else
            printf 'stop %s\0' "$next"
            cur="$next"
            stopped=true
        fi
    done
    printf 'end %s\0' "${cur:-/}"
}

# _sc_walk_end <absolute_path>  ->  sets _SC_WALK_END
# The path _sc_walk_path ends at. Returns non-zero with _SC_WALK_END empty when the
# walk reported none.
_sc_walk_end() {
    local line
    _SC_WALK_END=""
    while IFS= read -r -d '' line; do
        [[ "$line" != "end "* ]] || _SC_WALK_END="${line#end }"
    done < <(_sc_walk_path "$1")
    [[ -n "$_SC_WALK_END" ]]
}

# _sc_dir_entries <dir>
# Prints the basename of every entry in <dir> (hidden names included, `.` and `..`
# excluded), NUL-delimited, or nothing when <dir> is not a directory.
_sc_dir_entries() {
    local dir="$1" found
    [[ -d "$dir" ]] || return 0
    for found in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
        if [[ -e "$found" || -L "$found" ]]; then
            printf '%s\0' "${found##*/}"
        fi
    done
}

# dockade's config home holds what every later launch reads from the host: each
# tier's operator files (sc_operator_config, sc_operator_image_prepare), which become
# its instructions, settings and overlay image, Claude's plugins allowlist and
# marketplace checkouts inside claude/, the MCP secrets, the git service's
# tokens (git-secrets/) and backups —
# plus mcp-local/, whose compose files no launch reads, because the operator runs
# them with `docker compose up` on the host (mcp-local.example.yml step 1 tells
# them no sandbox gets to write the copy they run). A workspace that can write any
# of them is a channel out of its own session — even when they do not exist yet,
# because a workspace of ~/.config can create dockade/claude/plugins on a fresh
# host. So each of those paths is walked rather than resolved: the home, its fixed
# entries (keeping legacy /plugins and /marketplaces while Claude's launcher refuses
# them with a command to move them), every tier's folder, a sibling tier's
# included, and every entry already in one, plus each server folder in mcp-local
# and every entry in it. A tier file
# or new server folder that does not exist yet needs a write to its parent
# folder, which that folder's walk covers. Every location on the way counts too: a
# workspace holding ~/.config/dockade -> ~/dotfiles/dockade can replace the link
# with a real directory, and one holding a directory or missing name that a `..`
# leaves again can replace it with a link that sends the `..` elsewhere. Prints
# the reason to refuse, or nothing.
# Only a location strictly inside the workspace counts: "dir <workspace>" and "dir
# <ancestor>" do occur, and pass, because the agent cannot swap its own mount point
# or what holds it. Only "end" is checked for "is" and "holds". A workspace of /
# never matches "holds"; the root refusal covers it.
_sc_config_home_reason() {
    local real="$1" home what entry line kind path tier server found
    local -a entries=("" /plugins /marketplaces /secrets /secrets-store /git-secrets /backups /mcp-local)
    home="$(sc_config_home)"
    [[ "$home" == /* ]] || home="$PWD/$home"
    what="dockade's config home ($home), where later launches read tier operator files, Claude's plugins and marketplaces, and secrets, and the MCP servers' compose files the operator runs"
    for tier in "${_SC_TIERS[@]}"; do
        entries+=("/$tier")
        while IFS= read -r -d '' found; do
            entries+=("/$tier/$found")
        done < <(_sc_dir_entries "$home/$tier")
    done
    while IFS= read -r -d '' server; do
        entries+=("/mcp-local/$server")
        while IFS= read -r -d '' found; do
            entries+=("/mcp-local/$server/$found")
        done < <(_sc_dir_entries "$home/mcp-local/$server")
    done < <(_sc_dir_entries "$home/mcp-local")
    for entry in "${entries[@]}"; do
        while IFS= read -r -d '' line; do
            kind="${line%% *}"
            path="${line#* }"
            if [[ "$path" == "$real"/* ]]; then
                echo "$path is inside it, and leads to $what."
                return 0
            elif [[ "$kind" == end && "$path" == "$real" ]]; then
                echo "that is $path, part of $what."
                return 0
            elif [[ "$kind" == end && "$real" == "$path"/* ]]; then
                echo "it lies inside $path, part of $what."
                return 0
            fi
        done < <(_sc_walk_path "$home$entry")
    done
}

# _sc_warn_credentials <dir> <what> <access>
# Non-fatal: credential material sitting inside a directory about to be mounted.
# Legal (you may genuinely want to work there), but the agent will be able to read
# it, so make that visible rather than silent.
_SC_CREDENTIAL_PATHS=(.ssh .aws .gnupg .config/gcloud .kube .docker/config.json .netrc .git-credentials secrets secrets-store git-secrets)
_sc_warn_credentials() {
    local sensitive
    for sensitive in "${_SC_CREDENTIAL_PATHS[@]}"; do
        if [[ -e "$1/$sensitive" ]]; then
            echo "WARNING: $2 contains '$sensitive' — the sandbox agent will have $3 access to it." >&2
        fi
    done
}

# _sc_warn_sockets <dir>
# Non-fatal, since a project can hold a socket of its own, and best effort: a scan that
# fails says nothing, but what it printed first still counts.
_sc_warn_sockets() {
    local hit
    hit="$(_sc_near_sockets "$1" 2>/dev/null || true)"
    hit="${hit%%$'\n'*}"
    # An agent can have named it in an earlier session, and an escape sequence or a
    # carriage return in the name could rewrite this warning on the host's terminal.
    hit="${hit//[[:cntrl:]]/?}"
    if [[ -n "$hit" ]]; then
        echo "WARNING: workspace contains a socket or FIFO ($hit) — the sandbox agent can use it." >&2
    fi
}

sc_guard_workspace() {
    local real_workspace real_home config_home reason

    # Neither of these yields to the override: there is no path to check or mount.
    _sc_deny_unusable() {
        echo "REFUSING to mount workspace: $1" >&2
        echo "  $2" >&2
        echo "  ALLOW_UNSAFE_WORKSPACE does not change this." >&2
        exit 1
    }

    # Every $(sc_config_home) drops a trailing newline, so each later check and mount
    # would read a sibling of the directory the operator named.
    config_home="$(sc_config_home; printf x)"
    [[ "$config_home" != *$'\n\nx' ]] || _sc_deny_unusable "$1" \
        "the name of dockade's config home (${config_home%$'\n\nx'}) ends in a newline; rename it, or set DOCKADE_CONFIG_HOME to another."
    _sc_real_dir -L "$1" || _sc_deny_unusable "$1" "it is not a directory that can be entered."
    real_workspace="$_SC_REAL_DIR"   # canonical, symlinks resolved
    _sc_real_dir -L "$HOME" 2>/dev/null || _SC_REAL_DIR="$HOME"
    real_home="$_SC_REAL_DIR"

    _sc_deny_workspace() {
        echo "REFUSING to mount workspace: $real_workspace" >&2
        echo "  $1" >&2
        echo "  This would give the sandbox agent RW access to sensitive host files or live" >&2
        echo "  host sockets, and anything it writes there runs on the host later (git hooks," >&2
        echo "  build scripts)." >&2
        echo "  Re-run from a dedicated project directory, or set ALLOW_UNSAFE_WORKSPACE=1" >&2
        echo "  to override this check deliberately; the folder name must still be usable" >&2
        echo "  as /workspace/<folder-name> and the path must hold no ':', which the override" >&2
        echo "  does not change." >&2
        exit 1
    }

    if [[ "${ALLOW_UNSAFE_WORKSPACE:-}" != "1" ]]; then
        if [[ "$real_workspace" == "/" ]]; then
            _sc_deny_workspace "that is the filesystem root."
        elif [[ "$real_workspace" == "$real_home" ]]; then
            _sc_deny_workspace "that is your home directory."
        elif [[ "$real_home" == "$real_workspace"/* ]]; then
            # Workspace is an ancestor of $HOME, so mounting it exposes the whole home.
            _sc_deny_workspace "your home directory ($real_home) is inside it."
        fi
        reason="$(_sc_windows_profile_reason "$real_workspace")"
        [[ -z "$reason" ]] || _sc_deny_workspace "$reason"
        reason="$(_sc_runtime_dir_reason "$real_workspace")"
        [[ -z "$reason" ]] || _sc_deny_workspace "$reason"
        reason="$(_sc_config_home_reason "$real_workspace")"
        [[ -z "$reason" ]] || _sc_deny_workspace "$reason"
    fi

    # Under the override the config home earns only the content warnings below, so a
    # workspace of ~/.config, which holds it a level down, passes this guard silently:
    # the override is the operator saying they know what the directory holds.
    # (sc_workspace_mount then refuses that one by its folder name, `.config`.) The
    # exceptions are a config home whose name ends in a newline, refused above, and
    # the read-only mounts and overlay contexts from it, which do not yield to it:
    # when the marketplaces directory or a tier's operator file or overlay Dockerfile
    # exists, sc_marketplaces, sc_operator_config and sc_operator_image_prepare still
    # refuse a workspace that holds it or a link or directory on the way to it (a
    # dotfiles-managed ~/.config/dockade), through _sc_ro_workspace_reason.
    _sc_warn_credentials "$real_workspace" "workspace" "RW"
    _sc_warn_sockets "$real_workspace"
    # dockade's own state, when dockade is the workspace. A control-plane backup is
    # the whole policy store in a file `make restore` will install after checking its
    # shape, not its provenance — so a copy the agent can edit is a store the agent
    # gets to write. A task registry backup is the same for `make restore-tasks`, and
    # its export beside it carries the notes the operator hid from agents. The
    # Makefile keeps them out of the tree by default; this catches the ones that got
    # here anyway.
    if compgen -G "$real_workspace/backups/dockade-control-*.db" >/dev/null \
        || compgen -G "$real_workspace/backups/dockade-tasks-*.db" >/dev/null \
        || compgen -G "$real_workspace/backups/dockade-tasks-*.md" >/dev/null; then
        echo "WARNING: workspace contains dockade backups (backups/dockade-control-*.db," >&2
        echo "         dockade-tasks-*.db or .md) — the sandbox agent can read and rewrite them," >&2
        echo "         and 'make restore' or 'make restore-tasks' would install one. Move them" >&2
        echo "         under \$(make print-config-home)/backups." >&2
    fi

    # shellcheck disable=SC2034  # consumed by the sourcing launcher, not here
    SC_WORKSPACE="$real_workspace"
}

# ---------------------------------------------------------------------------
# Workspace mount path  ->  sets SC_WORKSPACE_MOUNT
# ---------------------------------------------------------------------------
# sc_workspace_mount <canonical_workspace>
#
# The checkout mounts at /workspace/<folder-name>, and the launch starts there, so
# each project gets its own Claude Code state in the shared config volume (DESIGN.md,
# "The sandbox image"). The name is the canonical path's basename, so a symlinked
# checkout is named by its target, as a ref is in sc_refs.
#
# A name outside the rule, or a canonical path holding ':' (in a parent directory;
# docker -v splits on it), is refused, never rewritten into one the operator did not
# choose, and ALLOW_UNSAFE_WORKSPACE does not reach either: that override is about
# what may be mounted, this is about where and what -v can express. The rule is
# sc_refs' less its leading '-', which no workspace folder may have: no leading dot
# (`.`, `..`, a hidden mount), no space, no ':' (docker -v splits on it), ASCII only.
# `/` has no name at all.
sc_workspace_mount() {
    # In another locale `=~` may let A-Z match an accented letter; bash restores it on
    # return.
    local LC_ALL=C
    local workspace="${1:?sc_workspace_mount needs the canonical workspace}" name
    name="${workspace##*/}"
    # sc_refs' name rule, less its leading '-'.
    if [[ ! "$name" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]]; then
        echo "REFUSING to mount workspace: $workspace" >&2
        echo "  Its folder name '$name' cannot be its path in the sandbox," >&2
        echo "  /workspace/<folder-name>: a usable name starts with an ASCII letter, a digit" >&2
        echo "  or '_', and holds only those, '.' and '-'. Rename the folder, or clone the" >&2
        echo "  repo into one whose name is usable; ALLOW_UNSAFE_WORKSPACE does not change this." >&2
        exit 1
    fi
    # docker -v splits on ':', so a colon in a parent directory would mount something else.
    if [[ "$workspace" == *:* ]]; then
        echo "REFUSING to mount workspace: $workspace" >&2
        echo "  Its path contains ':', which docker -v cannot mount. Rename that directory" >&2
        echo "  or move the repo; ALLOW_UNSAFE_WORKSPACE does not change this." >&2
        exit 1
    fi
    # shellcheck disable=SC2034  # consumed by the sourcing launcher, not here
    SC_WORKSPACE_MOUNT="/workspace/$name"
}

# ---------------------------------------------------------------------------
# Host config home  ->  echoes the dockade config directory
# ---------------------------------------------------------------------------
# Durable per-machine settings live OUTSIDE this repo. Not tidiness: a sandbox
# launched with dockade as its workspace bind-mounts this tree READ-WRITE, so
# anything configured from inside the repo is agent-writable — and a knob that
# decides which code loads into the agent must not be. That is the same reason
# MCP_SECRETS sits here (Makefile), which is why both derive from this one path;
# `make consistency` asserts the two spellings agree.
#
# Precedence: DOCKADE_CONFIG_HOME (explicit) > $XDG_CONFIG_HOME/dockade (the
# spec) > ~/.config/dockade (the fallback the spec itself prescribes).
#
# Echoes rather than setting a global: it is a plain string, needed in string
# contexts, and every caller wants it interpolated.
sc_config_home() {
    if [[ -n "${DOCKADE_CONFIG_HOME:-}" ]]; then
        printf '%s\n' "$DOCKADE_CONFIG_HOME"
    else
        printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/dockade"
    fi
}

# Every tier's name, which is its folder in the config home (sc_tier_config_dir).
# One list, because the workspace guard walks every tier's folder, not only the
# launching tier's: a workspace that can write a sibling tier's file injects
# instructions or settings into that tier's next launch. tests/test_sandbox_wiring.py holds each
# launcher's tier to it.
_SC_TIERS=(claude opencode agy)

# sc_tier_config_dir <tier>  ->  echoes the tier's folder in the config home
#
# Follows sc_config_home, so DOCKADE_CONFIG_HOME and XDG_CONFIG_HOME move it too. A
# tier not in _SC_TIERS is refused: its folder would be one the guard never walks.
sc_tier_config_dir() {
    local tier="${1:?sc_tier_config_dir needs a tier}" known
    for known in "${_SC_TIERS[@]}"; do
        if [[ "$tier" == "$known" ]]; then
            printf '%s/%s\n' "$(sc_config_home)" "$tier"
            return 0
        fi
    done
    echo "ERROR: '$tier' is not a tier sandbox-lib.sh knows (_SC_TIERS: ${_SC_TIERS[*]})." >&2
    exit 1
}

# _sc_near_sockets <canonical_dir>
# Prints every socket and FIFO in the top three levels of <dir>, one per line, and
# returns find's status. One definition of depth and pruning for the read-only mounts,
# which refuse on a hit or a failed scan, and the workspace, which warns on a hit.
#
# Three levels reaches /tmp/tmux-<uid>/default and /tmp/ssh-*/agent.* from
# anything holding them, without walking a whole checkout on every launch.
# No -quit (not POSIX); -maxdepth stays (BSD finds have it), and a find
# that refuses it fails, which refuses a read-only mount.
#
# Prune directories that neither the launching user nor the sandbox agent
# can search, since connecting to a socket or opening a FIFO needs search
# permission on every directory above it (a directory that is searchable
# but not listable still fails the scan: a name inside it can be guessed). Both
# checks are needed: for an image the launching user built, the sandbox
# user shares their uid and gid (sc_build_image's USER_UID/USER_GID) with
# no capabilities and cannot chmod through :ro, but lacks their
# supplementary groups, so a group-denied directory with "other" search set
# stays reachable by the agent. (A tier running as another uid or with
# extra groups would break this premise. The read-write workspace does break it:
# the agent can chmod a pruned directory open there, so for the workspace the
# pruning is best effort.) ! -perm -001 comes first so ordinary 0755 directories
# spawn no process, and -exec test ! -x prunes only on a positive "not
# searchable" answer (so a failing test fails the scan instead of pruning,
# unlike ! -exec test -x).
_sc_near_sockets() {
    find "$1" -maxdepth 3 \
        \( -type d ! -perm -001 -exec test ! -x {} \; -prune \) \
        -o \( -type s -o -type p \) -print
}

# ---------------------------------------------------------------------------
# Read-only mount guard  ->  echoes why <canonical_dir> must not be mounted
# ---------------------------------------------------------------------------
# Echoes nothing when the path may be mounted. Shared by every read-only host
# mount and operator overlay context (sc_marketplaces, sc_refs, sc_operator_config,
# sc_operator_image_prepare), so they cannot drift apart on what they refuse.
#
# Read-only keeps the agent from WRITING what it reads; it does nothing about
# what it can read. So the same over-broad paths sc_guard_workspace refuses are
# refused here too, for the narrower reason that they would hand the agent the
# contents of a home directory — and, unlike the workspace, with no override.
#
# Read-only is also narrower than it sounds: it stops writes to files,
# directories and symlinks, but a unix socket under a :ro bind can still be
# connected to and a FIFO written — and the sandbox user has the host's uid, so
# a tmux server or an ssh-agent would take the agent's requests. Hence the
# runtime directories, where those live, and a shallow scan for any elsewhere.
_sc_ro_mount_reason() {
    local real="$1" real_home home secrets secrets_store git_secrets reason hit status=0
    _sc_real_dir -L "$HOME" 2>/dev/null || _SC_REAL_DIR="$HOME"
    real_home="$_SC_REAL_DIR"
    home="$(sc_config_home)"
    [[ "$home" == /* ]] || home="$PWD/$home"
    # One that cannot be entered compares as empty, which refuses every mount.
    secrets="$home/secrets"
    [[ -d "$secrets" ]] && { _sc_real_dir -L "$secrets"; secrets="$_SC_REAL_DIR"; }
    secrets_store="$home/secrets-store"
    [[ -d "$secrets_store" ]] && { _sc_real_dir -L "$secrets_store"; secrets_store="$_SC_REAL_DIR"; }
    git_secrets="$home/git-secrets"
    [[ -d "$git_secrets" ]] && { _sc_real_dir -L "$git_secrets"; git_secrets="$_SC_REAL_DIR"; }

    if [[ "$real" == "/" ]]; then
        echo "that is the filesystem root."
        return 0
    elif [[ "$real" == "$real_home" ]]; then
        echo "that is your home directory."
        return 0
    elif [[ "$real_home" == "$real"/* ]]; then
        echo "your home directory ($real_home) is inside it."
        return 0
    fi
    # A footgun the config-home layout creates rather than one it inherits: the
    # MCP client credentials live under the same config home as the marketplaces,
    # so the obvious near-miss (~/.config/dockade) would mount the secrets tree
    # into the sandbox. Read-only is no comfort for a credential — readable IS
    # the compromise. Inside it as much as holding it: an operator file linked into
    # the secrets directory under another name is a credential all the same.
    if [[ "$secrets" == "$real" || "$secrets" == "$real"/* ]]; then
        echo "the MCP secrets directory ($secrets) is inside it."
        return 0
    elif [[ "$real" == "$secrets"/* ]]; then
        echo "it lies inside the MCP secrets directory ($secrets)."
        return 0
    fi
    # Encrypted store holds identity.age, which is brute-forceable offline if read.
    if [[ "$secrets_store" == "$real" || "$secrets_store" == "$real"/* ]]; then
        echo "the MCP secrets store ($secrets_store) is inside it."
        return 0
    elif [[ "$real" == "$secrets_store"/* ]]; then
        echo "it lies inside the MCP secrets store ($secrets_store)."
        return 0
    fi
    # The git service's tokens, in clear here when there is no age store.
    if [[ "$git_secrets" == "$real" || "$git_secrets" == "$real"/* ]]; then
        echo "the git service's token directory ($git_secrets) is inside it."
        return 0
    elif [[ "$real" == "$git_secrets"/* ]]; then
        echo "it lies inside the git service's token directory ($git_secrets)."
        return 0
    fi
    # The scan below covers the tmux-<uid> and ssh-* children of /tmp.
    reason="$(_sc_runtime_dir_reason "$real")"
    if [[ -n "$reason" ]]; then
        echo "$reason"
        return 0
    fi
    reason="$(_sc_windows_profile_reason "$real")"
    if [[ -n "$reason" ]]; then
        echo "$reason"
        return 0
    fi
    hit="$(_sc_near_sockets "$real")" || status=$?
    if [[ -n "$hit" ]]; then
        echo "it holds a socket or FIFO (${hit%%$'\n'*}), which read-only does not stop the agent using."
    elif (( status != 0 )); then
        echo "it could not be scanned for a socket or FIFO (find exited $status)."
    fi
}

# _sc_ro_workspace_reason <canonical_path> <path_as_given> <canonical_workspace>
# Echoes why a read-only mount or overlay context at <path> would still be writable
# through the workspace, which is mounted read-write, or nothing. Shared by the
# mounts and overlay contexts that come from the config home (sc_marketplaces,
# sc_operator_config, sc_operator_image_prepare), which, unlike the workspace guard,
# do not yield to ALLOW_UNSAFE_WORKSPACE.
# <canonical_path> is, lies inside or holds the workspace; or a link on the way
# that the workspace holds can be replaced with a real directory or file, and a
# directory that a `..` leaves again with a link, either of which a later launch
# with the same path mounts. A "stop" inside the workspace before the end needs
# the layout to change after the caller resolved every component.
_sc_ro_workspace_reason() {
    local real="$1" path="$2" workspace="$3" line
    if [[ "$real" == "$workspace" ]]; then
        echo "that is the workspace, which is mounted read-write."
        return 0
    elif [[ "$workspace" == "/" || "$real" == "$workspace"/* ]]; then
        echo "it is inside the workspace ($workspace), which is mounted read-write."
        return 0
    elif [[ "$workspace" == "$real"/* ]]; then
        echo "the workspace ($workspace) is inside it, and is mounted read-write."
        return 0
    fi
    [[ "$path" == /* ]] || path="$PWD/$path"
    while IFS= read -r -d '' line; do
        case "$line" in
            "link $workspace"/*) printf "%s" "the link ${line#link }" ;;
            "dir $workspace"/*) printf "%s" "the directory ${line#dir }" ;;
            "stop $workspace"/*) printf "%s" "the name ${line#stop }" ;;
            *) continue ;;
        esac
        echo " on the way to it is inside the workspace ($workspace), which is mounted read-write."
        return 0
    done < <(_sc_walk_path "$path")
}

# ---------------------------------------------------------------------------
# Plugin marketplaces  ->  sets SC_MARKETPLACE_ARGS (array), SC_MARKETPLACE_DESC,
#                             SC_MARKETPLACE_LINES (array)
# ---------------------------------------------------------------------------
# Claude Code can take a marketplace from a local DIRECTORY, and a directory
# source is referenced in place — no clone, no copy, no egress, no credential
# (measured; see NOTES.md). That is what makes this the right shape for a
# container whose git fetches, where governed, each wait on a repo's approval: the
# human clones marketplace repos on the host, and the sandbox reads them.
#
# Mounted READ-ONLY, and that is the load-bearing part. A writable plugin tree is
# a cross-session channel: the agent edits a skill or a hook now, and it lands in
# its own context — or executes — on the next boot, outside the diff review that
# /workspace commits get. Read-only costs nothing, because a directory-source
# marketplace is never written to in normal use (installing from a chmod-a-w tree
# works).
#
# Auto-mounted when the default path EXISTS, so the common case needs no
# configuration at all. SANDBOX_MARKETPLACES_DIR overrides the host path — and
# when it is set explicitly, a missing directory is FATAL rather than skipped:
# the operator named something specific, and silently launching without it is how
# you spend a session wondering where your plugins went.
#
# The container path is fixed at /marketplaces and is NOT the host path, because
# Claude Code records the path it was given verbatim as the marketplace's
# installLocation — it has to be the path as seen from inside.
#
# sc_marketplaces <canonical_workspace>: a directory that is the workspace, lies
# inside it, holds it, or is reached through a link or directory the workspace
# holds is refused, because the workspace is mounted read-write and the same files
# would be writable through /workspace whatever the :ro says
# (_sc_ro_workspace_reason). Only this launch's workspace is known here. A
# sibling's cannot hold the default directory, since sc_guard_workspace refuses
# what holds the config home, but the cases that guard cannot see stay open
# (DESIGN.md, "Plugin marketplaces").
#
# When git is on PATH, _sc_marketplace_freshness reads each checkout's HEAD,
# commit date, last successful fetch (FETCH_HEAD heuristic; see NOTES.md), and
# commits behind @{u}, treating every checkout as hostile input. Results go into
# SC_MARKETPLACE_LINES (for the launcher banner), a stderr NOTE when stale,
# failed, or behind (suggesting a host `git pull`), and -e
# SANDBOX_MARKETPLACE_STATUS=... appended to SC_MARKETPLACE_ARGS.
# SANDBOX_MARKETPLACE_STALE_DAYS (default 14, 0 turns off the age NOTE) is
# validated whenever sc_marketplaces runs; a malformed value refuses the launch.
_sc_marketplace_freshness() {
    # name_re's ranges: in another locale `=~` may let A-Z match an accented letter.
    local LC_ALL=C
    local real="$1" stale_days="$2"
    local num_re='^(0|[1-9][0-9]{0,11})$'
    local name_re='^[A-Za-z0-9._-]+$'
    local now
    now="$(date +%s 2>/dev/null || true)"
    [[ "$now" =~ $num_re ]] || now=""

    local -a _sc_git_unset=()
    local _v
    while IFS= read -r _v; do
        [[ -n "$_v" ]] && _sc_git_unset+=(-u "$_v")
    done < <(git rev-parse --local-env-vars 2>/dev/null || true)

    _sc_git_ro() {
        local _co="$1" _par="$2"
        shift 2
        env ${_sc_git_unset[@]+"${_sc_git_unset[@]}"} \
            GIT_CEILING_DIRECTORIES="$_par" \
            GIT_ALLOW_PROTOCOL=none \
            GIT_NO_LAZY_FETCH=1 \
            GIT_TERMINAL_PROMPT=0 \
            LC_ALL=C \
            git --no-optional-locks -C "$_co" "$@" </dev/null 2>/dev/null
    }

    local -a targets=() labels=() status_entries=()
    local d base
    if [[ -f "$real/.claude-plugin/marketplace.json" ]]; then
        targets+=("$real")
        labels+=(".")
    else
        for d in "$real"/*; do
            [[ -f "$d/.claude-plugin/marketplace.json" ]] || continue
            base="${d##*/}"
            if [[ "$base" == "." || "$base" == ".." || ! "$base" =~ $name_re ]]; then
                SC_MARKETPLACE_LINES+=("  (skipped: directory name is outside [A-Za-z0-9._-])")
                continue
            fi
            targets+=("$d")
            labels+=("$base")
        done
    fi

    local i checkout label real_checkout parent top git_dir
    local revline commit_ts full_sha extra short_sha commit_date
    local fetch_head logs_head fetch_state fetch_ts fetch_display
    local reflog_line meta candidate reflog_date
    local behind behind_status behind_display warn
    local -a reasons=()
    local reasons_str r

    for (( i = 0; i < ${#targets[@]}; i++ )); do
        checkout="${targets[$i]}"
        label="${labels[$i]}"

        if [[ ! -e "$checkout/.git" ]]; then
            SC_MARKETPLACE_LINES+=("  $label: not a git checkout")
            continue
        fi

        _sc_real_dir -P "$checkout" 2>/dev/null || {
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        }
        real_checkout="$_SC_REAL_DIR"
        parent="${real_checkout%/*}"
        [[ -n "$parent" ]] || parent="/"

        top="$(_sc_git_ro "$real_checkout" "$parent" rev-parse --show-toplevel)" || {
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        }
        if [[ "$top" != "$real_checkout" ]]; then
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        fi

        git_dir="$(_sc_git_ro "$real_checkout" "$parent" rev-parse --absolute-git-dir)" || {
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        }
        if [[ -z "$git_dir" || ! -d "$git_dir" ]]; then
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        fi

        revline="$(_sc_git_ro "$real_checkout" "$parent" rev-list -1 --timestamp HEAD)" || {
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        }
        extra=""
        IFS=' ' read -r commit_ts full_sha extra <<<"$revline"
        if [[ -n "$extra" || ! "$commit_ts" =~ $num_re || ! "$full_sha" =~ ^[0-9a-f]{40,64}$ ]]; then
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        fi
        short_sha="${full_sha:0:7}"
        commit_date="$(LC_ALL=C date -u -d "@$commit_ts" +%Y-%m-%d 2>/dev/null)" || {
            SC_MARKETPLACE_LINES+=("  $label: unreadable")
            continue
        }

        fetch_head="$git_dir/FETCH_HEAD"
        logs_head="$git_dir/logs/HEAD"
        fetch_ts=""
        if [[ ! -L "$fetch_head" && -f "$fetch_head" ]]; then
            if [[ -s "$fetch_head" ]]; then
                fetch_ts="$(stat -c %Y -- "$fetch_head" 2>/dev/null || true)"
                if [[ "$fetch_ts" =~ $num_re ]] && fetch_state="$(LC_ALL=C date -u -d "@$fetch_ts" +%Y-%m-%d 2>/dev/null)"; then
                    fetch_display="last fetch $fetch_state"
                else
                    fetch_ts=""
                    fetch_state="never"
                    fetch_display="never fetched"
                fi
            else
                fetch_state="failed"
                fetch_display="last fetch failed"
            fi
        else
            fetch_state="never"
            fetch_display="never fetched"
            if [[ ! -L "$logs_head" && -f "$logs_head" ]]; then
                reflog_line=""
                { IFS= read -r -n 4096 reflog_line < "$logs_head"; } 2>/dev/null || true
                if [[ "$reflog_line" == *$'\t'* ]]; then
                    meta="${reflog_line%%$'\t'*}"
                    if [[ "$meta" =~ [[:space:]]([^[:space:]]+)[[:space:]]+[^[:space:]]+$ ]]; then
                        candidate="${BASH_REMATCH[1]}"
                        if [[ "$candidate" =~ $num_re ]]; then
                            fetch_ts="$candidate"
                            if reflog_date="$(LC_ALL=C date -u -d "@$fetch_ts" +%Y-%m-%d 2>/dev/null)"; then
                                fetch_display="never fetched (cloned $reflog_date)"
                            else
                                fetch_ts=""
                            fi
                        fi
                    fi
                fi
            fi
        fi

        # rev-parse --verify --quiet @{u} exits 1 for no upstream configured, a
        # configured upstream whose tracking ref is missing, and detached HEAD.
        if _sc_git_ro "$real_checkout" "$parent" rev-parse --verify --quiet '@{u}' >/dev/null; then
            behind="$(_sc_git_ro "$real_checkout" "$parent" rev-list --count 'HEAD..@{u}')" || {
                SC_MARKETPLACE_LINES+=("  $label: unreadable")
                continue
            }
            if [[ ! "$behind" =~ $num_re ]]; then
                SC_MARKETPLACE_LINES+=("  $label: unreadable")
                continue
            fi
            behind_status="$behind"
            behind_display="$behind behind"
        else
            behind=""
            behind_status="-"
            behind_display="no upstream"
        fi

        reasons=()
        if [[ "$fetch_state" == "failed" ]]; then
            reasons+=("last fetch looks failed")
        elif (( stale_days > 0 )); then
            if [[ -z "$fetch_ts" || -z "$now" ]]; then
                reasons+=("never fetched (date unknown)")
            elif (( now - fetch_ts > stale_days * 86400 )); then
                if [[ "$fetch_state" == "never" ]]; then
                    reasons+=("never fetched and clone is older than ${stale_days}d")
                else
                    reasons+=("last fetch is older than ${stale_days}d")
                fi
            fi
        fi
        if [[ -n "$behind" ]] && (( behind > 0 )); then
            reasons+=("$behind commit(s) behind upstream")
        fi

        warn=0
        if (( ${#reasons[@]} > 0 )); then
            warn=1
            reasons_str="${reasons[0]}"
            for r in "${reasons[@]:1}"; do
                reasons_str+=", $r"
            done
            echo "NOTE: marketplace '$label' ($reasons_str) — run \`git pull\` in $real_checkout on the host." >&2
        fi

        SC_MARKETPLACE_LINES+=("  $label: $short_sha ($commit_date), $fetch_display, $behind_display")
        status_entries+=("$label/$short_sha/$commit_date/$fetch_state/$behind_status/$warn")
    done

    if (( ${#status_entries[@]} > 0 )); then
        SC_MARKETPLACE_ARGS+=(-e "SANDBOX_MARKETPLACE_STATUS=$(IFS=';'; printf '%s' "${status_entries[*]}")")
    fi
}

sc_marketplaces() {
    local workspace="${1:?sc_marketplaces needs the canonical workspace}"
    SC_MARKETPLACE_ARGS=()
    SC_MARKETPLACE_DESC="none"
    # shellcheck disable=SC2034  # consumed by the sourcing launcher
    SC_MARKETPLACE_LINES=()

    local stale_days="${SANDBOX_MARKETPLACE_STALE_DAYS:-14}"
    if [[ ! "$stale_days" =~ ^(0|[1-9][0-9]{0,11})$ ]]; then
        echo "ERROR: SANDBOX_MARKETPLACE_STALE_DAYS is set to '$stale_days', which is" >&2
        echo "       not a non-negative integer (0 disables the age warning, default 14)." >&2
        exit 1
    fi

    local dir explicit=false
    if [[ -n "${SANDBOX_MARKETPLACES_DIR:-}" ]]; then
        dir="$SANDBOX_MARKETPLACES_DIR"
        explicit=true
    else
        dir="$(sc_tier_config_dir claude)/marketplaces"
    fi

    if [[ ! -d "$dir" ]]; then
        if [[ "$explicit" == "true" ]]; then
            echo "ERROR: SANDBOX_MARKETPLACES_DIR is set to '$dir', which is not a" >&2
            echo "       directory. Refusing to launch without it — unset the variable" >&2
            echo "       to run with no marketplaces." >&2
            exit 1
        fi
        SC_MARKETPLACE_DESC="none ($dir does not exist)"
        return 0
    fi

    # Physical, like [[ -d ]] and the walk, so a `..` after a link means the same
    # directory to all three; CDPATH would send a relative name elsewhere.
    local real reason
    if _sc_real_dir -P "$dir"; then
        real="$_SC_REAL_DIR"
        reason="$(_sc_ro_mount_reason "$real")"
        [[ -n "$reason" ]] || reason="$(_sc_ro_workspace_reason "$real" "$dir" "$workspace")"
    else
        real="$dir"
        reason="it cannot be entered."
    fi
    if [[ -n "$reason" ]]; then
        echo "REFUSING to mount marketplaces: $real" >&2
        echo "  $reason" >&2
        echo "  Point SANDBOX_MARKETPLACES_DIR at a directory that holds ONLY" >&2
        echo "  marketplace checkouts (default: $(sc_tier_config_dir claude)/marketplaces)." >&2
        exit 1
    fi

    # Count what is actually there, so the launch line distinguishes "mounted, 3
    # marketplaces" from "mounted, and empty" — the second looks identical to a
    # working setup from the agent's side until a plugin is missing.
    #
    # Manifests PRESENT, not manifests valid: validating one means parsing JSON,
    # and this runs on the HOST, where jq is not a dependency this repo gets to
    # assume. The boot-side registration does parse them (the image has jq) and
    # warns per unusable file, so the exact figure surfaces there.
    local found=0 d
    if [[ -f "$real/.claude-plugin/marketplace.json" ]]; then
        found=1
    else
        for d in "$real"/*; do
            [[ -f "$d/.claude-plugin/marketplace.json" ]] && found=$((found + 1))
        done
    fi

    # shellcheck disable=SC2034  # all three are consumed by the sourcing launcher, not here
    SC_MARKETPLACE_ARGS=(-v "$real":/marketplaces:ro)
    # shellcheck disable=SC2034
    SC_MARKETPLACE_DESC="$real -> /marketplaces:ro ($found marketplace(s))"
    if (( found == 0 )); then
        echo "NOTE: $real holds no .claude-plugin/marketplace.json — mounting it" >&2
        echo "      anyway, but no marketplace will be registered." >&2
    elif command -v git >/dev/null 2>&1; then
        _sc_marketplace_freshness "$real" "$stale_days"
    fi
}

# ---------------------------------------------------------------------------
# Reference mounts  ->  sets SC_REFS_ARGS (array), SC_REFS_DESC
# ---------------------------------------------------------------------------
# SANDBOX_REFS is a comma-separated list of host directories to mount READ-ONLY
# at /refs/<name>, as material for the agent to read: another checkout, a
# library's source, a design archive. Every tier gets them; DESIGN.md says why.
#
#     SANDBOX_REFS=~/src/dockade,docs-b=/srv/b/docs
#
# <name> is the basename of the resolved path unless the entry says `name=path`.
# Two entries with one name are refused rather than suffixed: a /refs/docs-2
# would leave the agent guessing which is which. Every entry was named on
# purpose, so anything wrong with one is fatal, as with SANDBOX_MARKETPLACES_DIR.
#
# A symlink inside a ref resolves in the container's namespace, so one pointing
# at ~/.ssh dangles rather than leaks; what else inside a ref matters is
# _sc_ro_mount_reason's to find.
sc_refs() {
    # Both name matches: in another locale `=~` may let A-Z match an accented letter.
    local LC_ALL=C
    SC_REFS_ARGS=()
    SC_REFS_DESC="none"
    [[ -n "${SANDBOX_REFS:-}" ]] || return 0

    local entries entry name path real reason sensitive seen=" "
    _sc_deny_ref() {
        echo "REFUSING to mount ref '$entry' (from SANDBOX_REFS)" >&2
        echo "  $1" >&2
        exit 1
    }

    # Newlines become commas: `read` stops at the first one, and a multi-line
    # export would otherwise lose everything after it without a word.
    IFS=',' read -ra entries <<< "${SANDBOX_REFS//$'\n'/,}"
    for entry in "${entries[@]}"; do
        entry="$(printf '%s' "$entry" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [[ -n "$entry" ]] || continue

        name=""
        path="$entry"
        if [[ "$entry" =~ ^([A-Za-z0-9._-]+)=(.*)$ ]]; then
            name="${BASH_REMATCH[1]}"
            path="${BASH_REMATCH[2]}"
        fi
        # A quoted SANDBOX_REFS reaches us with its tildes unexpanded.
        # shellcheck disable=SC2088  # matching the literal tilde is the point
        [[ "$path" == "~" || "$path" == "~/"* ]] && path="$HOME${path:1}"

        [[ -d "$path" ]] || _sc_deny_ref "'$path' is not a directory."
        _sc_real_dir -L "$path" || _sc_deny_ref "'$path' cannot be entered."
        real="$_SC_REAL_DIR"
        reason="$(_sc_ro_mount_reason "$real")"
        [[ -z "$reason" ]] || _sc_deny_ref "$real: $reason"
        # docker -v splits on ':', so a path holding one would mount something else.
        [[ "$real" != *:* ]] || _sc_deny_ref "$real contains ':', which docker -v cannot mount."
        # The workspace only warns about these, because it may hold one by the
        # way; a ref that IS one was named on purpose, and has nothing else in it.
        for sensitive in "${_SC_CREDENTIAL_PATHS[@]}"; do
            if [[ "$real" == */"$sensitive" || "$real" == */"$sensitive"/* ]]; then
                _sc_deny_ref "$real is credential material ('$sensitive')."
            fi
        done

        [[ -n "$name" ]] || name="${real##*/}"
        # No leading dot: that would also allow `..`, and hide the ref from both
        # `ls /refs` and boundary-check.sh's /refs/*/ probe. It also keeps a ref
        # named `.claude` from becoming /refs/.claude. Claude's user settings
        # allow reads under /refs, and an extra directory given on the command
        # line does load skills from its root's .claude; the settings allow was
        # measured not to, so this rule is the margin should a release change
        # that (DESIGN.md, "Reference mounts"). sc_workspace_mount's rule is this
        # one less the leading '-', which a ref may have.
        if [[ ! "$name" =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*$ ]]; then
            _sc_deny_ref "'$name' is not a usable name under /refs; give one as name=path."
        fi
        [[ "$seen" != *" $name "* ]] || _sc_deny_ref "/refs/$name is already taken; give one as name=path."
        seen="$seen$name "

        _sc_warn_credentials "$real" "ref '$name'" "read"
        SC_REFS_ARGS+=(-v "$real":/refs/"$name":ro)
        if [[ "$SC_REFS_DESC" == "none" ]]; then
            SC_REFS_DESC="$real -> /refs/$name:ro"
        else
            SC_REFS_DESC="$SC_REFS_DESC"$'\n'"           $real -> /refs/$name:ro"
        fi
    done
}

# ---------------------------------------------------------------------------
# Operator customization  ->  sets SC_OPERATOR_DIR, SC_OPERATOR_ARGS (array),
#                             SC_CUSTOM_DESC
# ---------------------------------------------------------------------------
# sc_operator_config <tier> <canonical_workspace> <file>...
#
# The operator's own additions to a tier, per machine, from the tier's folder in the
# config home (sc_tier_config_dir): each <file> is a name in the format of the tier
# CLI's own file, such as CLAUDE.md, which the tier's boot appends to its baked
# instructions, or settings.json, which it merges over its baked settings.
# DESIGN.md, "Operator customization", says what may be extended and what stays
# fixed.
#
# Each named file that is present is mounted ALONE, read-only, at /operator/<file>,
# not the folder: the sandbox gets no host path it does not need, as for the plugin
# allowlist. A link, a dotfiles one say, is followed physically and its target is
# what is mounted. Absent, nothing is mounted and nothing is said. Present but
# unusable is fatal, as an explicit SANDBOX_MARKETPLACES_DIR is: the operator put it
# Refused: anything but a regular file, a dangling link included; what every
# read-only mount refuses (_sc_ro_mount_reason); a file the workspace can write, or
# reach on the way to (_sc_ro_workspace_reason), whatever ALLOW_UNSAFE_WORKSPACE
# says; a path holding ':', which docker -v splits on; and credential material, as
# for a ref (_sc_operator_path_reason shares the non-':' checks with
# sc_operator_image_prepare).
#
# SC_OPERATOR_DIR is the folder, resolved physically, or empty when there is none:
# for a later reader that builds from it rather than mounting it (as
# sc_operator_image_prepare does via sc_tier_config_dir). Never mounted.
#
# SC_CUSTOM_DESC is the launch banner's "Custom:" line, one entry per active
# customization, empty when there is none so the banner prints what it did before.
# Started here, so this runs before anything that adds to it with _sc_custom_add.
_sc_operator_path_reason() {
    local real="$1" path="$2" workspace="$3" reason sensitive
    reason="$(_sc_ro_mount_reason "$real")"
    if [[ -n "$reason" ]]; then
        echo "$real: $reason"
        return 0
    fi
    reason="$(_sc_ro_workspace_reason "$real" "$path" "$workspace")"
    if [[ -n "$reason" ]]; then
        echo "$real: $reason"
        return 0
    fi
    for sensitive in "${_SC_CREDENTIAL_PATHS[@]}"; do
        if [[ "$real" == */"$sensitive" || "$real" == */"$sensitive"/* ]]; then
            echo "$real is credential material ('$sensitive')."
            return 0
        fi
    done
}

# shellcheck disable=SC2034  # the globals are consumed by the sourcing launcher
sc_operator_config() {
    local tier="${1:?sc_operator_config needs a tier}"
    local workspace="${2:?sc_operator_config needs the canonical workspace}"
    shift 2
    local dir name path real reason
    SC_OPERATOR_DIR=""
    SC_OPERATOR_ARGS=()
    SC_CUSTOM_DESC=""
    dir="$(sc_tier_config_dir "$tier")" || exit 1
    [[ "$dir" == /* ]] || dir="$PWD/$dir"
    if [[ -d "$dir" ]]; then
        if ! _sc_real_dir -P "$dir"; then
            echo "REFUSING to read operator files: $dir" >&2
            echo "  it cannot be entered." >&2
            exit 1
        fi
        SC_OPERATOR_DIR="$_SC_REAL_DIR"
    fi

    _sc_deny_operator() {
        echo "REFUSING to mount operator file: $path" >&2
        echo "  $1" >&2
        echo "  Keep $name in $dir as a regular file of its own, outside every workspace:" >&2
        echo "  copy it there rather than linking it, or remove it to launch without it." >&2
        exit 1
    }

    for name in "$@"; do
        path="$dir/$name"
        [[ -e "$path" || -L "$path" ]] || continue
        [[ -e "$path" ]] || _sc_deny_operator "it is a link to nothing."
        [[ -f "$path" ]] || _sc_deny_operator "it is not a regular file."
        _sc_walk_end "$path" || _sc_deny_operator "its path could not be resolved."
        real="$_SC_WALK_END"
        reason="$(_sc_operator_path_reason "$real" "$path" "$workspace")"
        [[ -z "$reason" ]] || _sc_deny_operator "$reason"
        [[ "$real" != *:* ]] || _sc_deny_operator "$real contains ':', which docker -v cannot mount."
        SC_OPERATOR_ARGS+=(-v "$real":/operator/"$name":ro)
        _sc_custom_add "$real -> /operator/$name:ro"
    done
}

# _sc_custom_add <entry>: one more line for the banner's "Custom:" (sc_operator_config, sc_operator_image).
_sc_custom_add() {
    if [[ -z "${SC_CUSTOM_DESC:-}" ]]; then
        SC_CUSTOM_DESC="$1"
    else
        SC_CUSTOM_DESC="$SC_CUSTOM_DESC"$'\n'"           $1"
    fi
}

# ---------------------------------------------------------------------------
# Operator image guard
# ---------------------------------------------------------------------------
# sc_overlay_guard <base> <derived>
#
# Compares an operator-built overlay image against its tier base image (ids or
# tags) and prints each difference on the boundary to stdout, returning 1 when
# any is found, 0 when none, and 2 when the comparison could not run (docker
# failure or unreadable archive; error on stderr, stdout holding only any
# differences already found). Never `exit`s, tags, builds or changes a launcher,
# and checks every command's status so callers without `set -e` see errors too.
#
# What is compared and why:
# - RootFS.Layers: base layers must be a prefix of derived's (same base image).
# - Config.Entrypoint, Config.User, Config.Healthcheck: HEALTHCHECK runs via
#   docker exec as Config.User with the run's capabilities after the privilege
#   drop (moby's daemon/health.go).
# - /usr/local/bin (mode, numeric uid, numeric gid) and the four boundary scripts
#   entrypoint.sh, init-firewall.sh, boundary-check.sh and tier-setup.sh
#   (presence, type, mode, numeric uid, numeric gid, link target, bytes; mtime
#   ignored): tier-setup.sh runs as root before the firewall arms, and a script
#   or directory writable by the sandbox user lets the agent replace
#   boundary-check.sh, which `make boundary` runs as that user. Read from a
#   single `docker cp` tar archive of /usr/local/bin per container (never
#   extracted to disk, so the host umask and user play no part).
# - Config.Env: any derived entry whose name is read by the four base scripts
#   as `$NAME` or `${NAME`, or by bash at startup (BASH_ENV, ENV, SHELLOPTS,
#   BASHOPTS, POSIXLY_CORRECT, BASH_FUNC_*), must match an identical entry in
#   base.
#
# Catches an operator's mistake, not an adversary: the firewall, the non-root
# agent and the dropped capabilities hold either way.
#
# Raise SC_OVERLAY_GUARD_VERSION with any change to what is compared or how;
# the overlay build records it so a changed guard rebuilds stale overlays.
# shellcheck disable=SC2034  # consumed by sc_operator_image
SC_OVERLAY_GUARD_VERSION=1

_sc_overlay_cleanup() {
    trap - EXIT
    trap '' INT TERM
    local base_cid="$1" derived_cid="$2" tmp_dir="$3"
    [[ -z "$base_cid" ]] || docker rm -v "$base_cid" >/dev/null 2>&1 || true
    [[ -z "$derived_cid" ]] || docker rm -v "$derived_cid" >/dev/null 2>&1 || true
    [[ -z "$tmp_dir" ]] || rm -rf "$tmp_dir"
}

_sc_overlay_layers_prefix() {
    local base_json="$1" derived_json="$2"
    local b_str d_str i b_item d_item
    local -a b_layers=() d_layers=()
    if [[ "$base_json" != "null" && ( "$base_json" != "["* || "$base_json" != *"]" ) ]]; then
        return 2
    fi
    if [[ "$derived_json" != "null" && ( "$derived_json" != "["* || "$derived_json" != *"]" ) ]]; then
        return 2
    fi
    b_str="${base_json#[}"
    b_str="${b_str%]}"
    d_str="${derived_json#[}"
    d_str="${d_str%]}"
    if [[ "$base_json" != "null" && -n "${b_str// /}" ]]; then
        IFS=',' read -ra b_layers <<< "$b_str"
    fi
    if [[ "$derived_json" != "null" && -n "${d_str// /}" ]]; then
        IFS=',' read -ra d_layers <<< "$d_str"
    fi
    if (( ${#d_layers[@]} < ${#b_layers[@]} )); then
        return 1
    fi
    for (( i = 0; i < ${#b_layers[@]}; i++ )); do
        b_item="${b_layers[i]// /}"
        d_item="${d_layers[i]// /}"
        if [[ "$b_item" != "$d_item" ]]; then
            return 1
        fi
    done
    return 0
}

_sc_overlay_tar_entry() {
    local toc="$1" want="$2"
    SC_TAR_WANT="$want" awk '
        match($0, /[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}(:[0-9]{2})? /) {
            perms = $1
            split($2, og, "/")
            uid = og[1]
            gid = og[2]
            tchar = substr(perms, 1, 1)
            mode = substr(perms, 2, 9)
            rest = substr($0, RSTART + RLENGTH)
            target = ""
            path = rest
            if (tchar == "l") {
                idx = index(rest, " -> ")
                if (idx > 0) {
                    path = substr(rest, 1, idx - 1)
                    target = substr(rest, idx + 4)
                }
            } else if (tchar == "h") {
                idx = index(rest, " link to ")
                if (idx > 0) {
                    path = substr(rest, 1, idx - 1)
                }
            }
            raw = path
            sub(/^\.\//, "", path)
            sub(/\/$/, "", path)
            if (path == ENVIRON["SC_TAR_WANT"]) {
                if (path == "bin") {
                    etype = (tchar == "d") ? "dir" : "other"
                } else {
                    etype = (tchar == "-") ? "file" : ((tchar == "l") ? "link" : "other")
                }
                found = 1
                out_type = etype
                out_mode = mode
                out_uid = uid
                out_gid = gid
                out_raw = raw
                out_target = target
            }
        }
        END {
            if (found) {
                printf "%s\n%s\n%s\n%s\n%s\n%s\n", out_type, out_mode, out_uid, out_gid, out_raw, out_target
            }
        }
    ' <<< "$toc"
}

sc_overlay_guard() (
    local base="${1:-}" derived="${2:-}"
    if [[ $# -ne 2 || -z "$base" || -z "$derived" ]]; then
        echo "ERROR: sc_overlay_guard requires <base> and <derived> image arguments." >&2
        return 2
    fi

    local base_cid="" derived_cid="" tmp_dir=""
    trap '_sc_overlay_cleanup "$base_cid" "$derived_cid" "$tmp_dir"' EXIT
    # With EXIT alone, a signal during `docker create` loses the id it still prints, and
    # its container is left; a Ctrl-C that `docker cp` survives or never receives is
    # dropped. These run once the current command has finished and its result is stored.
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if ! tmp_dir="$(mktemp -d)"; then
        echo "ERROR: could not create temporary directory for image comparison." >&2
        return 2
    fi

    # 1. Inspect both images once: id, layers, Entrypoint, User, Healthcheck,
    #    and Env one JSON-encoded entry per line (keeps embedded newlines on one line).
    #    `{{.Id}}` fails on the CLI's typed response (its Go field is `ID`), so the
    #    CLI re-runs the whole template on the raw JSON with `missingkey=error`,
    #    where optional OCI keys (such as `Healthcheck` when none is set) are
    #    omitted. Hence `index` rather than dotted access for those lookups.
    local fmt
    fmt='{{.Id}}
{{json (index .RootFS "Layers")}}
{{json (index .Config "Entrypoint")}}
{{with (index .Config "User")}}{{json .}}{{else}}""{{end}}
{{json (index .Config "Healthcheck")}}
{{range (index .Config "Env")}}{{json .}}
{{end}}'

    local base_inspect derived_inspect
    if ! base_inspect="$(docker image inspect -f "$fmt" "$base")"; then
        echo "ERROR: failed to inspect base image '$base'." >&2
        return 2
    fi
    if ! derived_inspect="$(docker image inspect -f "$fmt" "$derived")"; then
        echo "ERROR: failed to inspect derived image '$derived'." >&2
        return 2
    fi

    local base_id="" base_layers="" base_entrypoint="" base_user="" base_healthcheck=""
    {
        IFS= read -r base_id || true
        IFS= read -r base_layers || true
        IFS= read -r base_entrypoint || true
        IFS= read -r base_user || true
        IFS= read -r base_healthcheck || true
        cat > "$tmp_dir/base.env"
    } <<< "$base_inspect"
    if [[ -z "$base_id" || -z "$base_layers" || -z "$base_entrypoint" || -z "$base_user" || -z "$base_healthcheck" ]]; then
        echo "ERROR: unexpected docker image inspect output for '$base'." >&2
        return 2
    fi

    local derived_id="" derived_layers="" derived_entrypoint="" derived_user="" derived_healthcheck=""
    {
        IFS= read -r derived_id || true
        IFS= read -r derived_layers || true
        IFS= read -r derived_entrypoint || true
        IFS= read -r derived_user || true
        IFS= read -r derived_healthcheck || true
        cat > "$tmp_dir/derived.env"
    } <<< "$derived_inspect"
    if [[ -z "$derived_id" || -z "$derived_layers" || -z "$derived_entrypoint" || -z "$derived_user" || -z "$derived_healthcheck" ]]; then
        echo "ERROR: unexpected docker image inspect output for '$derived'." >&2
        return 2
    fi

    local diffs=0 rc=0

    # 2. Cheap metadata checks first.
    _sc_overlay_layers_prefix "$base_layers" "$derived_layers" || rc=$?
    if (( rc == 2 )); then
        echo "ERROR: could not parse RootFS.Layers from docker image inspect output." >&2
        return 2
    elif (( rc != 0 )); then
        printf 'RootFS.Layers: base layers are not a prefix of derived layers\n'
        diffs=$((diffs + 1))
    fi
    if [[ "$base_entrypoint" != "$derived_entrypoint" ]]; then
        printf 'Config.Entrypoint: %s vs %s\n' "$base_entrypoint" "$derived_entrypoint"
        diffs=$((diffs + 1))
    fi
    if [[ "$base_user" != "$derived_user" ]]; then
        printf 'Config.User: %s vs %s\n' "$base_user" "$derived_user"
        diffs=$((diffs + 1))
    fi
    if [[ "$base_healthcheck" != "$derived_healthcheck" ]]; then
        printf 'Config.Healthcheck: %s vs %s\n' "$base_healthcheck" "$derived_healthcheck"
        diffs=$((diffs + 1))
    fi

    # 3. Create never-started containers by inspected id (not mutable tag) and
    #    copy /usr/local/bin once per container as a tar archive.
    if ! base_cid="$(docker create "$base_id" true)" || [[ -z "$base_cid" ]]; then
        echo "ERROR: failed to create container from base image '$base_id'." >&2
        return 2
    fi
    if ! derived_cid="$(docker create "$derived_id" true)" || [[ -z "$derived_cid" ]]; then
        echo "ERROR: failed to create container from derived image '$derived_id'." >&2
        return 2
    fi

    if ! docker cp "$base_cid:/usr/local/bin" - > "$tmp_dir/base.tar"; then
        echo "ERROR: failed to copy /usr/local/bin from base container '$base_cid'." >&2
        return 2
    fi
    if ! docker cp "$derived_cid:/usr/local/bin" - > "$tmp_dir/derived.tar"; then
        echo "ERROR: failed to copy /usr/local/bin from derived container '$derived_cid'." >&2
        return 2
    fi

    local base_toc derived_toc
    if ! base_toc="$(LC_ALL=C tar --numeric-owner -tvf "$tmp_dir/base.tar")"; then
        echo "ERROR: could not read /usr/local/bin archive from base image '$base_id'." >&2
        return 2
    fi
    if ! derived_toc="$(LC_ALL=C tar --numeric-owner -tvf "$tmp_dir/derived.tar")"; then
        echo "ERROR: could not read /usr/local/bin archive from derived image '$derived_id'." >&2
        return 2
    fi

    local b_meta d_meta
    local b_type="" b_mode="" b_uid="" b_gid="" b_raw="" b_target=""
    local d_type="" d_mode="" d_uid="" d_gid="" d_raw="" d_target=""

    b_meta="$(_sc_overlay_tar_entry "$base_toc" "bin")"
    d_meta="$(_sc_overlay_tar_entry "$derived_toc" "bin")"
    if [[ -z "$b_meta" || -z "$d_meta" ]]; then
        echo "ERROR: /usr/local/bin entry missing from archive." >&2
        return 2
    fi
    {
        IFS= read -r b_type || true
        IFS= read -r b_mode || true
        IFS= read -r b_uid || true
        IFS= read -r b_gid || true
        IFS= read -r b_raw || true
        IFS= read -r b_target || true
    } <<< "$b_meta"
    {
        IFS= read -r d_type || true
        IFS= read -r d_mode || true
        IFS= read -r d_uid || true
        IFS= read -r d_gid || true
        IFS= read -r d_raw || true
        IFS= read -r d_target || true
    } <<< "$d_meta"

    if [[ "$b_type" != "$d_type" ]]; then
        printf '/usr/local/bin: type (%s vs %s)\n' "$b_type" "$d_type"
        diffs=$((diffs + 1))
    else
        if [[ "$b_mode" != "$d_mode" ]]; then
            printf '/usr/local/bin: mode (%s vs %s)\n' "$b_mode" "$d_mode"
            diffs=$((diffs + 1))
        fi
        if [[ "$b_uid" != "$d_uid" ]]; then
            printf '/usr/local/bin: uid (%s vs %s)\n' "$b_uid" "$d_uid"
            diffs=$((diffs + 1))
        fi
        if [[ "$b_gid" != "$d_gid" ]]; then
            printf '/usr/local/bin: gid (%s vs %s)\n' "$b_gid" "$d_gid"
            diffs=$((diffs + 1))
        fi
    fi

    local script entry full_path
    : > "$tmp_dir/env_reads.txt"
    for script in entrypoint.sh init-firewall.sh boundary-check.sh tier-setup.sh; do
        entry="bin/$script"
        full_path="/usr/local/bin/$script"
        b_meta="$(_sc_overlay_tar_entry "$base_toc" "$entry")"
        d_meta="$(_sc_overlay_tar_entry "$derived_toc" "$entry")"

        b_type="" b_mode="" b_uid="" b_gid="" b_raw="" b_target=""
        d_type="" d_mode="" d_uid="" d_gid="" d_raw="" d_target=""
        if [[ -n "$b_meta" ]]; then
            {
                IFS= read -r b_type || true
                IFS= read -r b_mode || true
                IFS= read -r b_uid || true
                IFS= read -r b_gid || true
                IFS= read -r b_raw || true
                IFS= read -r b_target || true
            } <<< "$b_meta"
            if [[ "$b_type" == "file" ]]; then
                if ! tar -xO -f "$tmp_dir/base.tar" -- "$b_raw" > "$tmp_dir/scan_$script"; then
                    echo "ERROR: could not read $full_path from base archive." >&2
                    return 2
                fi
                {
                    grep -oE '\$[A-Za-z_][A-Za-z0-9_]*' "$tmp_dir/scan_$script" | sed 's/^\$//' || true
                    grep -oE '\$\{[A-Za-z_][A-Za-z0-9_]*' "$tmp_dir/scan_$script" | sed 's/^\${//' || true
                } | sort -u | while IFS= read -r vname; do
                    [[ -z "$vname" ]] || printf '%s %s\n' "$vname" "$script"
                done >> "$tmp_dir/env_reads.txt"
            fi
        fi
        if [[ -n "$d_meta" ]]; then
            {
                IFS= read -r d_type || true
                IFS= read -r d_mode || true
                IFS= read -r d_uid || true
                IFS= read -r d_gid || true
                IFS= read -r d_raw || true
                IFS= read -r d_target || true
            } <<< "$d_meta"
        fi

        if [[ -z "$b_meta" && -z "$d_meta" ]]; then
            continue
        elif [[ -n "$b_meta" && -z "$d_meta" ]]; then
            printf '%s: absent in derived (was %s)\n' "$full_path" "$b_type"
            diffs=$((diffs + 1))
        elif [[ -z "$b_meta" && -n "$d_meta" ]]; then
            printf '%s: added in derived (%s, was absent)\n' "$full_path" "$d_type"
            diffs=$((diffs + 1))
        elif [[ "$b_type" != "$d_type" ]]; then
            printf '%s: type (%s vs %s)\n' "$full_path" "$b_type" "$d_type"
            diffs=$((diffs + 1))
        else
            if [[ "$b_mode" != "$d_mode" ]]; then
                printf '%s: mode (%s vs %s)\n' "$full_path" "$b_mode" "$d_mode"
                diffs=$((diffs + 1))
            fi
            if [[ "$b_uid" != "$d_uid" ]]; then
                printf '%s: uid (%s vs %s)\n' "$full_path" "$b_uid" "$d_uid"
                diffs=$((diffs + 1))
            fi
            if [[ "$b_gid" != "$d_gid" ]]; then
                printf '%s: gid (%s vs %s)\n' "$full_path" "$b_gid" "$d_gid"
                diffs=$((diffs + 1))
            fi
            if [[ "$b_type" == "link" ]]; then
                if [[ "$b_target" != "$d_target" ]]; then
                    printf '%s: link target (%s vs %s)\n' "$full_path" "$b_target" "$d_target"
                    diffs=$((diffs + 1))
                fi
            elif [[ "$b_type" == "file" ]]; then
                if ! tar -xO -f "$tmp_dir/derived.tar" -- "$d_raw" > "$tmp_dir/d_script"; then
                    echo "ERROR: could not read $full_path from derived archive." >&2
                    return 2
                fi
                if ! cmp -s "$tmp_dir/scan_$script" "$tmp_dir/d_script"; then
                    printf '%s: content differs\n' "$full_path"
                    diffs=$((diffs + 1))
                fi
            fi
        fi
    done

    # 4. Config.Env: check variables read by base's boundary scripts ($NAME or
    #    ${NAME) and variables bash honours at startup.
    local line raw ename reason readers
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" ]] || continue
        raw="${line#\"}"
        raw="${raw%\"}"
        if [[ "$raw" == *=* ]]; then
            ename="${raw%%=*}"
        else
            ename="$raw"
        fi

        reason=""
        case "$ename" in
            BASH_ENV|ENV|SHELLOPTS|BASHOPTS|POSIXLY_CORRECT|BASH_FUNC_*)
                reason="bash at startup"
                ;;
            *)
                readers="$(SC_ENAME="$ename" awk '$1 == ENVIRON["SC_ENAME"] { if (s != "") s = s ", "; s = s $2 } END { print s }' "$tmp_dir/env_reads.txt")"
                if [[ -n "$readers" ]]; then
                    reason="read by $readers"
                fi
                ;;
        esac

        if [[ -n "$reason" ]]; then
            if ! grep -Fxq -- "$line" "$tmp_dir/base.env"; then
                printf 'ENV %s: %s\n' "$ename" "$reason"
                diffs=$((diffs + 1))
            fi
        fi
    done < "$tmp_dir/derived.env"

    if (( diffs > 0 )); then
        return 1
    fi
    return 0
)

# ---------------------------------------------------------------------------
# Overlay build gate  ->  sets SC_OVERLAY_SNAPSHOT, SC_OVERLAY_HASH,
#                         SC_OVERLAY_MANIFEST
# ---------------------------------------------------------------------------
# Answers the sibling-write risk left open in DESIGN.md, "Operator customization":
# a sandbox launched with ALLOW_UNSAFE_WORKSPACE, from an older checkout or under
# another config home can write a tier file linked into its workspace. Unlike an
# instructions or settings file, an overlay Dockerfile and its build context run as
# root in `docker build` on the host's network at that tier's next launch.
#
# Called by sc_operator_image_prepare and sc_operator_image (must be called in the
# caller's main shell, not inside a subshell: both functions return via globals and
# save/restore traps with `trap -p`, which inside a bash subshell still prints the
# parent's EXIT trap and would re-arm it there):
# - sc_overlay_gate <dir> <dockerfile> <recorded_hash> <recorded_manifest> [left_out...]
#   Manifests the build context (excluding top-level left-out names and the
#   Dockerfile's own name) and the Dockerfile through its links. Equal to
#   <recorded_hash> allows unasked with SC_OVERLAY_SNAPSHOT empty; otherwise copies
#   to a host temp snapshot via cp, shows the hash, escaped Dockerfile text and
#   changed paths on stderr, and asks [y/N] on a terminal (or honours
#   SANDBOX_OVERLAY_ALLOW=<snapshot_hash>). Returns the snapshot on yes.
# - sc_overlay_snapshot <dir> <dockerfile> <recorded_hash> [left_out...]
#   Unasked snapshot for rebuilding an already-allowed context; refuses and
#   removes the snapshot unless its hash equals <recorded_hash>.
_SC_OVERLAY_OWNED_SNAP=""
_SC_OVERLAY_TMP_BUILD=""
_SC_OVERLAY_STAGE_TAG=""
_SC_OVERLAY_TRAPS_ARMED=false
_SC_SAVED_TRAP_EXIT=""
_SC_SAVED_TRAP_INT=""
_SC_SAVED_TRAP_TERM=""
_SC_SAVED_TRAP_HUP=""
_SC_DIGEST=""
_SC_MANIFEST_TEXT=""
_SC_MANIFEST_HASH=""

_sc_overlay_cleanup_snap() {
    if [[ -n "${_SC_OVERLAY_OWNED_SNAP:-}" ]]; then
        chmod -R u+rwX -- "$_SC_OVERLAY_OWNED_SNAP" 2>/dev/null || true
        rm -rf -- "$_SC_OVERLAY_OWNED_SNAP" 2>/dev/null || true
        _SC_OVERLAY_OWNED_SNAP=""
    fi
}

_sc_overlay_cleanup_build() {
    if [[ -n "${_SC_OVERLAY_STAGE_TAG:-}" ]]; then
        docker rmi "$_SC_OVERLAY_STAGE_TAG" >/dev/null 2>&1 || true
        _SC_OVERLAY_STAGE_TAG=""
    fi
    if [[ -n "${_SC_OVERLAY_TMP_BUILD:-}" ]]; then
        rm -rf -- "$_SC_OVERLAY_TMP_BUILD" 2>/dev/null || true
        _SC_OVERLAY_TMP_BUILD=""
    fi
}

_sc_overlay_extract_trap_cmd() {
    local line="$1"
    [[ -n "$line" ]] || return 1
    eval "set -- $line"
    printf '%s' "${3-}"
}

_sc_overlay_restore_traps() {
    local sig var line
    for sig in EXIT INT TERM HUP; do
        var="_SC_SAVED_TRAP_$sig"
        line="${!var-}"
        if [[ -n "$line" ]]; then
            eval "$line"
        else
            trap - "$sig"
        fi
    done
    _SC_OVERLAY_TRAPS_ARMED=false
}

_sc_overlay_disarm_traps() {
    if [[ "${_SC_OVERLAY_TRAPS_ARMED:-false}" == "true" ]]; then
        _sc_overlay_restore_traps
    fi
}

_sc_overlay_hand_off() {
    _SC_OVERLAY_OWNED_SNAP=""
    _sc_overlay_disarm_traps
}

_sc_overlay_on_exit() {
    local rc=$?
    _sc_overlay_cleanup_snap
    _sc_overlay_cleanup_build
    _sc_overlay_disarm_traps
    if [[ -n "${_SC_SAVED_TRAP_EXIT:-}" ]]; then
        local cmd
        cmd="$(_sc_overlay_extract_trap_cmd "$_SC_SAVED_TRAP_EXIT" || true)"
        [[ -z "$cmd" ]] || eval "$cmd"
    fi
    return "$rc"
}

_sc_overlay_on_signal() {
    local sig="$1" num="$2" var line cmd=""
    _sc_overlay_cleanup_snap
    _sc_overlay_cleanup_build
    _sc_overlay_disarm_traps
    var="_SC_SAVED_TRAP_$sig"
    line="${!var-}"
    if [[ -n "$line" ]]; then
        cmd="$(_sc_overlay_extract_trap_cmd "$line" || true)"
    fi
    if [[ -n "$cmd" ]]; then
        eval "$cmd" || true
    fi
    exit $((128 + num))
}

# Must be called from the main shell, not a subshell (see sc_overlay_gate comment).
_sc_overlay_arm_traps() {
    local sig var
    for sig in EXIT INT TERM HUP; do
        var="_SC_SAVED_TRAP_$sig"
        printf -v "$var" '%s' "$(trap -p "$sig")"
    done
    _SC_OVERLAY_TRAPS_ARMED=true
    trap '_sc_overlay_on_exit' EXIT
    [[ "$_SC_SAVED_TRAP_INT" == "trap -- '' "* ]] || trap '_sc_overlay_on_signal INT 2' INT
    [[ "$_SC_SAVED_TRAP_TERM" == "trap -- '' "* ]] || trap '_sc_overlay_on_signal TERM 15' TERM
    [[ "$_SC_SAVED_TRAP_HUP" == "trap -- '' "* ]] || trap '_sc_overlay_on_signal HUP 1' HUP
}

_sc_overlay_die() {
    echo "REFUSING overlay build: $1" >&2
    _sc_overlay_cleanup_snap
    _sc_overlay_disarm_traps
    exit 1
}

_sc_overlay_printable_ascii() {
    local LC_ALL=C
    [[ "$1" =~ ^[[:print:]]+$ ]]
}

_sc_overlay_escape_glob() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\*/\\*}"
    s="${s//\?/\\?}"
    s="${s//\[/\\[}"
    printf '%s' "$s"
}

_sc_overlay_sha256_file() {
    local path="$1" out digest
    if ! out="$(sha256sum -- "$path")"; then
        _sc_overlay_die "sha256sum failed on '$path'."
    fi
    digest="${out%% *}"
    # GNU sha256sum prefixes the line with '\' when $path holds a backslash.
    [[ "$digest" != \\* ]] || digest="${digest#\\}"
    if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
        _sc_overlay_die "sha256sum returned an unexpected digest for '$path'."
    fi
    _SC_DIGEST="$digest"
}

_sc_overlay_sha256_str() {
    local str="$1" out digest
    if ! out="$(printf '%s' "$str" | sha256sum)"; then
        _sc_overlay_die "sha256sum failed."
    fi
    digest="${out%% *}"
    if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
        _sc_overlay_die "sha256sum returned an unexpected digest."
    fi
    _SC_DIGEST="$digest"
}

_sc_overlay_build_prune_args() {
    local dir_prefix="$1"
    shift
    local -a patterns=()
    local excl esc i
    _SC_PRUNE_ARGS=()
    for excl in "$@"; do
        [[ -n "$excl" && "$excl" != */* ]] || continue
        esc="$(_sc_overlay_escape_glob "$dir_prefix/$excl")"
        patterns+=(-path "$esc")
    done
    if ((${#patterns[@]} > 0)); then
        _SC_PRUNE_ARGS+=("(" "${patterns[0]}" "${patterns[1]}")
        for ((i = 2; i < ${#patterns[@]}; i += 2)); do
            _SC_PRUNE_ARGS+=(-o "${patterns[i]}" "${patterns[i+1]}")
        done
        _SC_PRUNE_ARGS+=(")" -prune -o)
    fi
}

_sc_overlay_manifest() {
    local dir="$1" dockerfile="$2" route_override="$3"
    shift 3
    local -a left_out=("$@")

    command -v sha256sum >/dev/null 2>&1 || _sc_overlay_die "sha256sum is required."
    command -v find >/dev/null 2>&1 || _sc_overlay_die "find is required."

    [[ -d "$dir" && -r "$dir" && -x "$dir" ]] || _sc_overlay_die "context directory '$dir' is missing or unreadable."
    local dir_clean="${dir%/}" dir_prefix
    [[ -n "$dir_clean" ]] || dir_clean="/"
    dir_prefix="$dir_clean"
    [[ "$dir_prefix" != "/" ]] || dir_prefix=""

    local df_name="${dockerfile##*/}"
    [[ -n "$df_name" ]] || _sc_overlay_die "invalid Dockerfile path '$dockerfile'."
    _sc_overlay_printable_ascii "$df_name" || _sc_overlay_die "Dockerfile name holds non-printable or non-ASCII bytes."
    [[ -e "$dockerfile" ]] || _sc_overlay_die "Dockerfile '$dockerfile' does not exist."
    [[ -f "$dockerfile" ]] || _sc_overlay_die "Dockerfile '$dockerfile' is not a regular file."
    [[ -r "$dockerfile" ]] || _sc_overlay_die "Dockerfile '$dockerfile' is not readable."

    _sc_overlay_build_prune_args "$dir_prefix" "$df_name" ${left_out[@]+"${left_out[@]}"}

    local rec type mode relpath find_rc=99
    local -a entries=()
    while IFS= read -r -d '' rec; do
        if [[ "$rec" == __SC_FIND_RC__$'\t'* ]]; then
            find_rc="${rec#__SC_FIND_RC__$'\t'}"
            continue
        fi
        type="${rec%%$'\t'*}"
        rec="${rec#*$'\t'}"
        mode="${rec%%$'\t'*}"
        relpath="${rec#*$'\t'}"
        case "$type" in
            f|d|l) ;;
            *) _sc_overlay_die "unsupported entry type '$type' in '$dir'." ;;
        esac
        if ! _sc_overlay_printable_ascii "$relpath"; then
            _sc_overlay_die "entry name in '$dir' holds non-printable or non-ASCII bytes."
        fi
        if [[ "$type" == "f" && ! -r "$dir_clean/$relpath" ]]; then
            _sc_overlay_die "unreadable file '$relpath' in '$dir'."
        fi
        if [[ "$type" == "d" && ( ! -r "$dir_clean/$relpath" || ! -x "$dir_clean/$relpath" ) ]]; then
            _sc_overlay_die "unreadable directory '$relpath' in '$dir'."
        fi
        entries+=("$type"$'\t'"$mode"$'\t'"$relpath")
    done < <(
        rc=0
        LC_ALL=C find -H "$dir" -mindepth 1 ${_SC_PRUNE_ARGS[@]+"${_SC_PRUNE_ARGS[@]}"} -printf '%y\t%04m\t%P\0' 2>/dev/null || rc=$?
        printf '__SC_FIND_RC__\t%d\0' "$rc"
    )
    if [[ "$find_rc" != "0" ]]; then
        _sc_overlay_die "failed to scan '$dir' (find exited $find_rc)."
    fi

    local -a sorted_entries=()
    local line sort_rc=99
    if ((${#entries[@]} > 0)); then
        while IFS= read -r line; do
            if [[ "$line" == __SC_SORT_RC__$'\t'* ]]; then
                sort_rc="${line#__SC_SORT_RC__$'\t'}"
                continue
            fi
            sorted_entries+=("$line")
        done < <(
            rc=0
            printf '%s\n' "${entries[@]}" | LC_ALL=C sort -t $'\t' -k3,3 || rc=$?
            printf '__SC_SORT_RC__\t%d\n' "$rc"
        )
        if [[ "$sort_rc" != "0" ]]; then
            _sc_overlay_die "failed to sort entries in '$dir'."
        fi
    fi

    local df_mode df_digest df_route df_route_digest
    if ! df_mode="$(LC_ALL=C find -L "$dockerfile" -maxdepth 0 -printf '%04m' 2>/dev/null)" || [[ ! "$df_mode" =~ ^[0-7]{4}$ ]]; then
        _sc_overlay_die "failed to read mode of Dockerfile '$dockerfile'."
    fi
    _sc_overlay_sha256_file "$dockerfile"
    df_digest="$_SC_DIGEST"
    if [[ -n "$route_override" ]]; then
        df_route="$route_override"
    elif [[ -L "$dockerfile" ]]; then
        if ! df_route="$(readlink -f -- "$dockerfile" && printf x)"; then
            _sc_overlay_die "failed to resolve link target of Dockerfile '$dockerfile'."
        fi
        df_route="${df_route%$'\nx'}"
    else
        df_route="file"
    fi
    _sc_overlay_sha256_str "$df_route"
    df_route_digest="$_SC_DIGEST"

    local -a lines=(
        "dockerfile"$'\t'"$df_mode"$'\t'"$df_digest"$'\t'"$df_name"
        "dockerfile-link"$'\t'"-"$'\t'"$df_route_digest"$'\t'"$df_name (link)"
    )
    local entry target
    for entry in ${sorted_entries[@]+"${sorted_entries[@]}"}; do
        type="${entry%%$'\t'*}"
        entry="${entry#*$'\t'}"
        mode="${entry%%$'\t'*}"
        relpath="${entry#*$'\t'}"
        case "$type" in
            f)
                _sc_overlay_sha256_file "$dir_clean/$relpath"
                lines+=("file"$'\t'"$mode"$'\t'"$_SC_DIGEST"$'\t'"$relpath")
                ;;
            d)
                lines+=("dir"$'\t'"$mode"$'\t'"-"$'\t'"$relpath")
                ;;
            l)
                if ! target="$(readlink -- "$dir_clean/$relpath" && printf x)"; then
                    _sc_overlay_die "failed to read symlink '$relpath' in '$dir'."
                fi
                target="${target%$'\nx'}"
                _sc_overlay_sha256_str "$target"
                lines+=("link"$'\t'"$mode"$'\t'"$_SC_DIGEST"$'\t'"$relpath")
                ;;
        esac
    done

    local manifest=""
    for line in "${lines[@]}"; do
        manifest="${manifest:+$manifest$'\n'}$line"
    done
    _sc_overlay_sha256_str "$manifest"
    _SC_MANIFEST_TEXT="$manifest"
    _SC_MANIFEST_HASH="$_SC_DIGEST"
}

_sc_overlay_create_snapshot() {
    local dir="$1" dockerfile="$2"
    shift 2
    local -a left_out=("$@")

    local snap
    if ! snap="$(mktemp -d "${TMPDIR:-/tmp}/dockade-overlay.XXXXXX" 2>/dev/null)"; then
        _sc_overlay_die "failed to create temporary snapshot directory."
    fi
    _SC_OVERLAY_OWNED_SNAP="$snap"
    _sc_overlay_arm_traps

    local dir_clean="${dir%/}" dir_prefix
    [[ -n "$dir_clean" ]] || dir_clean="/"
    dir_prefix="$dir_clean"
    [[ "$dir_prefix" != "/" ]] || dir_prefix=""
    local df_name="${dockerfile##*/}"

    _sc_overlay_build_prune_args "$dir_prefix" "$df_name" ${left_out[@]+"${left_out[@]}"}

    local -a top_entries=()
    local entry find_rc=99
    while IFS= read -r -d '' entry; do
        if [[ "$entry" == __SC_FIND_RC__$'\t'* ]]; then
            find_rc="${entry#__SC_FIND_RC__$'\t'}"
            continue
        fi
        top_entries+=("$entry")
    done < <(
        rc=0
        LC_ALL=C find -H "$dir" -mindepth 1 -maxdepth 1 ${_SC_PRUNE_ARGS[@]+"${_SC_PRUNE_ARGS[@]}"} -print0 2>/dev/null || rc=$?
        printf '__SC_FIND_RC__\t%d\0' "$rc"
    )
    if [[ "$find_rc" != "0" ]]; then
        _sc_overlay_die "failed to list '$dir' for snapshot."
    fi
    if ((${#top_entries[@]} > 0)); then
        if ! cp -RPp -- "${top_entries[@]}" "$snap/"; then
            _sc_overlay_die "failed to copy overlay context from '$dir'."
        fi
    fi

    [[ -e "$dockerfile" && -f "$dockerfile" && -r "$dockerfile" ]] || _sc_overlay_die "Dockerfile '$dockerfile' is unreadable or not a regular file."
    local df_route
    if [[ -L "$dockerfile" ]]; then
        if ! df_route="$(readlink -f -- "$dockerfile" && printf x)"; then
            _sc_overlay_die "failed to resolve link target of Dockerfile '$dockerfile'."
        fi
        df_route="${df_route%$'\nx'}"
    else
        df_route="file"
    fi
    if ! cp -Lp -- "$dockerfile" "$snap/$df_name"; then
        _sc_overlay_die "failed to copy Dockerfile '$dockerfile'."
    fi

    _sc_overlay_manifest "$snap" "$snap/$df_name" "$df_route" ${left_out[@]+"${left_out[@]}"}
}

_sc_overlay_print_escaped_file() {
    local path="$1"
    if ! (
        set -o pipefail
        LC_ALL=C od -An -tx1 -v -- "$path" | LC_ALL=C awk '
        BEGIN {
            for (i = 0; i < 256; i++) {
                hex = sprintf("%02x", i)
                if (i == 9 || i == 10 || (i >= 32 && i <= 126))
                    tbl[hex] = sprintf("%c", i)
                else
                    tbl[hex] = "\\x" hex
            }
        }
        {
            for (i = 1; i <= NF; i++) {
                printf "%s", tbl[$i]
                last = $i
                seen = 1
            }
        }
        END {
            if (seen && last != "0a") printf "\n"
        }'
    ); then
        _sc_overlay_die "failed to read Dockerfile '$path' for display."
    fi
}

_sc_overlay_print_summary() {
    local snap_hash="$1" snap_manifest="$2" snap_df="$3" recorded_hash="$4" recorded_manifest="$5"
    local effective_recorded=""
    if [[ -n "$recorded_hash" && -n "$recorded_manifest" ]]; then
        _sc_overlay_sha256_str "$recorded_manifest"
        if [[ "$_SC_DIGEST" == "$recorded_hash" ]]; then
            effective_recorded="$recorded_manifest"
        fi
    fi

    local -A snap_lines=() rec_lines=() key_display=()
    local line kind display key
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        kind="${line%%$'\t'*}"
        display="${line##*$'\t'}"
        case "$kind" in
            dockerfile) key="D:$display" ;;
            dockerfile-link) key="L:$display" ;;
            *) key="E:$display" ;;
        esac
        snap_lines["$key"]="$line"
        key_display["$key"]="$display"
    done <<< "$snap_manifest"

    if [[ -n "$effective_recorded" ]]; then
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            kind="${line%%$'\t'*}"
            display="${line##*$'\t'}"
            case "$kind" in
                dockerfile) key="D:$display" ;;
                dockerfile-link) key="L:$display" ;;
                *) key="E:$display" ;;
            esac
            rec_lines["$key"]="$line"
            key_display["$key"]="$display"
        done <<< "$effective_recorded"
    fi

    local -a changed_lines=()
    local -a all_keys=("${!key_display[@]}")
    if ((${#all_keys[@]} > 0)); then
        while IFS= read -r key; do
            [[ -n "$key" ]] || continue
            display="${key_display[$key]}"
            if [[ -z "${rec_lines[$key]+x}" ]]; then
                changed_lines+=("  added: $display")
            elif [[ -z "${snap_lines[$key]+x}" ]]; then
                changed_lines+=("  removed: $display")
            elif [[ "${snap_lines[$key]}" != "${rec_lines[$key]}" ]]; then
                changed_lines+=("  changed: $display")
            fi
        done < <(printf '%s\n' "${all_keys[@]}" | LC_ALL=C sort -u)
    fi

    echo "Overlay build context changed (snapshot hash: $snap_hash)." >&2
    if ((${#changed_lines[@]} > 0)); then
        echo "Changed paths:" >&2
        printf '%s\n' "${changed_lines[@]}" >&2
    fi
    echo "--- Dockerfile ($snap_hash) ---" >&2
    _sc_overlay_print_escaped_file "$snap_df" >&2
    echo "--- end Dockerfile ---" >&2
}

# shellcheck disable=SC2034  # the globals are consumed by the sourcing launcher
sc_overlay_gate() {
    local dir="${1:?sc_overlay_gate needs a context directory}"
    local dockerfile="${2:?sc_overlay_gate needs a Dockerfile path}"
    local recorded_hash="${3-}"
    local recorded_manifest="${4-}"
    shift 4 || _sc_overlay_die "sc_overlay_gate requires 4 arguments."
    local -a left_out=("$@")

    _sc_overlay_manifest "$dir" "$dockerfile" "" ${left_out[@]+"${left_out[@]}"}
    if [[ -n "$recorded_hash" && "$_SC_MANIFEST_HASH" == "$recorded_hash" ]]; then
        SC_OVERLAY_SNAPSHOT=""
        SC_OVERLAY_HASH="$_SC_MANIFEST_HASH"
        SC_OVERLAY_MANIFEST="$_SC_MANIFEST_TEXT"
        return 0
    fi

    _sc_overlay_create_snapshot "$dir" "$dockerfile" ${left_out[@]+"${left_out[@]}"}
    local snap="$_SC_OVERLAY_OWNED_SNAP"
    local snap_hash="$_SC_MANIFEST_HASH"
    local snap_manifest="$_SC_MANIFEST_TEXT"
    local snap_df="$snap/${dockerfile##*/}"

    if [[ -n "$recorded_hash" && "$snap_hash" == "$recorded_hash" ]]; then
        _sc_overlay_cleanup_snap
        _sc_overlay_disarm_traps
        SC_OVERLAY_SNAPSHOT=""
        SC_OVERLAY_HASH="$snap_hash"
        SC_OVERLAY_MANIFEST="$snap_manifest"
        return 0
    fi

    if [[ -n "${SANDBOX_OVERLAY_ALLOW:-}" ]]; then
        if [[ "$SANDBOX_OVERLAY_ALLOW" == "$snap_hash" ]]; then
            _sc_overlay_hand_off
            SC_OVERLAY_SNAPSHOT="$snap"
            SC_OVERLAY_HASH="$snap_hash"
            SC_OVERLAY_MANIFEST="$snap_manifest"
            return 0
        fi
        _sc_overlay_print_summary "$snap_hash" "$snap_manifest" "$snap_df" "$recorded_hash" "$recorded_manifest"
        _sc_overlay_die "SANDBOX_OVERLAY_ALLOW does not match snapshot hash '$snap_hash'."
    fi

    _sc_overlay_print_summary "$snap_hash" "$snap_manifest" "$snap_df" "$recorded_hash" "$recorded_manifest"
    if [[ ! -t 0 || ! -t 2 ]]; then
        _sc_overlay_die "stdin and stderr must both be terminals to confirm, or set SANDBOX_OVERLAY_ALLOW=$snap_hash."
    fi

    local reply=""
    printf 'Build overlay with this context? [y/N] ' >&2
    if ! IFS= read -r reply; then
        reply=""
    fi
    case "$reply" in
        y|Y|yes) ;;
        *) _sc_overlay_die "operator declined." ;;
    esac

    _sc_overlay_hand_off
    SC_OVERLAY_SNAPSHOT="$snap"
    SC_OVERLAY_HASH="$snap_hash"
    SC_OVERLAY_MANIFEST="$snap_manifest"
}

# shellcheck disable=SC2034  # the globals are consumed by the sourcing launcher
sc_overlay_snapshot() {
    local dir="${1:?sc_overlay_snapshot needs a context directory}"
    local dockerfile="${2:?sc_overlay_snapshot needs a Dockerfile path}"
    local recorded_hash="${3-}"
    shift 3 || _sc_overlay_die "sc_overlay_snapshot requires 3 arguments."
    local -a left_out=("$@")

    [[ -n "$recorded_hash" ]] || _sc_overlay_die "no recorded overlay hash to match."
    _sc_overlay_manifest "$dir" "$dockerfile" "" ${left_out[@]+"${left_out[@]}"}

    _sc_overlay_create_snapshot "$dir" "$dockerfile" ${left_out[@]+"${left_out[@]}"}
    local snap="$_SC_OVERLAY_OWNED_SNAP"
    local snap_hash="$_SC_MANIFEST_HASH"
    local snap_manifest="$_SC_MANIFEST_TEXT"

    if [[ "$snap_hash" != "$recorded_hash" ]]; then
        _sc_overlay_die "overlay context changed (expected '$recorded_hash', got '$snap_hash')."
    fi

    _sc_overlay_hand_off
    SC_OVERLAY_SNAPSHOT="$snap"
    SC_OVERLAY_HASH="$snap_hash"
    SC_OVERLAY_MANIFEST="$snap_manifest"
}

# ---------------------------------------------------------------------------
# Operator image layer  ->  sets SC_RUN_IMAGE, appends to SC_CUSTOM_DESC
# ---------------------------------------------------------------------------
# When ~/.config/dockade/<tier>/Dockerfile exists, each launch builds (or reuses)
# a per-base-tag overlay image `<base_tag>-operator` on top of the tier image.
# Split into two steps so placement refusals, credential warnings, and the
# changed-context prompt (sc_overlay_gate) run BEFORE any base image build:
#   - sc_operator_image_prepare <tier> <canonical_workspace> <base_tag> [left_out...]
#   - sc_operator_image <rebuild> [--no-cache]
_SC_OVERLAY_ACTIVE=false
_SC_OVERLAY_DIR=""
_SC_OVERLAY_DOCKERFILE=""
_SC_OVERLAY_BASE_TAG=""
_SC_OVERLAY_TAG=""
_SC_OVERLAY_LEFT_OUT=()
_SC_OVERLAY_REC_HASH=""
_SC_OVERLAY_REC_BASE=""
_SC_OVERLAY_REC_GUARD=""
_SC_OVERLAY_REC_MANIFEST=""

# _sc_overlay_dockerfile_vars <dockerfile>
# Emits "<start_lineno>\t<name>" for every ENV and ARG variable in <dockerfile>,
# joining "\" line continuations, skipping "#" comments, matching ENV/ARG in any
# case, and handling both k=v (single or multi-pair) and legacy k v ENV forms as
# well as multi-name ARG.
_sc_overlay_dockerfile_vars() {
    LC_ALL=C awk '
    function emit_tokens(rest, lineno, is_arg,    i, n, c, q, tok, eq, first, key) {
        n = length(rest)
        i = 1
        first = 1
        while (i <= n) {
            while (i <= n && substr(rest, i, 1) ~ /[ \t]/) i++
            if (i > n) break
            tok = ""
            q = ""
            while (i <= n) {
                c = substr(rest, i, 1)
                if (q == "") {
                    if (c ~ /[ \t]/) break
                    if (c == "\"" || c == "\047") {
                        q = c
                        i++
                        continue
                    }
                    if (c == "\\" && i < n) {
                        i++
                        tok = tok substr(rest, i, 1)
                        i++
                        continue
                    }
                    tok = tok c
                } else if (q == "\"") {
                    if (c == "\\") {
                        if (i < n) {
                            i++
                            tok = tok substr(rest, i, 1)
                            i++
                            continue
                        }
                    } else if (c == "\"") {
                        q = ""
                        i++
                        continue
                    }
                    tok = tok c
                } else {
                    if (c == "\047") {
                        q = ""
                        i++
                        continue
                    }
                    tok = tok c
                }
                i++
            }
            if (tok == "") continue
            eq = index(tok, "=")
            if (is_arg) {
                key = (eq > 0) ? substr(tok, 1, eq - 1) : tok
                if (key != "") printf "%d\t%s\n", lineno, key
            } else {
                if (first && eq == 0) {
                    printf "%d\t%s\n", lineno, tok
                    return
                }
                if (eq > 0) {
                    key = substr(tok, 1, eq - 1)
                    if (key != "") printf "%d\t%s\n", lineno, key
                }
            }
            first = 0
        }
    }
    function process_stmt(s, lineno,    kw, rest) {
        sub(/^[ \t]+/, "", s)
        if (s == "") return
        if (match(s, /^[A-Za-z]+([ \t]+|$)/)) {
            kw = toupper(substr(s, 1, RLENGTH))
            sub(/[ \t]+$/, "", kw)
            rest = substr(s, RLENGTH + 1)
            if (kw == "ENV") emit_tokens(rest, lineno, 0)
            else if (kw == "ARG") emit_tokens(rest, lineno, 1)
        }
    }
    {
        sub(/\r$/, "")
        trimmed = $0
        sub(/^[ \t]+/, "", trimmed)
        if (!cont) {
            if (trimmed == "" || substr(trimmed, 1, 1) == "#") next
            start = NR
            stmt = $0
        } else {
            if (trimmed == "" || substr(trimmed, 1, 1) == "#") next
            stmt = stmt " " trimmed
        }
        if (stmt ~ /\\[ \t]*$/) {
            sub(/\\[ \t]*$/, "", stmt)
            cont = 1
            next
        }
        cont = 0
        process_stmt(stmt, start)
    }
    END {
        if (cont) process_stmt(stmt, start)
    }' "$1"
}

_sc_overlay_warn_credentials() {
    local df="$1" lineno vname
    while IFS=$'\t' read -r lineno vname; do
        [[ -n "$vname" ]] || continue
        if credential_shaped_name "$vname"; then
            echo "WARNING: $df:$lineno sets $vname, a name that looks like a credential. Anything in the image is readable in the sandbox (and visible in image history), and a write-capable credential must never be in the sandbox." >&2
        fi
    done < <(_sc_overlay_dockerfile_vars "$df")
}

_sc_dockerfile_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//\$/\\\$}"
    printf '%s' "$s"
}

# shellcheck disable=SC2034  # globals consumed by sc_operator_image and the launcher
sc_operator_image_prepare() {
    local tier="${1:?sc_operator_image_prepare needs a tier}"
    local workspace="${2:?sc_operator_image_prepare needs the canonical workspace}"
    local base_tag="${3:?sc_operator_image_prepare needs a base tag}"
    shift 3
    local -a left_out=("$@")

    _sc_overlay_cleanup_snap
    _sc_overlay_cleanup_build
    _sc_overlay_disarm_traps

    SC_RUN_IMAGE="$base_tag"
    SC_OVERLAY_SNAPSHOT=""
    SC_OVERLAY_HASH=""
    SC_OVERLAY_MANIFEST=""
    _SC_OVERLAY_ACTIVE=false
    _SC_OVERLAY_DIR=""
    _SC_OVERLAY_DOCKERFILE=""
    _SC_OVERLAY_BASE_TAG="$base_tag"
    _SC_OVERLAY_TAG="${base_tag}-operator"
    _SC_OVERLAY_LEFT_OUT=()
    _SC_OVERLAY_REC_HASH=""
    _SC_OVERLAY_REC_BASE=""
    _SC_OVERLAY_REC_GUARD=""
    _SC_OVERLAY_REC_MANIFEST=""

    local dir dockerfile
    dir="$(sc_tier_config_dir "$tier")" || exit 1
    [[ "$dir" == /* ]] || dir="$PWD/$dir"
    dockerfile="$dir/Dockerfile"

    [[ -e "$dockerfile" || -L "$dockerfile" ]] || return 0

    _sc_deny_overlay_prep() {
        echo "REFUSING operator image overlay: $1" >&2
        echo "  $2" >&2
        echo "  Keep Dockerfile and its build context in $dir outside every workspace," >&2
        echo "  and remove any credential material or the overlay Dockerfile to launch without it." >&2
        exit 1
    }

    [[ -e "$dockerfile" ]] || _sc_deny_overlay_prep "$dockerfile" "it is a link to nothing."
    [[ -f "$dockerfile" ]] || _sc_deny_overlay_prep "$dockerfile" "it is not a regular file."
    [[ -r "$dockerfile" ]] || _sc_deny_overlay_prep "$dockerfile" "it is not readable."

    local dir_real df_real reason
    _sc_real_dir -P "$dir" || _sc_deny_overlay_prep "$dir" "it cannot be entered."
    dir_real="$_SC_REAL_DIR"
    reason="$(_sc_operator_path_reason "$dir_real" "$dir" "$workspace")"
    [[ -z "$reason" ]] || _sc_deny_overlay_prep "$dir" "$reason"

    _sc_walk_end "$dockerfile" || _sc_deny_overlay_prep "$dockerfile" "its path could not be resolved."
    df_real="$_SC_WALK_END"
    reason="$(_sc_operator_path_reason "$df_real" "$dockerfile" "$workspace")"
    [[ -z "$reason" ]] || _sc_deny_overlay_prep "$dockerfile" "$reason"

    local dir_prefix="$dir_real" rel sensitive find_rc=99
    [[ "$dir_prefix" != "/" ]] || dir_prefix=""
    _sc_overlay_build_prune_args "$dir_prefix" ${left_out[@]+"${left_out[@]}"}
    while IFS= read -r -d '' rel; do
        if [[ "$rel" == __SC_FIND_RC__$'\t'* ]]; then
            find_rc="${rel#__SC_FIND_RC__$'\t'}"
            continue
        fi
        for sensitive in "${_SC_CREDENTIAL_PATHS[@]}"; do
            if [[ "$rel" == "$sensitive" || "$rel" == */"$sensitive" \
               || "$rel" == "$sensitive"/* || "$rel" == */"$sensitive"/* ]]; then
                _sc_deny_overlay_prep "$dir_real/$rel" "$dir_real/$rel is credential material ('$sensitive')."
            fi
        done
    done < <(
        rc=0
        LC_ALL=C find -H "$dir_real" -mindepth 1 ${_SC_PRUNE_ARGS[@]+"${_SC_PRUNE_ARGS[@]}"} -printf '%P\0' 2>/dev/null || rc=$?
        printf '__SC_FIND_RC__\t%d\0' "$rc"
    )
    if [[ "$find_rc" != "0" ]]; then
        _sc_deny_overlay_prep "$dir_real" "failed to scan build context (find exited $find_rc)."
    fi

    _sc_overlay_warn_credentials "$dockerfile"

    local inspect_tmp=""
    if ! inspect_tmp="$(mktemp "${TMPDIR:-/tmp}/dockade-overlay-inspect.XXXXXX" 2>/dev/null)"; then
        echo "ERROR: could not create temporary file for image label inspection." >&2
        exit 1
    fi
    # `index` on the CLI's typed `.Config` (a struct pointer) always errors, so the
    # CLI runs this template on the raw JSON, the Engine API's shape and the path
    # sc_overlay_guard's template takes: a missing label key renders `<no value>`,
    # normalised below. The `else` gives a label-less image the same four empty
    # fields, so the CLI's trailing newline is never read into a field.
    if docker image inspect -f '{{with (index .Config "Labels")}}{{index . "dockade.overlay.context"}}{{"\x00"}}{{index . "dockade.overlay.base"}}{{"\x00"}}{{index . "dockade.overlay.guard"}}{{"\x00"}}{{index . "dockade.overlay.manifest"}}{{"\x00"}}{{else}}{{"\x00"}}{{"\x00"}}{{"\x00"}}{{"\x00"}}{{end}}' "$_SC_OVERLAY_TAG" >"$inspect_tmp" 2>/dev/null; then
        {
            IFS= read -r -d '' _SC_OVERLAY_REC_HASH || true
            IFS= read -r -d '' _SC_OVERLAY_REC_BASE || true
            IFS= read -r -d '' _SC_OVERLAY_REC_GUARD || true
            IFS= read -r -d '' _SC_OVERLAY_REC_MANIFEST || true
        } <"$inspect_tmp"
    fi
    rm -f -- "$inspect_tmp"
    [[ "$_SC_OVERLAY_REC_HASH" == "<no value>" ]] && _SC_OVERLAY_REC_HASH=""
    [[ "$_SC_OVERLAY_REC_BASE" == "<no value>" ]] && _SC_OVERLAY_REC_BASE=""
    [[ "$_SC_OVERLAY_REC_GUARD" == "<no value>" ]] && _SC_OVERLAY_REC_GUARD=""
    [[ "$_SC_OVERLAY_REC_MANIFEST" == "<no value>" ]] && _SC_OVERLAY_REC_MANIFEST=""
    if [[ "$_SC_OVERLAY_REC_MANIFEST" == base64:* ]]; then
        _SC_OVERLAY_REC_MANIFEST="$(printf '%s' "${_SC_OVERLAY_REC_MANIFEST#base64:}" | base64 -d 2>/dev/null || true)"
    fi

    sc_overlay_gate "$dir" "$dockerfile" "$_SC_OVERLAY_REC_HASH" "$_SC_OVERLAY_REC_MANIFEST" \
        ${left_out[@]+"${left_out[@]}"}
    if [[ -n "${SC_OVERLAY_SNAPSHOT:-}" ]]; then
        _SC_OVERLAY_OWNED_SNAP="$SC_OVERLAY_SNAPSHOT"
        _sc_overlay_arm_traps
    fi

    _SC_OVERLAY_ACTIVE=true
    _SC_OVERLAY_DIR="$dir"
    _SC_OVERLAY_DOCKERFILE="$dockerfile"
    _SC_OVERLAY_LEFT_OUT=(${left_out[@]+"${left_out[@]}"})
}

# shellcheck disable=SC2034  # SC_RUN_IMAGE is consumed by the sourcing launcher
sc_operator_image() {
    local rebuild="${1:-false}" no_cache="${2:-}"
    [[ "${_SC_OVERLAY_ACTIVE:-false}" == "true" ]] || return 0

    local base_id=""
    if ! base_id="$(docker image inspect -f '{{.Id}}' "$_SC_OVERLAY_BASE_TAG")" || [[ -z "$base_id" ]]; then
        echo "ERROR: could not inspect base image '$_SC_OVERLAY_BASE_TAG'." >&2
        exit 1
    fi

    if [[ -z "${SC_OVERLAY_SNAPSHOT:-}" ]] \
        && [[ "$_SC_OVERLAY_REC_BASE" == "$base_id" ]] \
        && [[ "$_SC_OVERLAY_REC_GUARD" == "$SC_OVERLAY_GUARD_VERSION" ]] \
        && [[ "$rebuild" != "true" ]] \
        && [[ "$no_cache" != "--no-cache" ]]; then
        SC_RUN_IMAGE="$_SC_OVERLAY_TAG"
        _sc_custom_add "$_SC_OVERLAY_DOCKERFILE -> $_SC_OVERLAY_TAG (reused)"
        return 0
    fi

    if [[ -z "${SC_OVERLAY_SNAPSHOT:-}" ]]; then
        sc_overlay_snapshot "$_SC_OVERLAY_DIR" "$_SC_OVERLAY_DOCKERFILE" "$_SC_OVERLAY_REC_HASH" \
            ${_SC_OVERLAY_LEFT_OUT[@]+"${_SC_OVERLAY_LEFT_OUT[@]}"}
        _SC_OVERLAY_OWNED_SNAP="$SC_OVERLAY_SNAPSHOT"
        _sc_overlay_arm_traps
    fi

    local tmp_build="" iidfile="" built_id=""
    if ! tmp_build="$(mktemp -d "${TMPDIR:-/tmp}/dockade-overlay-build.XXXXXX")"; then
        echo "ERROR: could not create temporary directory for overlay build." >&2
        exit 1
    fi
    _SC_OVERLAY_TMP_BUILD="$tmp_build"
    iidfile="$tmp_build/iid"

    local -a build_args=(--iidfile "$iidfile")
    [[ "$no_cache" == "--no-cache" ]] && build_args+=(--no-cache)
    build_args+=(--build-arg "BASE_IMAGE=$_SC_OVERLAY_BASE_TAG")
    build_args+=(-f "$SC_OVERLAY_SNAPSHOT/Dockerfile" "$SC_OVERLAY_SNAPSHOT")

    echo "Building overlay $_SC_OVERLAY_TAG (from $_SC_OVERLAY_BASE_TAG)..."
    docker build "${build_args[@]}"
    built_id="$(tr -d '[:space:]' < "$iidfile")"
    if [[ -z "$built_id" ]]; then
        echo "ERROR: docker build did not write an image id to '$iidfile'." >&2
        exit 1
    fi

    # Snapshot is no longer needed once the build has finished.
    _sc_overlay_cleanup_snap
    SC_OVERLAY_SNAPSHOT=""

    local guard_out="" guard_rc=0
    guard_out="$(sc_overlay_guard "$_SC_OVERLAY_BASE_TAG" "$built_id")" || guard_rc=$?
    if (( guard_rc == 1 )); then
        echo "REFUSING overlay image '$_SC_OVERLAY_TAG': boundary differences from '$_SC_OVERLAY_BASE_TAG':" >&2
        printf '%s\n' "$guard_out" | sed 's/^/  /' >&2
        echo "  Fix $_SC_OVERLAY_DOCKERFILE or remove it to launch without the overlay." >&2
        exit 1
    elif (( guard_rc != 0 )); then
        echo "REFUSING overlay image '$_SC_OVERLAY_TAG': could not compare against '$_SC_OVERLAY_BASE_TAG' (guard exited $guard_rc)." >&2
        [[ -z "$guard_out" ]] || printf '%s\n' "$guard_out" | sed 's/^/  /' >&2
        exit 1
    fi

    # Dockerfile LABEL cannot hold literal 0x0a newlines (the parser splits
    # instructions on newlines and strips \<newline>), so encode the manifest
    # in base64 and pipe the Dockerfile on stdin to avoid argv-length caps.
    # Tag through a local staging tag so BuildKit resolves the local image
    # without hitting a registry, and never tag $_SC_OVERLAY_TAG until the
    # guard has passed.
    local stage_tag="dockade-overlay-staging-$$" manifest_b64=""
    _SC_OVERLAY_STAGE_TAG="$stage_tag"
    manifest_b64="$(printf '%s' "$SC_OVERLAY_MANIFEST" | base64 | tr -d '\n')"
    docker tag "$built_id" "$stage_tag"
    docker build -t "$_SC_OVERLAY_TAG" - <<EOF
FROM $stage_tag
LABEL dockade.overlay.base="$(_sc_dockerfile_escape "$base_id")" \
      dockade.overlay.guard="$(_sc_dockerfile_escape "$SC_OVERLAY_GUARD_VERSION")" \
      dockade.overlay.context="$(_sc_dockerfile_escape "$SC_OVERLAY_HASH")" \
      dockade.overlay.manifest="base64:$manifest_b64"
EOF
    docker rmi "$stage_tag" >/dev/null 2>&1 || true
    _SC_OVERLAY_STAGE_TAG=""
    rm -rf -- "$tmp_build"
    _SC_OVERLAY_TMP_BUILD=""
    _sc_overlay_disarm_traps

    SC_RUN_IMAGE="$_SC_OVERLAY_TAG"
    _sc_custom_add "$_SC_OVERLAY_DOCKERFILE -> $_SC_OVERLAY_TAG (built)"
}

# ---------------------------------------------------------------------------
# Plugin allowlist  ->  sets SC_PLUGIN_ARGS (array), SC_PLUGINS_DESC
# ---------------------------------------------------------------------------
# WHICH plugins are enabled is a separate decision from which marketplaces are
# available, and deliberately so: registering a marketplace only makes plugins
# installable, while a plugin loads only if it appears in `enabledPlugins`. It is
# also independent of the mount — an id may name a marketplace the config volume
# already knows, with nothing mounted at all.
#
# It has to be declared host-side because the plugins a sandbox loads are this
# launch's, rendered at boot into its own /etc and handed to every `claude` call
# (see claude-sandbox/tier-setup.sh), while an in-session enable lands in the
# shared settings.json, which is rewritten from the image on every boot and is
# outranked by the launch's file anyway. Without this file the
# feature would ship as "your marketplaces are mounted, now re-enable your
# plugins every session".
#
# Carried as an ENV VAR rather than a second mount, on the invariant that the
# sandbox gets no host path it does not need: the list is a handful of ids, and
# the file is read here, on the host. SANDBOX_PLUGINS overrides the file, which
# keeps the env > file > default precedence the launchers use everywhere else.
#
# Format: one `plugin@marketplace` per line, `#` comments and blank lines
# ignored. Commas are accepted too, because a one-line SANDBOX_PLUGINS is the
# natural way to write it on a command line.
sc_plugin_allowlist() {
    SC_PLUGIN_ARGS=()
    SC_PLUGINS_DESC="none"

    local raw="" file
    file="$(sc_tier_config_dir claude)/plugins"
    if [[ -n "${SANDBOX_PLUGINS:-}" ]]; then
        raw="$SANDBOX_PLUGINS"
    elif [[ -f "$file" ]]; then
        raw="$(sed 's/#.*//' "$file")"
    fi

    # Normalize to a single space-separated line: strip comments (above), split on
    # commas and newlines, collapse whitespace.
    local list
    list="$(printf '%s' "$raw" | tr ',\n\t' '   ' | tr -s ' ' | sed 's/^ *//; s/ *$//')"
    [[ -z "$list" ]] && return 0

    # shellcheck disable=SC2034  # both are consumed by the sourcing launcher, not here
    SC_PLUGIN_ARGS=(-e "SANDBOX_PLUGINS=$list")
    # shellcheck disable=SC2034
    SC_PLUGINS_DESC="$list"
}

# sc_refuse_old_claude_plugin_paths
#
# Plugins and marketplaces moved from the top of dockade's config home into
# claude/. Silently ignoring the legacy paths would make plugins vanish without a
# word, and reading both would keep two sources indefinitely. So run-claude-sandbox.sh
# refuses whenever <config_home>/plugins or <config_home>/marketplaces exists
# (including as a dangling link), even if SANDBOX_PLUGINS or
# SANDBOX_MARKETPLACES_DIR is set, and prints the command to fix each one.
#
# For a symlink, `mv` would leave a relative target pointing one level shallower
# than before; instead, re-link with one `readlink` (preserving a dotfiles
# manager's target chain) and prefix the old directory as written without
# lexical `..` tidying, because `..` after a linked ~/.config resolves physically
# from that target rather than lexically. When the new path also exists
# (dangling links included), print no command — ask the operator to merge and
# remove the old path.
sc_refuse_old_claude_plugin_paths() {
    local home claude_dir name old new target
    local q_claude_dir q_old q_new q_target
    local -a lines=()

    home="$(sc_config_home)"
    [[ "$home" == /* ]] || home="$PWD/$home"
    [[ "$home" == "/" ]] || home="${home%/}"
    claude_dir="${home%/}/claude"
    printf -v q_claude_dir '%q' "$claude_dir"

    for name in plugins marketplaces; do
        old="${home%/}/$name"
        new="$claude_dir/$name"
        [[ -e "$old" || -L "$old" ]] || continue

        if [[ -e "$new" || -L "$new" ]]; then
            lines+=("  $old and $new both exist — only $new is read; merge them and remove $old.")
        elif [[ -L "$old" ]]; then
            target="$(readlink -- "$old")"
            [[ "$target" == /* ]] || target="${home%/}/$target"
            printf -v q_target '%q' "$target"
            printf -v q_old '%q' "$old"
            printf -v q_new '%q' "$new"
            lines+=("  $old -> $new: mkdir -p $q_claude_dir && ln -s $q_target $q_new && rm $q_old")
        else
            printf -v q_old '%q' "$old"
            printf -v q_new '%q' "$new"
            lines+=("  $old -> $new: mkdir -p $q_claude_dir && mv $q_old $q_new")
        fi
    done

    ((${#lines[@]} > 0)) || return 0

    echo "REFUSING to launch Claude: plugin configuration moved under $claude_dir." >&2
    printf '%s\n' "${lines[@]}" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------
# sc_ensure_network <net> <allow_fallback>
#
# docker-compose.yml owns sandbox-net (fixed subnet, internal: true, data-plane
# services on it). Attaching here buys Docker's embedded DNS (127.0.0.11, used
# only on user-defined networks — the firewall already expects it), name
# resolution for data-plane services, and isolation from default-bridge containers.
#
# allow_fallback=true (Claude's tier): if the network is absent, create a plain
# NON-internal bridge so the sandbox still runs standalone with direct egress via
# its own firewall allowlist. That allowlist is Anthropic's, so the fallback is
# Claude's, not every governed tier's. allow_fallback=false (every other tier): a
# tier that reaches nothing outside except through the data plane has nothing to
# fall back TO, and silently creating a non-internal bridge would hand it the
# direct egress its design says it must not have — so refuse instead.
#
# Which is why, without the fallback, existence is not the question. A Claude
# standalone run creates sandbox-net as exactly that plain non-internal bridge, and
# the network outlives the container that prompted it. A later launch of any other
# tier asking only "does it exist?" would adopt it and get the egress the refusal
# above exists to prevent, with nothing to see: same name, same DNS, same subnet
# shape. So assert the property the tier depends on rather than the name it travels
# under.
sc_ensure_network() {
    local net="$1" allow_fallback="$2"

    if docker network inspect "$net" >/dev/null 2>&1; then
        if [[ "$allow_fallback" == "true" ]]; then
            return 0
        fi
        if [[ "$(docker network inspect "$net" -f '{{.Internal}}' 2>/dev/null)" == "true" ]]; then
            return 0
        fi
        echo "ERROR: network '$net' exists but is NOT internal." >&2
        echo "       This tier reaches nothing outside except through the data" >&2
        echo "       plane, which the network being internal enforces, so adopting" >&2
        echo "       this one would hand it direct egress. A bridge left behind by" >&2
        echo "       a Claude standalone run looks exactly like this." >&2
        echo "       Remove it and start the infrastructure:" >&2
        echo "         docker network rm $net && make -C \"$SANDBOX_REPO_ROOT\" up" >&2
        exit 1
    fi

    if [[ "$allow_fallback" != "true" ]]; then
        echo "ERROR: network '$net' not found." >&2
        echo "       Start the infrastructure first:  make -C \"$SANDBOX_REPO_ROOT\" up" >&2
        echo "       (This tier will not fall back to a non-internal bridge — that" >&2
        echo "        would grant egress its design forbids.)" >&2
        exit 1
    fi
    echo "NOTE: network '$net' not found — creating a plain bridge (no egress proxy)." >&2
    echo "      For governed/audited egress, run 'make -C \"$SANDBOX_REPO_ROOT\" up' first." >&2
    docker network create "$net" >/dev/null
}

# sc_service_ip <container> <net>  — echoes the IP or nothing.
# Discovering the address (rather than hardcoding it) keeps the launchers working
# even if the compose subnet changes.
sc_service_ip() {
    docker inspect -f \
        "{{with index .NetworkSettings.Networks \"$2\"}}{{.IPAddress}}{{end}}" \
        "$1" 2>/dev/null || true
}

# The two containers docker-compose.yml puts on both the sandbox network and mcp-net,
# by the container_name it gives them, and mcp-net by its compose name. One place,
# so the container sc_governed_egress grants the firewall /32 to and the one
# sc_refuse_dual_homed exempts cannot be two; EGRESS_PROXY_NAME and
# TOOL_GATEWAY_NAME override the first two for both functions.
SC_EGRESS_PROXY_DEFAULT=egress-proxy
SC_TOOL_GATEWAY_DEFAULT=tool-gateway
SC_MCP_NET=mcp-net

# The git service's container_name in docker-compose.yml. Apart from the pair above:
# it is on the sandbox network and never on mcp-net, so sc_refuse_dual_homed has no
# reason to exempt it. GIT_SERVICE_NAME overrides it.
SC_GIT_SERVICE_DEFAULT=git-service

# sc_refuse_dual_homed <net>
#
# Refuse to launch while any container other than the egress proxy and the tool
# gateway is on both <net> and mcp-net. One there sits beside the credential-holding
# MCP servers yet is reachable from anything on the agent's network (a sibling
# sandbox, any other container there): a route onto mcp-net. The sandbox's own
# firewall grants only per-service /32s, so this is a second layer behind it, not
# the only one. tests/test_topology.py holds the compose files to that; this asks Docker,
# so it also sees another compose project's servers and a hand-run container.
#
# `-a`, so a stopped container that would rejoin both on its next start counts. The
# filter only narrows; the exact split of each network list decides. No mcp-net
# (standalone, or the stack never started) answers empty: nothing can bridge onto
# a network that does not exist. A query that fails refuses too, since by now the
# launcher has reached the daemon. Run it after sc_ensure_network, before any
# discovery, so a refusal comes before a health wait and before `docker run`.
sc_refuse_dual_homed() {
    local net="$1"
    local proxy_name="${EGRESS_PROXY_NAME:-$SC_EGRESS_PROXY_DEFAULT}"
    local gateway_name="${TOOL_GATEWAY_NAME:-$SC_TOOL_GATEWAY_DEFAULT}"
    local listing name networks entry on_net on_mcp offender
    local entries=() offenders=()

    if ! listing="$(docker ps -a --filter "network=$SC_MCP_NET" \
            --format '{{.Names}} {{.Networks}}')"; then
        echo "ERROR: could not list the containers on $SC_MCP_NET — not launching." >&2
        echo "       The launch checks that nothing but $proxy_name and $gateway_name" >&2
        echo "       sits on both $net and $SC_MCP_NET, and that check did not run." >&2
        exit 1
    fi

    while read -r name networks; do
        if [[ "$name" == "$proxy_name" || "$name" == "$gateway_name" ]]; then
            continue
        fi
        on_net=false
        on_mcp=false
        IFS=, read -ra entries <<< "$networks"
        for entry in ${entries[@]+"${entries[@]}"}; do
            if [[ "$entry" == "$net" ]]; then on_net=true; fi
            if [[ "$entry" == "$SC_MCP_NET" ]]; then on_mcp=true; fi
        done
        if [[ "$on_net" == "true" && "$on_mcp" == "true" ]]; then
            offenders+=("$name ($networks)")
        fi
    done <<< "$listing"

    if (( ${#offenders[@]} == 0 )); then
        return 0
    fi
    echo "ERROR: on both $net and $SC_MCP_NET, which only $proxy_name and $gateway_name may be:" >&2
    for offender in "${offenders[@]}"; do
        echo "         $offender" >&2
    done
    echo "       A container there sits beside the credential-holding MCP servers yet is" >&2
    echo "       reachable from anything on $net (a sibling sandbox, any other container" >&2
    echo "       there): it is a route onto $SC_MCP_NET. The sandbox firewall's per-service" >&2
    echo "       grants are the first layer against that; this check is the second." >&2
    echo "       Disconnect it from $net, or remove it:" >&2
    echo "         docker network disconnect $net <name>    docker rm -f <name>" >&2
    echo "       If it is the egress proxy or the tool gateway under another name, set" >&2
    echo "       EGRESS_PROXY_NAME or TOOL_GATEWAY_NAME to it." >&2
    exit 1
}

# ---------------------------------------------------------------------------
# Service readiness
# ---------------------------------------------------------------------------
# Discovering a service's IP proves a container EXISTS, not that it can serve.
# The gap is not cosmetic for any tier; for example:
#   - tier 1: the egress proxy fails CLOSED while the control plane is not yet
#     answering /authorize, so a sandbox launched into the boot window gets real
#     denials written to the audit log — noise that reads exactly like policy.
#   - tier 2: llama-server binds its port immediately but returns 503 until the
#     GGUF is loaded and offloaded, which takes minutes; opencode's first turn
#     would simply fail.
# Both are the same bug — acting on "container up" when we mean "service ready" —
# so every tier gates through the one helper below.

# sc_health_status <container> — echoes healthy|unhealthy|starting, or NOTHING
# when the container declares no healthcheck (or does not exist).
sc_health_status() {
    docker inspect -f \
        '{{if .State.Health}}{{.State.Health.Status}}{{end}}' \
        "$1" 2>/dev/null || true
}

# sc_wait_healthy <container> <why_it_matters> [timeout_seconds]
#
# Block until <container> reports healthy, then return. Fatal on timeout.
#
# An empty health status means the compose entry declares no healthcheck, or the
# service was started by hand — proceed rather than block, because the absence of
# a probe is not evidence of a problem (and gating on a probe that does not exist
# would break every hand-rolled setup).
#
# 'unhealthy' is treated as RETRYABLE, not terminal: Docker flips a container back
# to healthy the moment a probe succeeds, and a model whose load outruns its
# start_period passes through unhealthy on the way up. Only the timeout is fatal.
sc_wait_healthy() {
    local name="$1" why="$2" timeout="${3:-180}"
    local status waited=0 announced=false

    status="$(sc_health_status "$name")"
    if [[ -z "$status" ]]; then
        return 0
    fi

    while [[ "$status" != "healthy" ]]; do
        if (( waited >= timeout )); then
            echo "ERROR: '$name' is still '$status' after ${timeout}s — not launching." >&2
            echo "       $why" >&2
            echo "       Check it with:  docker logs $name" >&2
            exit 1
        fi
        if [[ "$announced" == "false" ]]; then
            echo "Waiting for '$name' to become healthy (currently '$status')..." >&2
            announced=true
        fi
        sleep 2
        waited=$((waited + 2))
        status="$(sc_health_status "$name")"
        # It can vanish mid-wait (crash, or a `compose down` in another terminal).
        if [[ -z "$status" ]]; then
            echo "ERROR: '$name' disappeared while waiting for it to become healthy." >&2
            exit 1
        fi
    done

    if [[ "$announced" == "true" ]]; then
        echo "  '$name' is healthy." >&2
    fi
}

# ---------------------------------------------------------------------------
# Governed egress  ->  sets SC_PROXY_ENV_ARGS (array), SC_EGRESS_DESC, SC_TOOLS_DESC,
#                      SC_NO_GATEWAY
# ---------------------------------------------------------------------------
# sc_governed_egress <net> [--no-proxy <host>]... [model-host ...]
#
# How a governed tier reaches the data plane on <net>: the egress proxy, and in
# governed mode the tool gateway and the git service. Run it after sc_ensure_network, which decides
# whether <net> may be the standalone fallback; whether a tier calls this at all
# stays in its launcher.
#
# Each repeatable --no-proxy <host> appends a host to NO_PROXY and no_proxy
# (case-insensitively deduplicated) on the governed branch only; standalone emits
# no proxy env. The value is validated as a plain DNS name (same rule as a model
# host below) and refused if it matches any passed model host directly or as a
# dot-bounded parent domain (case-insensitive), so a tier cannot bypass its own
# boundary-check.sh probe. Validation runs before docker is asked anything, in
# either mode.
#
# The model hosts are the tier's own inference endpoints, each a plain DNS name
# with at least one dot (no scheme, port, IP literal or wildcard: what the proxy is
# CONNECTed to on 443). A dotless name is refused too: localhost and the proxy's own
# name are in NO_PROXY, so a probe of one would go direct and never test the proxy.
# On the governed branch a non-empty list reaches the container as one
# SANDBOX_MODEL_HOSTS, space-separated, and boundary-check.sh asserts each answers
# through the proxy; standalone mode has no proxy to assert it through, so passes
# nothing. A tier names its hosts here, as a value, rather than forking the check.
# Claude's launcher names none: api.anthropic.com is the lifeline boundary-check.sh
# already probes for every cloud tier. Any other shape is refused before docker is
# asked anything, in either mode.
#
# Discover the egress proxy on <net> (started by compose). Present -> governed
# egress: route the sandbox's HTTP(S) through it (HTTPS_PROXY) and allowlist it in
# the firewall (EGRESS_PROXY_IP). Absent -> direct egress via the firewall only;
# SC_EGRESS_DESC says so.
#
# The gateway and the git service are discovered only on the governed branch, so no
# caller can ask for either without the proxy: that branch is what mode-gates their
# grants (DESIGN.md, "MCP gateway": firewall grants are mode-gated). A git service
# found passes GIT_SERVICE_IP/PORT, which init-firewall.sh turns into its grant and
# the github.com rewrites in /etc/gitconfig; none found passes nothing, and the
# sandbox's git meets the egress proxy, which holds a GitHub host like any unknown one
# (unless the tier bypassed github.com with --no-proxy, where it fails locally at
# DNS/iptables instead).
#
# SC_NO_GATEWAY is "true" only when the proxy is present and the gateway is not,
# and empty otherwise. SC_TOOLS_DESC states only that fact; what it means for the
# tier's tool surface is the launcher's to say, since it depends on how its CLI
# loads MCP servers.
#
# EGRESS_PROXY_NAME/PORT, TOOL_GATEWAY_NAME/PORT and GIT_SERVICE_NAME/PORT are
# environment overrides.
# shellcheck disable=SC2034  # the descriptions are consumed by the sourcing launcher
sc_governed_egress() {
    local net="$1"
    shift
    local proxy_name="${EGRESS_PROXY_NAME:-$SC_EGRESS_PROXY_DEFAULT}"
    local proxy_port="${EGRESS_PROXY_PORT:-8080}"
    local proxy_ip gateway_name gateway_port gateway_ip proxy_url no_proxy_list
    local git_name git_port git_ip
    local label='[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?' model_host model_hosts=""
    local np_host np_lc mh_lc
    local -a no_proxy_extra=() model_host_list=()
    while [[ $# -gt 0 ]]; do
        if [[ "$1" == "--no-proxy" ]]; then
            shift
            if [[ $# -eq 0 ]]; then
                echo "ERROR: --no-proxy requires a host name." >&2
                exit 1
            fi
            np_host="$1"
            shift
            # Same plain-DNS rule as model hosts: no comma, space, wildcard, leading
            # or trailing dot, scheme, port, IP literal or dotless name.
            if ! [[ "$np_host" =~ ^($label\.)+$label$ ]] || [[ "$np_host" =~ (^|\.)[0-9]+$ ]]; then
                echo "ERROR: --no-proxy host '$np_host' is not a plain DNS name." >&2
                echo "       Name the host alone, with its domain: no scheme, port, IP literal or wildcard." >&2
                exit 1
            fi
            no_proxy_extra+=("$np_host")
        else
            model_host="$1"
            shift
            # The second test refuses a dotted quad, which the first reads as labels:
            # no top-level domain is all digits.
            if ! [[ "$model_host" =~ ^($label\.)+$label$ ]] || [[ "$model_host" =~ (^|\.)[0-9]+$ ]]; then
                echo "ERROR: model host '$model_host' is not a plain DNS name." >&2
                echo "       Name the host alone, with its domain: no scheme, port, IP literal or wildcard." >&2
                exit 1
            fi
            model_hosts="${model_hosts:+$model_hosts }$model_host"
            model_host_list+=("$model_host")
        fi
    done
    for np_host in ${no_proxy_extra[@]+"${no_proxy_extra[@]}"}; do
        np_lc="${np_host,,}"
        for model_host in ${model_host_list[@]+"${model_host_list[@]}"}; do
            mh_lc="${model_host,,}"
            if [[ "$mh_lc" == "$np_lc" || "$mh_lc" == *."$np_lc" ]]; then
                echo "ERROR: --no-proxy host '$np_host' overlaps model host '$model_host'." >&2
                echo "       A tier cannot bypass the proxy for a model host." >&2
                exit 1
            fi
        done
    done
    proxy_ip="$(sc_service_ip "$proxy_name" "$net")"

    SC_PROXY_ENV_ARGS=()
    SC_NO_GATEWAY=""
    if [[ "$proxy_ip" =~ ^[0-9.]+$ ]]; then
        # The proxy exists, but until the control plane answers /authorize the addon
        # fails CLOSED — so launching now would not stall the agent's first requests,
        # it would DENY them and write those denials to the audit log as if they were
        # policy. Wait for the proxy's healthcheck (which compose in turn gates on the
        # control plane being healthy) so the log stays a record of decisions.
        sc_wait_healthy "$proxy_name" \
            "Governed egress is unavailable, and this tier's traffic all flows through it."

        # BY ADDRESS, not by name — and not because the name would resolve wrongly.
        # Docker's embedded DNS answers a querier only with the legs it SHARES with the
        # target, and this sandbox shares exactly one with the triple-homed gateway, so
        # the name would give the same answer. The address is used because it is needed
        # here regardless: the in-container firewall grants a /32, which means the leg
        # has to be resolved before the container starts. Handing that one resolution to
        # both the grant and the client config is what keeps them naming one address
        # rather than two that agree by luck.
        gateway_name="${TOOL_GATEWAY_NAME:-$SC_TOOL_GATEWAY_DEFAULT}"
        gateway_port="${TOOL_GATEWAY_PORT:-8100}"
        gateway_ip="$(sc_service_ip "$gateway_name" "$net")"
        # By address for the same reason: the grant is a /32, and the rewrite in
        # /etc/gitconfig names the address the grant opens.
        git_name="${GIT_SERVICE_NAME:-$SC_GIT_SERVICE_DEFAULT}"
        git_port="${GIT_SERVICE_PORT:-8120}"
        git_ip="$(sc_service_ip "$git_name" "$net")"

        proxy_url="http://${proxy_name}:${proxy_port}"
        no_proxy_list="localhost,127.0.0.1,::1,${proxy_name}"
        if [[ "$gateway_ip" =~ ^[0-9.]+$ ]]; then
            # THE GATEWAY MUST NOT BE PROXIED, and leaving it out of this list is not a
            # missing optimisation — it is a broken tool surface with a misleading error.
            # A client that honours the proxy environment (Claude Code's MCP transport
            # does) would send every MCP request to the egress proxy, which hard-blocks
            # private ranges by design; the agent would get "egress denied by policy",
            # naming the wrong component entirely and describing a refusal that governance
            # never made. Measured from inside a sandbox before this line existed.
            #
            # Both spellings, because the URL is built from the address and a client that
            # resolved the name would otherwise miss the exemption.
            no_proxy_list="${no_proxy_list},${gateway_name},${gateway_ip}"
        fi
        if [[ "$git_ip" =~ ^[0-9.]+$ ]]; then
            # The git service likewise: git's libcurl honours the proxy variables, and
            # the proxy refuses the private address with "egress denied by policy".
            no_proxy_list="${no_proxy_list},${git_name},${git_ip}"
        fi
        for np_host in ${no_proxy_extra[@]+"${no_proxy_extra[@]}"}; do
            if [[ ",${no_proxy_list,,}," != *",${np_host,,},"* ]]; then
                no_proxy_list="${no_proxy_list},${np_host}"
            fi
        done
        # BOTH CASES of each, and the lowercase ones are not redundant styling.
        #
        # curl reads `http_proxy` in LOWER CASE ONLY, while honouring HTTPS_PROXY and
        # NO_PROXY in either case. That is deliberate, not an oversight: under CGI a
        # client-supplied `Proxy:` request header arrives in the environment as
        # HTTP_PROXY, so honouring it would let a remote caller redirect a server's
        # outbound HTTP through a proxy of their choosing (httpoxy, CVE-2016-5385).
        #
        # With only the uppercase set, `curl http://...` in the sandbox did not reach the
        # governed proxy at all: it resolved the target itself and died at DNS in about a
        # millisecond. Containment held — sandbox-net is internal, so there was nowhere
        # to go — but the agent got "Could not resolve host" instead of a hold it could
        # have had approved, and the attempt reached no audit log, because it never
        # reached the control plane. HTTPS was unaffected, which is why it went unnoticed
        # until a decisions-table row showed a plaintext request that had never arrived.
        #
        # Setting both cases is the conventional pairing and covers other tools with the
        # same rule. `make consistency` asserts the pairing so it cannot drift back.
        #
        # NODE_USE_ENV_PROXY=1 because Node's built-in fetch and http/https agents read
        # none of these unless it is set: without it a Node fetch resolves the host
        # itself and dies at DNS, like curl above. It is set here rather than in the
        # image because it means something only beside the proxy variables.
        SC_PROXY_ENV_ARGS=(
            -e "HTTPS_PROXY=$proxy_url"
            -e "HTTP_PROXY=$proxy_url"
            -e "NO_PROXY=$no_proxy_list"
            -e "https_proxy=$proxy_url"
            -e "http_proxy=$proxy_url"
            -e "no_proxy=$no_proxy_list"
            -e "NODE_USE_ENV_PROXY=1"
            -e "EGRESS_PROXY_IP=$proxy_ip"
            -e "EGRESS_PROXY_PORT=$proxy_port"
        )
        if [ -n "$model_hosts" ]; then
            SC_PROXY_ENV_ARGS+=(-e "SANDBOX_MODEL_HOSTS=$model_hosts")
        fi
        SC_EGRESS_DESC="governed via $proxy_name ($proxy_ip:$proxy_port)"

        if [[ "$gateway_ip" =~ ^[0-9.]+$ ]]; then
            # Waited on for the reason the proxy is: a container that exists is not one
            # that serves, and an MCP server that fails to connect at session start is a
            # startup error the agent then reasons around. Its healthcheck is liveness on
            # the agent leg, so this is short — and unlike the proxy, the gateway has no
            # `depends_on` to satisfy first.
            sc_wait_healthy "$gateway_name" \
                "The governed tool surface would be absent from this session."
            SC_PROXY_ENV_ARGS+=(
                -e "TOOL_GATEWAY_IP=$gateway_ip"
                -e "TOOL_GATEWAY_PORT=$gateway_port"
            )
            SC_TOOLS_DESC="governed via $gateway_name ($gateway_ip:$gateway_port)"
        else
            # NOT a failure, and the sandbox still launches.
            SC_TOOLS_DESC="NONE (no $gateway_name on $net)"
            SC_NO_GATEWAY="true"
        fi

        if [[ "$git_ip" =~ ^[0-9.]+$ ]]; then
            # Fatal on timeout, as the gateway's wait is: a broken stack shows at
            # launch rather than at the first fetch. Absent, the launch goes on.
            sc_wait_healthy "$git_name" \
                "github.com fetches from this sandbox would go to a git service that cannot serve them. To launch without it, stop it (docker stop $git_name): the next launch goes ahead with no rewrite."
            SC_PROXY_ENV_ARGS+=(
                -e "GIT_SERVICE_IP=$git_ip"
                -e "GIT_SERVICE_PORT=$git_port"
            )
        fi
    else
        # No proxy found. If <net> is internal (the compose infra defines sandbox-net
        # that way), there is NO egress route at all, so standalone/direct mode can't
        # work — fail with guidance rather than launch a sandbox that reaches nothing.
        if [ "$(docker network inspect "$net" -f '{{.Internal}}' 2>/dev/null)" = "true" ]; then
            echo "ERROR: '$net' is internal but no egress proxy is running." >&2
            echo "       Start the infrastructure first:  make -C \"$SANDBOX_REPO_ROOT\" up" >&2
            exit 1
        fi
        SC_EGRESS_DESC="DIRECT (no egress proxy on $net; firewall only, no audit)"
        # Standalone: no governed tool path either, and deliberately not a fallback. The
        # gateway brokers credentials, so a mode with no audited egress is the last place
        # to hand one out.
        SC_TOOLS_DESC="NONE (standalone mode has no governed tool path)"
    fi
}

# ---------------------------------------------------------------------------
# Container naming  ->  sets SC_CONTAINER_NAME
# ---------------------------------------------------------------------------
# One or many sandboxes share the infra, so names must not collide. Take the
# default; if taken, pick the next free suffix. (No `docker rm -f` of siblings —
# other sandboxes may be running.)
sc_alloc_container_name() {
    local base="$1" n=2 names
    if ! names="$(docker ps -a --format '{{.Names}}')"; then
        echo "ERROR: could not list the containers, so no free name can be picked — not launching." >&2
        exit 1
    fi
    # Captured, not piped: grep -q exits at its match, and a `docker ps` still writing
    # then dies of SIGPIPE, which the launchers' pipefail reads as a free name.
    if grep -qx "$base" <<< "$names"; then
        while grep -qx "${base}-${n}" <<< "$names"; do
            n=$((n+1))
        done
        base="${base}-${n}"
    fi
    # shellcheck disable=SC2034  # consumed by the sourcing launcher, not here
    SC_CONTAINER_NAME="$base"
}

# ---------------------------------------------------------------------------
# Git identity  ->  sets SC_GIT_ID_ARGS (array), SC_GIT_NAME, SC_GIT_EMAIL
# ---------------------------------------------------------------------------
# Per-person, so not baked into the image. Read from the host's git config at
# launch and forwarded; the entrypoint materializes it. Absent -> warn, don't
# fail: the container still starts, git only errors at commit time.
# $1 is the workspace, read first so that its repo-local identity wins. Where host git
# cannot follow its .git (a worktree made in a sandbox), git exits before it reads the
# global config, so a failed read is repeated from /, where there is no repo to trip on.
sc_git_identity() {
    local workspace="$1"
    # shellcheck disable=SC2034  # SC_GIT_ID_ARGS is consumed by the sourcing launcher
    SC_GIT_ID_ARGS=()
    SC_GIT_NAME="$(git -C "$workspace" config --get user.name 2>/dev/null ||
        git -C / config --get user.name || true)"
    SC_GIT_EMAIL="$(git -C "$workspace" config --get user.email 2>/dev/null ||
        git -C / config --get user.email || true)"
    if [[ -n "$SC_GIT_NAME" && -n "$SC_GIT_EMAIL" ]]; then
        # shellcheck disable=SC2034  # consumed by the sourcing launcher, not here
        SC_GIT_ID_ARGS=(-e "GIT_USER_NAME=$SC_GIT_NAME" -e "GIT_USER_EMAIL=$SC_GIT_EMAIL")
    else
        echo "WARNING: no host git identity (user.name/user.email) found;" >&2
        echo "         commits in the sandbox will fail until one is set." >&2
    fi
}

# ---------------------------------------------------------------------------
# DNS  ->  sets SC_UPSTREAM_DNS, SC_DNS_ARGS (array)
# ---------------------------------------------------------------------------
# resolv.conf points at Docker's embedded resolver (127.0.0.11), which resolves
# sibling-container names itself and FORWARDS everything else upstream. Two
# host-specific problems need the same set of resolver IPs, so compute it once:
#   - The upstream the embedded resolver auto-selects on a user-defined network is
#     broken on WSL2 / Docker Desktop (external lookups SERVFAIL even with no
#     firewall), so pin it explicitly via --dns. That keeps resolv.conf as
#     127.0.0.11 (sibling-service discovery preserved) while setting ExtServers.
#   - That forward egresses the in-container firewall's OUTPUT chain, so in
#     STANDALONE mode init-firewall.sh must whitelist the same IPs on port 53
#     (passed as UPSTREAM_DNS) or runtime DNS dies the moment default-deny arms.
#     (Governed mode blocks that forward on purpose — proxied tools hand the
#     hostname to the proxy — and allows only the embedded resolver, which still
#     answers sibling-container names like the proxy's.)
# One list is computed here so the resolver's upstream and the standalone firewall's
# DNS allowlist cannot drift apart; run-claude-sandbox.sh passes UPSTREAM_DNS only
# in standalone mode (when SC_PROXY_ENV_ARGS is empty). --dns stays in every mode
# because it is not ignored in governed mode: without it, on a host whose
# /etc/resolv.conf names a loopback stub, Docker's embedded resolver forwards from
# the host's network namespace, where the sandbox's firewall does not apply. With it,
# the forward leaves from the container's namespace, where the firewall drops it.
# Current engines refuse the host-namespace forward on an internal network; engines
# before the fix for CVE-2024-29018 did not, and that advisory gives --dns as the
# workaround. Claude's launcher also accepts a proxy on a non-internal network,
# where the engine refuses nothing. Selection order:
#   1. An explicit SANDBOX_DNS override, for locked-down / corporate / VPN networks
#      where resolvers must be internal ones (and the public fallback would be
#      blocked, or would leak internal hostnames). The list is split on whitespace and
#      each entry kept as given, so an operator's list is never emptied into the
#      public fallback; a blank value counts as unset. Two kinds of entry draw a
#      warning on stderr: one that is not IPv4, because init-firewall.sh never allows
#      it, and a loopback one, because Docker dials a --dns address from the
#      container's network namespace, where loopback is the sandbox itself.
#   2. The host's real uplink resolvers. systemd-resolved keeps these in
#      /run/systemd/resolve/resolv.conf; /etc/resolv.conf there is only the stub
#      127.0.0.53 (loopback, useless in the container), so prefer the uplink file
#      and keep only non-loopback IPv4 addresses (init-firewall.sh's ^[0-9.]+$ test,
#      since IPv6 DNS is blocked outright).
#   3. Docker's public fallback 8.8.8.8/8.8.4.4 — what Docker itself uses when the
#      host has no usable non-loopback IPv4 resolver (e.g. WSL2 / Docker Desktop).
#
# Tiers with no standalone mode (and an internal-only network) do not call this;
# Claude's launcher calls it in every mode for the reasons above.
sc_upstream_dns() {
    local -x LC_ALL=C
    local resolv ns
    local -a entries
    # `-d ''` reads past newlines, so read always ends at end of input and returns 1.
    read -r -d '' -a entries <<< "${SANDBOX_DNS:-}" || true
    if [[ ${#entries[@]} -gt 0 ]]; then
        SC_UPSTREAM_DNS="${entries[*]}"
        for ns in "${entries[@]}"; do
            if [[ ! "$ns" =~ ^[0-9.]+$ ]]; then
                echo "WARNING: SANDBOX_DNS entry '$ns' is not IPv4; the sandbox firewall never allows DNS to it." >&2
            elif [[ "$ns" == 127.* ]]; then
                echo "WARNING: SANDBOX_DNS entry '$ns' is loopback; inside the sandbox that is the sandbox itself, not the host's resolver." >&2
            fi
        done
    else
        SC_UPSTREAM_DNS=""
        # `|| true` is load-bearing, not defensive habit. The launchers run under
        # `set -euo pipefail`, and awk exits 2 when a file does not exist — which
        # pipefail then propagates out of the pipeline, out of the command
        # substitution, and into the assignment, where set -e kills the launcher
        # outright. The very first candidate is absent on any host without
        # systemd-resolved, so `./run-claude-sandbox.sh` died there with a bare
        # rc=2 and no message, BEFORE the /etc/resolv.conf fallback it was about
        # to try — making both remaining fallbacks unreachable on exactly the
        # hosts they exist for. Silence is the reason this went unnoticed: on a
        # host that HAS the file, nothing is wrong.
        for resolv in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
            SC_UPSTREAM_DNS="$(awk '/^nameserver/ && $2 !~ /^127\./ && $2 ~ /^[0-9.]+$/ {print $2}' "$resolv" 2>/dev/null | tr '\n' ' ' || true)"
            [[ -n "${SC_UPSTREAM_DNS// }" ]] && break
        done
        [[ -z "${SC_UPSTREAM_DNS// }" ]] && SC_UPSTREAM_DNS="8.8.8.8 8.8.4.4"
        read -r -a entries <<< "$SC_UPSTREAM_DNS"
    fi
    SC_DNS_ARGS=()
    for ns in "${entries[@]}"; do SC_DNS_ARGS+=(--dns "$ns"); done
}

# ---------------------------------------------------------------------------
# Resource ceilings
# ---------------------------------------------------------------------------
# sc_clamp_cpus <requested>   -> sets SC_CPUS
#
# Docker REFUSES a --cpus larger than the host CPU count rather than saturating
# at it ("range of CPUs is from 0.01 to 2.00, as there are only 2 CPUs
# available", exit 125). So an over-large default is not a soft ceiling that
# quietly does nothing on a small host — it is a hard launch failure there, and
# only there. The default of 4 ran green on every dev machine and took CI down
# the first time it met a 2-core runner.
#
# Clamp rather than fail, because this ceiling is BLAST RADIUS, NOT A BOUNDARY
# (see DESIGN.md, "Resource limits"): nothing in the threat model rests on the
# number, so the useful behaviour on a small host is to run with what it has.
# The note goes to stderr because a ceiling silently different from the one you
# asked for is worth seeing once.
#
# Fractional values are legal (SANDBOX_CPUS=1.5), so the comparison runs through
# awk — bash arithmetic is integer-only and would read 1.5 as a syntax error.
# A host without nproc, or one that answers with something other than a number,
# leaves the request untouched and lets docker be the judge.
sc_clamp_cpus() {
    local requested="$1"
    SC_CPUS="$requested"

    local available
    available="$(nproc 2>/dev/null)" || return 0
    [[ "$available" =~ ^[0-9]+$ ]] || return 0

    if awk -v r="$requested" -v a="$available" 'BEGIN { exit !(r > a) }'; then
        echo "NOTE: SANDBOX_CPUS=$requested exceeds the $available CPU(s) on this host;" >&2
        echo "      using $available — docker rejects a --cpus above the host count." >&2
        # shellcheck disable=SC2034  # consumed by the sourcing launcher, not here
        SC_CPUS="$available"
    fi
}

# ---------------------------------------------------------------------------
# Host time zone
# ---------------------------------------------------------------------------
# sc_host_timezone   -> sets SC_TZ
#
# Each launcher passes -e TZ so a timestamp inside the container means what the
# human reading it expects. They used to pass `${TZ:-UTC}`, which is correct on a
# host that exports TZ and wrong on the one this repo is developed on: WSL2 never
# exports it. It carries the zone in /etc/localtime instead — a symlink into
# zoneinfo that WSL keeps in step with Windows — so the fallback fired on every
# launch and the container ran UTC while the host read CEST. Nothing broke; every
# container timestamp simply had to be offset by hand before it could be compared
# with anything from the host, which is a tax paid silently and forever.
#
# Detection order is most-explicit-first. An exported TZ still wins, so an
# operator keeps the override. Then /etc/timezone, which is a bare zone name on
# Debian and Ubuntu. Then the /etc/localtime symlink, the WSL case and the only
# one needing the zoneinfo prefix stripped. UTC last, the honest answer when the
# host says nothing.
#
# Deliberately NOT `timedatectl`: it is the tidy answer and it needs systemd,
# which this launcher has already been bitten by once on hosts without
# systemd-resolved. A file read works everywhere; `readlink -f` does not (macOS
# before 12.3 and other non-GNU builds reject `-f`), and under the launchers'
# `set -e` its failure would end the launch, so a failed one leaves the zone to UTC.
#
# The work is in _sc_host_timezone_from, which takes the three paths as arguments
# only so tests/test_launcher_lib.py can reach the symlink branch whatever the
# runner's /etc holds. Nothing is read from the environment, so this adds no
# launcher setting.
#
# Only ever a zone NAME, passed as an env var — no host path is mounted to
# achieve it, so "never give the sandbox a direct path to anything" is untouched.
# And a name the image's tzdata does not carry degrades to UTC inside glibc, which
# is where this started, so a bad guess costs nothing.
sc_host_timezone() {
    _sc_host_timezone_from /etc/timezone /etc/localtime /usr/share/zoneinfo
}

# _sc_host_timezone_from <timezone-file> <localtime> <zoneinfo>   -> sets SC_TZ
# shellcheck disable=SC2034  # SC_TZ is consumed by the sourcing launcher, not here
_sc_host_timezone_from() {
    local timezone_file="$1" localtime="$2" zoneinfo="$3"
    SC_TZ="UTC"

    if [ -n "${TZ:-}" ]; then
        SC_TZ="$TZ"
        return 0
    fi

    local zone
    if [ -r "$timezone_file" ]; then
        zone="$(tr -d '[:space:]' < "$timezone_file")"
        if [ -n "$zone" ]; then
            SC_TZ="$zone"
            return 0
        fi
    fi

    if [ -L "$localtime" ]; then
        zone="$(readlink -f "$localtime" 2>/dev/null)" || zone=""
        case "$zone" in
            "$zoneinfo"/?*) SC_TZ="${zone#"$zoneinfo"/}" ;;
        esac
    fi
}
