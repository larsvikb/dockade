# SPDX-License-Identifier: Apache-2.0
FROM debian:13-slim

ARG TZ=UTC
ENV TZ="$TZ"
ENV DEBIAN_FRONTEND=noninteractive

# Fail pipelines on the first error, so a piped `curl ... | bash` (Node install
# below) aborts if the download fails instead of piping empty input onward.
# Applies to every shell-form RUN.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Baseline Linux + dev stack. age is here for tests/test_secrets_store.py's real age
# round trip, which fails rather than skips under DOCKADE_REQUIRE_TOOLS without it.
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl wget ca-certificates gnupg \
    git openssh-client \
    less procps gosu unzip \
    fzf nano vim ripgrep jq \
    iptables ipset iproute2 dnsutils aggregate \
    python3 python3-pip python3-venv pipx \
    build-essential \
    shellcheck \
    age \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && update-alternatives --set editor /usr/bin/vim.basic

# chromium-headless-shell — so a test can drive a web frontend in a real browser
# engine over the DevTools protocol. Chosen over the full `chromium` (both measured in
# NOTES.md): it is smaller, it is the build Playwright uses for headless runs
# (Playwright pins its own copy of it), and it makes no calls of its own, where the
# full browser calls Google at every start and each call reaches the approval queue.
# Early, and its own layer, because it is the largest.
#
# Switch to `chromium` when the harness finds Playwright cannot drive this build, when
# a check passes in an operator's browser and fails only here, when Playwright stops
# using the shell for headless runs, or when upstream or Debian stops shipping it —
# and launch the full browser with --no-proxy-server, or its calls become cards.
#
# Its egress is this container's, so the firewall governs it as it does curl's.
# Callers pass --no-sandbox, because Chromium's own sandbox needs user namespaces or a
# setuid helper, neither of which this container should grant; and
# --disable-dev-shm-usage, because /dev/shm here is 64 MB and, unlike the full
# browser's wrapper, nothing adds it for the shell. The build renders a page with both.
# To keep it off the proxy, pass --proxy-server=direct://: the shell takes its proxy
# from https_proxy and ignores --no-proxy-server (NOTES.md).
#
# antigravity-sandbox/Dockerfile copies this RUN layer verbatim, held equal by
# tests/test_topology.py.
RUN apt-get update && apt-get install -y --no-install-recommends chromium-headless-shell \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && dpkg-query -W chromium-headless-shell \
    && profile="$(mktemp -d)" \
    && out="$(timeout 60 chromium-headless-shell --headless --no-sandbox \
              --disable-dev-shm-usage --user-data-dir="$profile" \
              --dump-dom 'data:text/html,<p>ok</p>' 2>"$profile.err" || true)" \
    && if [[ "$out" != *'<p>ok</p>'* ]]; then \
         echo "chromium-headless-shell did not render within 60s; stderr ends:" >&2; \
         tail -n 20 "$profile.err" >&2; exit 1; \
       fi \
    && rm -rf "$profile" "$profile.err"

# Node.js — current LTS line (greenfield coding baseline). Even-numbered majors
# are LTS; bump this to the next even major (24 -> 26 -> ...) to move LTS lines.
# antigravity-sandbox/Dockerfile and opencode-sandbox/Dockerfile copy the
# setup_<major>.x major, held equal by tests/test_topology.py's
# SandboxToolchainPinsAgreeTests.
RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# NB: no GitHub CLI. `gh` refuses to run at all without a token — not merely
# degraded but "please run gh auth login" on every invocation, including read-only
# public API calls — and a write-capable token is precisely what the credential
# invariant keeps out of this container. So it was capability theatre: an apt
# repo, a keyring and a build-time dependency on cli.github.com, in exchange for
# a binary that cannot do anything. Git fetch goes through the git service, and
# push, once it is built there, too, with its write credential in that service and
# never in this image (DESIGN.md, "Git service — the governed git path"). So the
# governed git path is no reason to reinstate `gh`: anything else authenticated
# stays on the host or behind the MCP gateway.

# hadolint — Dockerfile linter. Single static binary with no runtime deps, so it
# works under the sandbox's default-deny egress (nothing to fetch at run time).
# Pinned version and per-arch sha256; arch-mapped so the same build works on amd64
# and arm64 hosts. Fetched at BUILD time, where egress is unrestricted (the firewall
# only arms at container start), which is why the checksum is checked before the
# binary is installed. CI reads HADOLINT_VERSION and HADOLINT_SHA256_X86_64 from
# here (.github/workflows/check.yml); antigravity-sandbox/Dockerfile carries copies
# of all three ARGs, held equal by tests/test_topology.py's
# SandboxToolchainPinsAgreeTests. A bump updates these three lines and their copies:
# the digests are in the release's checksums.sha256. Asset names are lowercase from
# v2.15 on.
ARG HADOLINT_VERSION=v2.17.0
ARG HADOLINT_SHA256_X86_64=f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3
ARG HADOLINT_SHA256_ARM64=10253e832d05a2a0abeae267260d2b046517b7e6249340f55672b6eb300f6ecf
RUN arch="$(dpkg --print-architecture)" \
    && case "$arch" in \
         amd64) hadolint_arch=x86_64; sha="$HADOLINT_SHA256_X86_64" ;; \
         arm64) hadolint_arch=arm64; sha="$HADOLINT_SHA256_ARM64" ;; \
         *) echo "unsupported arch '$arch' for hadolint" >&2; exit 1 ;; \
       esac \
    && curl -fsSL \
       "https://github.com/hadolint/hadolint/releases/download/${HADOLINT_VERSION}/hadolint-linux-${hadolint_arch}" \
       -o /tmp/hadolint \
    && echo "${sha}  /tmp/hadolint" | sha256sum -c - \
    && install -m 0755 /tmp/hadolint /usr/local/bin/hadolint \
    && rm /tmp/hadolint \
    && hadolint --version

# gitleaks — the secret scanner git-hook.sh runs on each commit. Pinned and fetched as
# hadolint is above, except that the release is an archive, so the digest is checked
# before anything is unpacked. A bump takes both digests from the release's
# checksums.txt. CI reads the version and GITLEAKS_SHA256_X86_64 from here, to run the
# hook's tests (tests/test_git_secret_scan.py) on the same binary.
ARG GITLEAKS_VERSION=v8.30.1
ARG GITLEAKS_SHA256_X86_64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
RUN arch="$(dpkg --print-architecture)" \
    && case "$arch" in \
         amd64) gitleaks_arch=x64; sha="$GITLEAKS_SHA256_X86_64" ;; \
         arm64) gitleaks_arch=arm64; sha="$GITLEAKS_SHA256_ARM64" ;; \
         *) echo "unsupported arch '$arch' for gitleaks" >&2; exit 1 ;; \
       esac \
    && curl -fsSL \
       "https://github.com/gitleaks/gitleaks/releases/download/${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION#v}_linux_${gitleaks_arch}.tar.gz" \
       -o /tmp/gitleaks.tar.gz \
    && echo "${sha}  /tmp/gitleaks.tar.gz" | sha256sum -c - \
    && mkdir /tmp/gitleaks \
    && tar -xzf /tmp/gitleaks.tar.gz -C /tmp/gitleaks gitleaks \
    && install -m 0755 /tmp/gitleaks/gitleaks /usr/local/bin/gitleaks \
    && rm -rf /tmp/gitleaks /tmp/gitleaks.tar.gz \
    && gitleaks version

# Non-root user. Unlike ubuntu:24.04 (which ships a stock `ubuntu` user at uid
# 1000 that has to be removed first), debian:13-slim has no default uid-1000 user,
# so the sandbox user can claim it directly. Matching the host user's uid keeps
# bind-mounted workspaces writable from both sides (WSL drvfs presents
# Windows-drive files as the host uid; a mismatch leaves the agent read-only on
# its own workspace). USER_UID/USER_GID default to 1000 and are set from the host
# by the launcher (sandbox-lib.sh); override for a different host uid.
# DL3064 matches the ARG's NAME; this is an account name, not a credential.
# hadolint ignore=DL3064
ARG USERNAME=sandbox
ARG USER_UID=1000
ARG USER_GID=1000
RUN groupadd --gid $USER_GID $USERNAME \
    && useradd --uid $USER_UID --gid $USER_GID -m -s /bin/bash $USERNAME \
    && mkdir -p /home/$USERNAME/.local/bin

# Isolated, persistent Claude config dir (backed by its own volume at runtime).
# Never the host's ~/.claude.
ENV CLAUDE_CONFIG_DIR=/config

# Hardening env as REAL process env, not via a managed-settings.json `env` block.
# Under org auth the local managed file is not even loaded (the org's remote
# managed source shadows it entirely — verified, see DESIGN.md), so an `env` block
# there would never reach the process: DISABLE_AUTOUPDATER set that way never
# applied and the (always-failing, no-egress) updater kept running. A real env var
# is read directly and cannot be silenced by any settings layer. Update by rebuilding.
ENV DISABLE_AUTOUPDATER=1

# Claude Code's official marketplace is not registered unprompted. A fresh config's
# first interactive start otherwise downloads it from downloads.claude.ai, then
# tries a github.com clone, whatever CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC says
# (measured; NOTES.md): neither host is in the agent's egress, so that is a card
# nobody chose. It does not stop the clone an enabled `…@claude-plugins-official`
# id asks for (tier-setup.sh, plugin_advisory).
ENV CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL=1

# Telemetry opt-outs as REAL process env — the robust, unshadowable place for them
# (a settings `env` block can be overridden or, under org-managed settings, not
# loaded at all). These are defense-in-depth, NOT the containment boundary: if a
# telemetry exporter is enabled upstream, the firewall's default-deny is what
# actually stops metrics leaving (see DESIGN.md "Managed settings"). Do not claim
# telemetry is off until export behavior is checked.
ENV DISABLE_TELEMETRY=1 \
    DO_NOT_TRACK=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

RUN mkdir -p /workspace /config \
    && chown -R $USERNAME:$USERNAME /workspace /config /home/$USERNAME

WORKDIR /workspace
# Agent-writable dir goes LAST on PATH, not first: /home/$USERNAME is chown'd to
# the sandbox user, so a prepended entry would let the agent shadow baked/system
# binaries — including /usr/local/bin/boundary-check.sh, the containment self-check.
# Appended, the agent's own tools (ruff, yamllint) still resolve because nothing
# earlier on PATH shares their names. (The Makefile also invokes boundary-check.sh
# by absolute path — belt-and-braces for a live docker exec.)
#
# `claude` is the ONE deliberate exception, and the ordering is what makes it work:
# /usr/local/bin/claude is a root-owned wrapper that adds this sandbox's MCP and
# plugin flags, and it shadows the real binary below precisely because this entry
# comes last.
ENV PATH="$PATH:/home/$USERNAME/.local/bin"
# Standardize on bash. The login shell is already /bin/bash (useradd -s above);
# pinning SHELL makes tools that auto-detect a shell (e.g. Claude Code's
# shell-snapshot) deterministically pick bash rather than any other installed shell.
ENV SHELL=/bin/bash

# UTF-8 by default. Costs nothing to add: `C.utf8` is built into glibc (>= 2.35), so
# this needs no `locales` package and no locale-gen — the image already carried the
# locale and only the variable was missing. Unset, everything runs in the C locale,
# where any tool that converts from the locale charset treats non-ASCII input as
# invalid: `curl https://bücher.de` will not even build a URL despite libidn2 being
# linked, and it fails in a way that reads exactly like a proxy denial (see NOTES.md).
# `C.UTF-8` and not a national locale on purpose — it is UTF-8 encoding with C
# semantics, so byte-order sorting and ASCII case rules are unchanged and nothing that
# depends on them shifts underneath.
ENV LANG=C.UTF-8

# Default editor. Real process env so it reaches every process (git, Claude Code,
# non-interactive shells), not just interactive bash. git honors these directly
# (GIT_EDITOR > core.editor > VISUAL > EDITOR); the update-alternatives above
# additionally points /usr/bin/editor (sensible-editor) at vim.
ENV EDITOR=vim \
    VISUAL=vim

# Install Claude Code as the non-root user.
# Auto-update is disabled via the DISABLE_AUTOUPDATER env above; update by rebuilding.
# CLAUDE_VERSION=latest (default) or pin a specific version e.g. 2.1.89.
USER $USERNAME
ARG CLAUDE_VERSION=latest
RUN curl -fsSL https://claude.ai/install.sh -o /tmp/install.sh \
    && if [ "$CLAUDE_VERSION" = "latest" ]; then bash /tmp/install.sh; \
       else bash /tmp/install.sh "$CLAUDE_VERSION"; fi \
    && rm /tmp/install.sh

# ruff (Python lint + format) and yamllint (YAML lint) — pipx-isolated so they
# never touch the system Python; land in ~/.local/bin, already on PATH.
# Self-contained: no plugins to fetch at runtime, so they work under the sandbox's
# default-deny egress. Part of the paved-road toolchain; installed here as the
# non-root user, like Claude Code.
#
# Pinned so CI and the tier-1 sandboxes run the same linter versions: a newer ruff
# can add rules inside ruff.toml's selected families and fail a pushed PR that
# passed locally. CI reads both ARGs from here (.github/workflows/check.yml);
# antigravity-sandbox/Dockerfile carries copies, held equal by
# tests/test_topology.py's SandboxToolchainPinsAgreeTests. A bump updates both
# files as a reviewed diff with `make lint` run on the new version.
ARG RUFF_VERSION=0.17.7
ARG YAMLLINT_VERSION=1.38.0
RUN pipx install "ruff==${RUFF_VERSION}" \
    && pipx install "yamllint==${YAMLLINT_VERSION}" \
    && ruff --version \
    && yamllint --version

# Ends as root ON PURPOSE: the entrypoint needs root to arm the firewall
# (NET_ADMIN) before dropping to the non-root sandbox user via gosu, so the
# running agent is never root. See entrypoint.sh.
# hadolint ignore=DL3002
USER root

# The JDK variant, OFF unless the launcher passes JDK=<major> (SANDBOX_JDK,
# sc_jdk_variant); empty, this layer does nothing. Below every toolchain layer, so a
# variant shares them; above the COPYs, so a script edit does not refetch the JDK.
# No Maven or Gradle, so no egress: dependencies come from the host build.
# A jar bump is these two lines, the digest from the jar's published .sha256, its
# .asc checked against JUnit's release key: the .sha256 shares the jar's host.
# openjdk's postinst needs /usr/share/man/man1, which the slim image lacks.
# tier-setup.sh's jdk_note reads the version file.
ARG JDK=""
ARG JUNIT_CONSOLE_VERSION=1.14.5
ARG JUNIT_CONSOLE_SHA256=beab16fb1a3e7d474e5831a9d6411f31c2e6f58b3b3330e4fd6dd84a296211fb
RUN if [ -z "$JDK" ]; then exit 0; fi \
    && jar=/opt/junit/junit-platform-console-standalone.jar \
    && mkdir -p /usr/share/man/man1 \
    && apt-get update && apt-get install -y --no-install-recommends "openjdk-${JDK}-jdk-headless" \
    && apt-get clean && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL \
       "https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/${JUNIT_CONSOLE_VERSION}/junit-platform-console-standalone-${JUNIT_CONSOLE_VERSION}.jar" \
       -o /tmp/junit.jar \
    && echo "${JUNIT_CONSOLE_SHA256}  /tmp/junit.jar" | sha256sum -c - \
    && install -D -m 0644 /tmp/junit.jar "$jar" \
    && rm /tmp/junit.jar \
    && java -version \
    && t="$(mktemp -d)" && mkdir "$t/classes" \
    && printf '%s\n' 'import org.junit.jupiter.api.Test;' \
         'class SelfTest { @Test void runs() { org.junit.jupiter.api.Assertions.assertEquals(2, 1 + 1); } }' \
         > "$t/SelfTest.java" \
    && javac -d "$t/classes" -cp "$jar" "$t/SelfTest.java" \
    && java -jar "$jar" execute --disable-banner --fail-if-no-tests \
         --class-path "$t/classes" --scan-class-path \
    && rm -rf "$t" \
    && javac_version="$(javac -version 2>&1)" \
    && launcher_version="$(java -jar "$jar" --version | sed -n '1{s/\x1b\[[0-9;]*m//g;p;}')" \
    && mkdir -p /etc/claude-code \
    && printf '%s\n' "$javac_version" "$launcher_version" > /etc/claude-code/jdk-version \
    && chmod 0644 /etc/claude-code/jdk-version \
    && cat /etc/claude-code/jdk-version

# Dotfiles. The tier-agnostic ones are SHARED with every tier from sandbox-common/,
# for the same reason the boundary scripts are: one implementation, no drift.
# .bashrc.tier is this tier's own hook, sourced at the end of the shared .bashrc.
# NB: the build context is the REPO ROOT (not claude-sandbox/), so that the
# shared sandbox-common/ files are reachable — a build context cannot COPY from
# outside itself. Every COPY source is therefore repo-root-relative.
COPY sandbox-common/dotfiles/.bashrc sandbox-common/dotfiles/.vimrc \
     sandbox-common/dotfiles/.inputrc sandbox-common/dotfiles/.gitconfig /home/$USERNAME/
COPY claude-sandbox/dotfiles/.bashrc.tier /home/$USERNAME/.bashrc.tier

# Root-owned baked config (user-settings template, status line), firewall, and
# entrypoint. NB: no managed-settings.json — under org auth Claude Code loads the
# org's remote managed source as the sole managed tier and ignores a local managed
# file entirely, so it is not an enforcement lever here (verified; see DESIGN.md).
# Enforcement is the firewall + capability containment; hard policy is the org
# admin console.
#
# init-firewall.sh / entrypoint.sh / boundary-check.sh come from sandbox-common/
# and are SHARED VERBATIM with every other sandbox image — the boundary must
# have exactly one implementation. Anything Claude-specific goes in the
# tier-setup.sh hook the shared entrypoint invokes, not in the shared scripts.
COPY claude-sandbox/user-settings.json /etc/claude-code/user-settings.json
# NOT named CLAUDE.md at this path. /etc/claude-code is a MANAGED source, and
# Claude Code discovers a CLAUDE.md there and loads it as managed memory — so the
# baked template got read in its own right, alongside the copy tier-setup.sh
# installs, and the same text entered context twice. Note the asymmetry with the
# managed-settings note above: a local managed *settings* file is ignored under
# org auth, a local managed *CLAUDE.md* is not. `.template` keeps this file inert
# until tier-setup.sh puts it where it belongs (user scope). See NOTES.md.
# The SOURCE is not named CLAUDE.md either, for the same reason one level up: a
# subdirectory's CLAUDE.md is loaded as project instructions whenever a session
# reads a file beside it, which on the host would tell that session it is in here.
# Rendered from claude-sandbox/instructions.md by `make instructions`.
COPY claude-sandbox/user-CLAUDE.md /etc/claude-code/CLAUDE.md.template
COPY sandbox-common/statusline.sh /etc/claude-code/statusline.sh
COPY claude-sandbox/tier-setup.sh /usr/local/bin/tier-setup.sh
# Shadows ~/.local/bin/claude on PATH — see the PATH note above. Root-owned, so the
# agent cannot edit it; it is mistake-prevention rather than containment, and the
# file says why.
COPY claude-sandbox/claude-wrapper.sh /usr/local/bin/claude
COPY sandbox-common/init-firewall.sh /usr/local/bin/init-firewall.sh
COPY sandbox-common/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY sandbox-common/boundary-check.sh /usr/local/bin/boundary-check.sh
# Sourced by tier-setup.sh, not run, so not on PATH: appends the operator's own
# instructions, when the launcher mounted them, after the baked CLAUDE.md.
COPY sandbox-common/operator-instructions.sh /usr/local/lib/dockade/operator-instructions.sh
# Sourced the same way: merges the operator's own settings, when the launcher
# mounted them, over the baked ones; it sources the credential names beside it.
COPY sandbox-common/operator-settings.sh /usr/local/lib/dockade/operator-settings.sh
COPY sandbox-common/credential-names.sh /usr/local/lib/dockade/credential-names.sh
RUN chmod 0644 /etc/claude-code/user-settings.json /etc/claude-code/CLAUDE.md.template \
               /usr/local/lib/dockade/operator-instructions.sh \
               /usr/local/lib/dockade/operator-settings.sh \
               /usr/local/lib/dockade/credential-names.sh \
    && chmod 0755 /etc/claude-code/statusline.sh \
    && chmod 0755 /usr/local/bin/init-firewall.sh /usr/local/bin/entrypoint.sh \
                  /usr/local/bin/boundary-check.sh /usr/local/bin/tier-setup.sh \
                  /usr/local/bin/claude \
    && chown $USERNAME:$USERNAME /home/$USERNAME/.bashrc /home/$USERNAME/.bashrc.tier \
                                 /home/$USERNAME/.vimrc /home/$USERNAME/.inputrc /home/$USERNAME/.gitconfig

# Every git hook, from the system git config, and gitleaks behind pre-commit:
# mistake-prevention (DESIGN.md, "Secret scan on commit"). A copy per hook name in
# githooks(5), since a repo's own hook of a name missing here silently stops running;
# push-to-checkout is left out because its mere presence replaces git's default. The
# layer ends with two commits as the sandbox user, one clean and silent, one of a made-up
# token that must be refused by its rule: the hook lets a commit through when it cannot
# scan, so only a refusal shows the wiring works.
#
# antigravity-sandbox/Dockerfile copies the layer verbatim, held equal by
# tests/test_sandbox_wiring.py.
COPY sandbox-common/gitconfig /etc/gitconfig
COPY sandbox-common/git-hook.sh /usr/local/lib/dockade/git-hook.sh
RUN chmod 0644 /etc/gitconfig \
    && install -d -m 0755 /usr/local/lib/dockade/git-hooks \
    && for hook in \
         applypatch-msg pre-applypatch post-applypatch pre-commit pre-merge-commit \
         prepare-commit-msg commit-msg post-commit pre-rebase post-checkout post-merge \
         pre-push pre-receive update proc-receive post-receive post-update \
         reference-transaction pre-auto-gc post-rewrite sendemail-validate \
         fsmonitor-watchman p4-changelist p4-prepare-changelist p4-post-changelist \
         p4-pre-submit post-index-change; do \
         install -m 0755 /usr/local/lib/dockade/git-hook.sh \
           "/usr/local/lib/dockade/git-hooks/$hook" || exit 1; \
       done \
    && t="$(gosu "$USERNAME" mktemp -d)" \
    && smoke() { gosu "$USERNAME" git -C "$t" -c user.name=smoke -c user.email=smoke@localhost "$@" 2>&1; } \
    && smoke init -q \
    && echo clean > "$t/file" \
    && smoke add file \
    && out="$(smoke commit -q -m clean)" \
    && if [ -n "$out" ]; then echo "a clean commit was not silent: $out" >&2; exit 1; fi \
    && printf 'token = "ghp_%.36s"\n' "$(echo smoke | sha256sum)" > "$t/file" \
    && smoke add file \
    && if out="$(smoke commit -q -m secret)"; then echo "a staged secret was committed: $out" >&2; exit 1; fi \
    && if [[ "$out" != *file:github-pat:1* ]]; then echo "refused for another reason: $out" >&2; exit 1; fi \
    && rm -rf "$t"

# Container starts as root so the entrypoint can set up the firewall,
# then drops to the non-root user via gosu.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["bash"]
