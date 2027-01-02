# SPDX-License-Identifier: Apache-2.0
# dockade — dev/ops entrypoints. Run `make` (or `make help`) to list targets.
#
# Two jobs:
#   - `make check`  static checks: linters (when installed) + repo consistency
#                   guards that always run + a build-verification that asserts
#                   every image still builds (skipped when docker is unavailable).
#                   CI-friendly: non-zero on any failure.
#   - compose/*     thin wrappers over the shared infrastructure (egress proxy +
#                   control plane + UI + tool gateway + git service, plus the
#                   optional llm-* profiles and task registry) in
#                   docker-compose.yml. Sandboxes themselves are NOT compose
#                   services (they are ephemeral + plural); launch them with
#                   one `make` target per agent tier (`make help` lists them).
#
# The linters (shellcheck, hadolint, ruff, yamllint) run wherever `make check`
# runs — host, CI, or inside the sandbox image, which bakes them; missing ones
# are skipped with a note so the intrinsic consistency guards still run.

# GNU make 3.82 added .ONESHELL and .SHELLFLAGS below; 3.81 (still macOS's stock
# make) ignores both, so multi-line recipes fail with shell syntax errors.
# Check `undefine` in .FEATURES rather than `oneshell`: .FEATURES dates from 3.81,
# and 3.82 added `undefine` but not `oneshell`, which a later release first lists
# (as in the Linux kernel's "kbuild: ensure Make >= 3.82 is used", LKML
# 2212.1/04408), so checking `oneshell` would refuse 3.82 too. Only the one-line
# launcher goals below have no prerequisite and need no .ONESHELL; the header's
# `make help` mentions (lines 2 and 14) hold on 3.82 and later only.
MAKE_381_GOALS := claude opencode agy
ifeq ($(filter undefine,$(.FEATURES)),)
ifneq ($(if $(MAKECMDGOALS),$(filter-out $(MAKE_381_GOALS),$(MAKECMDGOALS)),default),)
$(error GNU make 3.82 or later is required (found $(MAKE_VERSION)); see CONTRIBUTING.md, "Setting up" (the launchers ./run-claude-sandbox.sh and siblings need no make, or use make claude|opencode|agy))
endif
endif

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
# One shell per recipe, so a recipe's lines share variables and `set -e`. The cost:
# GNU make runs a recipe line that names $(MAKE) even under `make -n`, and here that
# line is the whole recipe. So $(MAKE) appears in a recipe only as the recipe's one
# command (check-strict); an order between targets goes in the graph, as a
# prerequisite. tests/test_topology.py, MakeDryRunTests, holds both.
.ONESHELL:
.DEFAULT_GOAL := help

# Both files, always. docker-compose.yml owns the topology; mcp-servers.yml owns
# the MCP server catalogue (see its header). Merged with -f rather than run as a
# second project so `depends_on: egress-proxy / condition: service_healthy` still
# works and `mcp-net` needs no `external: true`. Every target inherits this, so a
# bare `docker compose ...` typed by hand is the only way to get a partial view.
# A server outside the catalogue is that second project, never a third -f here:
# mcp-local.example.yml.
COMPOSE := docker compose -f docker-compose.yml -f mcp-servers.yml
# Where MCP client credentials live while the stack runs: one JSON file per server,
# OUTSIDE this repo, because a sandbox launched with dockade as its workspace
# bind-mounts this tree read-write (DESIGN.md, "Credentials" — which also fixes the
# schema and the derive-the-path-from-the-server-name rule). Bind-mounted READ-ONLY
# into the gateway, which is the only container given it: the servers hold no
# credential of their own in http mode (see mcp-servers.yml), so the gateway injects
# per request. Also read by hand when probing a server without one:
#   tok=$$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' \
#            $(MCP_SECRETS)/mcp-github.json)
#
# Opt-in encryption at rest (`make secrets-init`): when $(SECRETS_STORE) exists,
# credentials rest encrypted as <server>.json.age there (with optional plaintext
# non-secret <server>.expiry files beside them) and MCP_SECRETS defaults to
# the unlocked tmpfs ($XDG_RUNTIME_DIR/dockade/secrets) — or an absolute nonexistent
# placeholder when XDG_RUNTIME_DIR is unset so compose never falls back to ./secrets.
SECRETS_STORE = $(DOCKADE_CONFIG_HOME)/secrets-store
MCP_SECRETS ?= $(if $(wildcard $(SECRETS_STORE)),$(if $(XDG_RUNTIME_DIR),$(XDG_RUNTIME_DIR)/dockade/secrets,/nonexistent/dockade-secrets-store-locked),$(DOCKADE_CONFIG_HOME)/secrets)
# EXPORTED because docker-compose.yml interpolates it: the gateway bind-mounts this
# directory read-only. Compose reads the process environment, and a plain Make
# variable is not in it — without this the mount would silently fall back to the
# in-repo default and every token would read as missing.
export MCP_SECRETS
# Re-evaluated per recipe (`=`, not `:=`) so `make secrets-unlock up` exports the
# epoch `secrets-unlock` wrote into the tmpfs to `up`'s containers.
DOCKADE_SECRETS_EPOCH = $(shell [ -d "$(SECRETS_STORE)" ] && [ -r "$(MCP_SECRETS)/.dockade-epoch" ] && cat "$(MCP_SECRETS)/.dockade-epoch" || true)
export DOCKADE_SECRETS_EPOCH
# The git service's tokens, `<owner>.read` and, to push, `<owner>.write`,
# outside this repo for MCP_SECRETS's reason. Bind-mounted read-only into the git service
# alone, so EXPORTED for compose, whose fallback is an absent absolute path.
# Under $(SECRETS_STORE) they rest encrypted in its git/ and this is a tmpfs of its own,
# by MCP_SECRETS's rule; `git-secrets-dir` makes the plaintext directory or gates.
GIT_SECRETS ?= $(if $(wildcard $(SECRETS_STORE)),$(if $(XDG_RUNTIME_DIR),$(XDG_RUNTIME_DIR)/dockade/git-secrets,/nonexistent/dockade-git-secrets-locked),$(DOCKADE_CONFIG_HOME)/git-secrets)
export GIT_SECRETS
# The gateway bind-mounts that directory read-only, and the files in it are the host
# user's, mode 0600 — which `secrets-perm-check` below exists to keep that way. A
# container running as its image's own system uid simply cannot read them, so it runs
# as the INVOKING USER instead. Same move sandbox-lib.sh makes with
# `--build-arg USER_UID`, and for the same reason: a container that reads host-owned
# bind mounts has to share the owner.
DOCKADE_UID ?= $(shell id -u)
DOCKADE_GID ?= $(shell id -g)
export DOCKADE_UID
export DOCKADE_GID
# Durable per-machine config lives here, OUTSIDE the repo, for the reason above:
# this tree is bind-mounted read-write into a sandbox, so anything configured
# from inside it is agent-writable. Holds `secrets/` (MCP credentials) and
# `git-secrets/` (the git service's tokens), or `secrets-store/` for both, `mcp-local/`
# (compose files for servers outside the catalogue), and a folder per tier
# (`claude/`, `opencode/`, `agy/`) for the operator's own additions to it
# (`claude/` also holds `marketplaces/` and `plugins`).
#
# Spelled here AND in sandbox-lib.sh's sc_config_home, because make cannot source
# bash and the launchers cannot read a Makefile; `make consistency` asserts the
# two agree, which is the same two-spellings-plus-a-drift-guard shape as the
# firewall/policy allowlist check.
DOCKADE_CONFIG_HOME ?= $(if $(XDG_CONFIG_HOME),$(XDG_CONFIG_HOME),$(HOME)/.config)/dockade
SANDBOX ?= claude-sandbox
WORKSPACE ?= $(PWD)

# The throwaway container `check-boundary` runs the check in. Named apart from
# the default so it is self-evident in `docker ps` while it runs, and so it never
# takes the numbered suffix the launcher would otherwise allocate next to a live
# agent session.
BOUNDARY_SANDBOX ?= boundary-check-sandbox

# How far the inference server's context window must exceed the window the CLIENT
# believes it has. Not a safety margin picked by taste — it is sized to a measured
# overshoot; see the context-window headroom check in `consistency`.
CTX_HEADROOM := 1.33

# Strict mode. Every stage of `check` degrades to a SKIP when its tool is absent —
# right on a dev machine, where running the checks you CAN run beats running none.
# In CI it is a trap: a runner image without hadolint would print `SKIP hadolint`
# and pass GREEN, verifying less than the badge claims, and nothing would ever say
# so. Set DOCKADE_REQUIRE_TOOLS=1 (as `check-strict` and the CI workflow do) to turn
# every such skip into a failure. Same fail-closed reasoning as the LAUNCHERS glob
# guard below: silently checking nothing is the outcome worth refusing.
#
# Read from the environment too (make imports env vars as variables), so both
# `DOCKADE_REQUIRE_TOOLS=1 make check` and `make check DOCKADE_REQUIRE_TOOLS=1` work.
REQUIRE_TOOLS ?= $(DOCKADE_REQUIRE_TOOLS)

# Shell scripts (bash -n + shellcheck) and Dockerfiles (hadolint).
# Every sandbox launcher. A GLOB, not a list, so a new tier's launcher is covered
# by the lint/syntax/control-net guards automatically — forgetting to register one
# would leave it unchecked, and the control-net guard is security-load-bearing.
LAUNCHERS := $(wildcard run-*-sandbox.sh)

# Cleared on verify-build and rebuild's launcher calls, because those two targets
# build only the default sandbox images under their default tags. An exported
# SANDBOX_JDK would build the JDK variant in the default's place; an exported
# image variable would build this checkout's Dockerfile under the operator's
# derived tag, overwriting it silently while the default tag goes unbuilt.
# Empty rather than `env -u` because every launcher reads its variable with
# `${NAME:-default}`, where empty means the default.
DEFAULT_IMAGE_ENV := SANDBOX_JDK= SANDBOX_IMAGE= ANTIGRAVITY_SANDBOX_IMAGE= OPENCODE_SANDBOX_IMAGE=

SCRIPTS := $(LAUNCHERS) \
           sandbox-lib.sh \
           secrets-store.sh \
           sandbox-common/init-firewall.sh \
           sandbox-common/entrypoint.sh \
           sandbox-common/boundary-check.sh \
           sandbox-common/operator-instructions.sh \
           sandbox-common/operator-settings.sh \
           sandbox-common/credential-names.sh \
           sandbox-common/statusline.sh \
           sandbox-common/git-hook.sh \
           claude-sandbox/tier-setup.sh \
           opencode-sandbox/tier-setup.sh \
           antigravity-sandbox/tier-setup.sh \
           antigravity-sandbox/agy-wrapper.sh \
           claude-sandbox/claude-wrapper.sh
DOCKERFILES := claude-sandbox/Dockerfile opencode-sandbox/Dockerfile \
               antigravity-sandbox/Dockerfile \
               proxies/egress/Dockerfile \
               control-plane/Dockerfile control-plane-ui/Dockerfile tasks-ui/Dockerfile \
               tool-gateway/Dockerfile task-registry/Dockerfile proxies/git/Dockerfile
# A GLOB for the workflows, not a list, so a second workflow is linted without
# anyone remembering to register it — same reasoning as LAUNCHERS above.
YAMLFILES := docker-compose.yml mcp-servers.yml mcp-local.example.yml \
             .hadolint.yaml .yamllint $(wildcard .github/workflows/*.yml)
JSONFILES := $(shell git ls-files '*.json' 2>/dev/null)
# Every non-test module, for make lint and make consistency. A GLOB per directory,
# untracked files included, as LAUNCHERS, YAMLFILES and TESTFILES: a new module is
# linted and compiled from the moment it exists. A new directory (a component, or
# one such as scripts/) is added here by hand: once a module in a directory missing
# here is tracked, PyfilesTests in tests/test_suite_layout.py fails naming it.
PYFILES := $(wildcard proxies/egress/*.py proxies/git/*.py control-plane/*.py control-plane-ui/*.py \
                      ui-common/*.py tasks-ui/*.py tool-gateway/*.py task-registry/*.py \
                      sandbox-common/instructions/*.py metrics/*.py)
# Dependency-free unit tests for the governance-critical decision logic. Kept
# separate from PYFILES so they can be linted with the app code but discovered
# and run on their own (python -m unittest, no pip installs — see tests/).
# A GLOB of the directory `make test` discovers from, untracked files included, so
# lint and compile see every file test runs, from the moment it exists. Deliberately
# not the SPDX gate's index: a scratch test*.py is already run by `make test`, a
# helper beside it is what such a test imports, and a git list goes silently empty
# where git cannot read the worktree. Top level only;
# tests/test_suite_layout.py's docstring holds why, and fails a nested .py.
TESTFILES := $(wildcard tests/*.py)

# Files referenced by Dockerfile COPY / entrypoint — existence is asserted so a
# rename can't silently break the build. A COPY source missing here fails
# ReffilesCoverCopySourcesTests in tests/test_topology.py, naming it.
REFFILES := $(SCRIPTS) \
            claude-sandbox/user-settings.json \
            claude-sandbox/user-CLAUDE.md \
            opencode-sandbox/opencode.json \
            opencode-sandbox/user-AGENTS.md \
            antigravity-sandbox/settings.json \
            antigravity-sandbox/user-AGENTS.md \
            sandbox-common/dotfiles/.bashrc \
            sandbox-common/dotfiles/.vimrc \
            sandbox-common/dotfiles/.inputrc \
            sandbox-common/dotfiles/.gitconfig \
            sandbox-common/gitconfig \
            claude-sandbox/dotfiles/.bashrc.tier \
            opencode-sandbox/dotfiles/.bashrc.tier \
            antigravity-sandbox/dotfiles/.bashrc.tier \
            proxies/egress/addon.py \
            proxies/git/app.py \
            proxies/git/push.py \
            proxies/git/shared.py \
            control-plane/app.py \
            control-plane/env_numbers.py \
            control-plane/store.py \
            control-plane/store_backup.py \
            control-plane/audit_prune.py \
            control-plane/audit.py \
            control-plane/policy.py \
            control-plane/holds.py \
            control-plane/ingest.py \
            control-plane/inventory.py \
            control-plane/provenance.py \
            control-plane/api_authorize.py \
            control-plane/api_tool.py \
            control-plane/api_git.py \
            control-plane/api_approvals.py \
            control-plane/api_egress.py \
            control-plane/api_repos.py \
            control-plane/api_mcp.py \
            control-plane/api_export.py \
            control-plane/api_views.py \
            control-plane/requirements.txt \
            tool-gateway/app.py \
            tool-gateway/gateway_settings.py \
            tool-gateway/outcomes.py \
            tool-gateway/discovery.py \
            tool-gateway/execute.py \
            tool-gateway/held.py \
            tool-gateway/call_tasks.py \
            tool-gateway/protocol.py \
            tool-gateway/modern.py \
            tool-gateway/agent_modern.py \
            tool-gateway/surface.py \
            tool-gateway/sessions.py \
            tool-gateway/requirements.txt \
            control-plane-ui/app.py \
            ui-common/guards.py \
            control-plane-ui/requirements.txt \
            control-plane-ui/index.html \
            control-plane-ui/app.js \
            control-plane-ui/audit.js \
            control-plane-ui/dom.js \
            control-plane-ui/egress-rules.js \
            control-plane-ui/git.js \
            control-plane-ui/grants.js \
            control-plane-ui/holds.js \
            control-plane-ui/leases.js \
            control-plane-ui/mcp.js \
            control-plane-ui/payload.js \
            control-plane-ui/policy-export.js \
            control-plane-ui/provenance.js \
            control-plane-ui/saturation.js \
            control-plane-ui/status.js \
            control-plane-ui/stream.js \
            ui-common/escape.js \
            ui-common/list-status.js \
            ui-common/time.js \
            tasks-ui/app.py \
            tasks-ui/requirements.txt \
            tasks-ui/index.html \
            tasks-ui/app.js \
            tasks-ui/claims.js \
            tasks-ui/diff.js \
            tasks-ui/markdown.js \
            tasks-ui/moves.js \
            tasks-ui/repos.js \
            tasks-ui/tasks.js \
            task-registry/serve.py \
            task-registry/taskdb.py \
            task-registry/tasks.py \
            task-registry/claims.py \
            task-registry/notes.py \
            task-registry/plans.py \
            task-registry/reads.py \
            task-registry/agent_moves.py \
            task-registry/operator_moves.py \
            task-registry/agent_tools.py \
            task-registry/agent_api.py \
            task-registry/operator_api.py \
            task-registry/backup.py \
            task-registry/export.py \
            task-registry/requirements.txt \
            policies/egress-allowlist.txt

.PHONY: help check check-strict lint consistency test verify-build \
        up down destroy audit-prune control-tool-preflight backup restore \
        tasks-tool-preflight restore-tasks secrets-dir git-secrets-dir secrets-perm-check \
        secrets-init secrets-set git-token-set secrets-unlock credential-expiry \
        rebuild logs-ep logs-cp logs-tg tool-outcomes tool-content \
        print-config-home \
        mcp-up mcp-down mcp-ps mcp-tools gateway-tools tasks-up tasks-down \
        claude opencode agy boundary check-boundary split-check ui-diff ui-test \
        instructions metrics test-egress-addon check-refusals check-egress-tunnel

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
	  | sort \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

# ── static checks ───────────────────────────────────────────────────────────

check: lint consistency test verify-build ## Run all static checks (linters + consistency guards + unit tests + build + refusal and tunnel checks)
	@echo "== all checks passed =="

check-strict: ## Like check, but a MISSING TOOL is a failure, not a skip — what CI runs
	@$(MAKE) --no-print-directory check DOCKADE_REQUIRE_TOOLS=1

lint: ## Run linters (shellcheck, hadolint, ruff, yamllint) — skipped if not installed
	@fail=0
	# A missing tool SKIPS by default and FAILS under DOCKADE_REQUIRE_TOOLS (see
	# REQUIRE_TOOLS above for why the two behaviours differ).
	miss() {
	  if [ -n "$(REQUIRE_TOOLS)" ]; then
	    echo "  FAIL: $$1 is not installed and DOCKADE_REQUIRE_TOOLS is set —"
	    echo "        refusing to report success for a check that never ran."
	    return 1
	  fi
	  echo "SKIP $$1 (not installed)"
	}
	if command -v shellcheck >/dev/null 2>&1; then
	  echo "== shellcheck =="; shellcheck $(SCRIPTS) || fail=1
	else miss shellcheck || fail=1; fi
	if command -v hadolint >/dev/null 2>&1; then
	  echo "== hadolint =="; hadolint $(DOCKERFILES) || fail=1
	else miss hadolint || fail=1; fi
	if command -v ruff >/dev/null 2>&1; then
	  echo "== ruff =="; ruff check $(PYFILES) $(TESTFILES) || fail=1
	else miss ruff || fail=1; fi
	if command -v yamllint >/dev/null 2>&1; then
	  echo "== yamllint =="; yamllint $(YAMLFILES) || fail=1
	else miss yamllint || fail=1; fi
	exit $$fail

# The config-home drift guard below asks a child make for its answer, so it cannot be
# a prerequisite, and naming $(MAKE) in the recipe would run all of it under `make -n`
# (see .ONESHELL). Reached through another variable, MAKE does not mark the line
# recursive (GNU make manual, "How the MAKE Variable Works"), so -n prints it. The
# child runs with MAKEFLAGS cleared, so a command-line variable no longer overrides
# the probe's own environment: its answer comes from that, as sandbox-lib.sh's does.
consistency: PROBE_MAKE := $(MAKE)
consistency: ## Repo consistency guards (syntax, allowlist drift, file refs)
	@echo "== bash -n (shell syntax) =="
	for f in $(SCRIPTS); do bash -n "$$f"; echo "  ok $$f"; done
	echo "== python compile =="
	for f in $(PYFILES) $(TESTFILES); do python3 -m py_compile "$$f"; echo "  ok $$f"; done
	echo "== json validity =="
	for f in $(JSONFILES); do
	  python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$$f" && echo "  ok $$f" \
	    || { echo "  BAD $$f"; exit 1; }
	done
	echo "== domain allowlist drift (firewall ⊆ control-plane policy seed) =="
	fw=$$(awk '/ALLOWED_DOMAINS=\(/{f=1;next} f&&/^[[:space:]]*\)/{f=0} f' \
	         sandbox-common/init-firewall.sh | grep -oE '"[a-z0-9.-]+"' | tr -d '"' | sort -u)
	al=$$(grep -vE '^[[:space:]]*#|^[[:space:]]*$$' policies/egress-allowlist.txt \
	         | sed 's/^\.//' | sort -u)
	missing=$$(comm -23 <(printf '%s\n' "$$fw") <(printf '%s\n' "$$al"))
	if [ -n "$$missing" ]; then
	  echo "  FAIL: firewall allows hosts the control-plane policy seed does not:"
	  printf '%s\n' "$$missing" | sed 's/^/    /'; exit 1
	fi
	echo "  ok — every firewall host is covered by the control-plane policy seed"
	echo "== context-window headroom (server -c >= opencode limit.context x $(CTX_HEADROOM)) =="
	# Two numbers in two files, and the relationship between them is NOT equality.
	#
	# It used to be. That check passed while three agent runs died anyway: the
	# server refused requests of 40840, 37943 and 35980 tokens against a 32768
	# window, with both files declaring 32768 and agreeing perfectly. So a client
	# told the true window still overshoots it — opencode's own accounting is
	# approximate (it does not tokenize with the server's tokenizer, and tool
	# output lands in the conversation after it has budgeted for the turn). Making
	# the numbers equal leaves the client no room to be wrong in the one direction
	# it is actually wrong in.
	#
	# So the invariant is HEADROOM, not agreement: the server's window must exceed
	# what the client believes by enough to absorb the client's undercount. The
	# worst overshoot observed was 1.25x, hence the 1.33x floor. Costs nothing in
	# memory — the server's KV allocation is set by -c, which does not move; the
	# client simply compacts earlier and the overflow never reaches the server.
	#
	# Still a real check in the other direction: too MUCH headroom means the tier
	# pays KV for a window the client will never fill, so this fails on a client
	# limit under half the server's. Both failure modes stay invisible until an
	# agent run dies mid-task, which is why they are worth a build-time guard.
	srv=$$(grep -oE '\-c \$$\{DOCKADE_LLM_CTX:-[0-9]+\}' docker-compose.yml \
	         | grep -oE '[0-9]+' | sort -u)
	oc=$$(python3 -c "import json; print(json.load(open('opencode-sandbox/opencode.json'))['provider']['local']['models']['local']['limit']['context'])")
	if [ "$$(printf '%s' "$$srv" | wc -l)" != "0" ]; then
	  echo "  FAIL: accelerator variants disagree on the default context size:"
	  printf '%s\n' "$$srv" | sed 's/^/    /'; exit 1
	fi
	python3 -c "import sys; srv, oc, h = $$srv, $$oc, $(CTX_HEADROOM); \
	  sys.exit(0) if srv >= oc * h else (print(f'  FAIL: server -c is {srv} but opencode.json limit.context is {oc} —'), \
	  print(f'        only {srv/oc:.2f}x headroom, and {h}x is required. A client told the'), \
	  print('        exact window still overshoots it; see the comment above. Lower'), \
	  print('        limit.context, or raise -c and pay the KV for it.'), sys.exit(1))"
	python3 -c "import sys; srv, oc = $$srv, $$oc; \
	  sys.exit(0) if oc * 2 >= srv else (print(f'  FAIL: server -c is {srv} but opencode.json limit.context is only {oc} —'), \
	  print('        the tier pays KV cache for a window the client will never fill.'), sys.exit(1))"
	echo "  ok — server $$srv, client $$oc ($$(python3 -c "print(f'{$$srv/$$oc:.2f}')")x headroom)"
	echo "== launchers are executable IN THE GIT INDEX =="
	# Each tier's `make` target and verify-build invoke these as
	# ./run-*-sandbox.sh, so the exec bit is load-bearing for anyone who CLONES.
	#
	# It must be read from the INDEX, not from disk, and that is the whole point of
	# this guard: this repo is routinely worked on through a bind mount where git
	# sets core.fileMode=false, so the on-disk bit is ignored and a 100644 in the
	# index goes unnoticed indefinitely. That is exactly how run-opencode-sandbox.sh
	# shipped non-executable — 755 on disk, 644 in the index, working perfectly on
	# the machine that wrote it and dying with exit 126 on the first fresh clone
	# (CI). Only the launchers need this: sandbox-lib.sh is sourced, and the scripts
	# copied into images are chmod'ed by their Dockerfile. `secrets-store.sh` is
	# invoked directly from this Makefile (`./secrets-store.sh`), so it needs 100755
	# in the index too.
	if git rev-parse --git-dir >/dev/null 2>&1; then
	  for launcher in $(LAUNCHERS) secrets-store.sh; do
	    mode=$$(git ls-files -s -- "$$launcher" | awk '{print $$1}')
	    if [ "$$mode" != "100755" ]; then
	      echo "  FAIL: $$launcher is $${mode:-untracked} in the git index, not 100755"
	      echo "        — a fresh clone could not execute it. Fix with:"
	      echo "          git update-index --chmod=+x $$launcher"
	      exit 1
	    fi
	    echo "  ok $$launcher (100755)"
	  done
	else
	  echo "  SKIP (not a git checkout — nothing to read the index from)"
	fi
	echo "== proxy env vars are set in BOTH cases (curl reads http_proxy lowercase only) =="
	# Not style. curl honours HTTPS_PROXY and NO_PROXY in either case but reads
	# `http_proxy` in LOWER CASE ONLY — deliberately, because under CGI a
	# client-supplied `Proxy:` header lands in the environment as HTTP_PROXY
	# (httpoxy, CVE-2016-5385). With only the uppercase set, plaintext HTTP from the
	# agent bypassed the governed proxy entirely and died at DNS: no hold, and no
	# audit record, because it never reached the control plane.
	#
	# The -e lines live in sandbox-lib.sh (sc_governed_egress), shared by every
	# governed tier. The launchers are checked too, so one that sets proxy env
	# itself is held to the same pairing; a file that sets none is skipped — tier 2
	# deliberately sets none (it has no egress to govern), and a governed launcher
	# gets its lines from the library.
	# `[^"]` after the `=`: an empty `-e "http_proxy="` would satisfy a bare-prefix
	# match while meaning NO PROXY, which is the very state being guarded against.
	checked=0
	for file in $(LAUNCHERS) sandbox-lib.sh; do
	  if ! grep -qE '^\s+-e "HTTPS_PROXY=[^"]' "$$file"; then
	    echo "  skip $$file (sets no proxy env itself)"
	    continue
	  fi
	  for var in http_proxy https_proxy no_proxy; do
	    upper=$$(echo "$$var" | tr a-z A-Z)
	    if ! grep -qE "^\s+-e \"$$var=[^\"]" "$$file"; then
	      echo "  FAIL: $$file sets $$upper but not a non-empty $$var."
	      echo "        curl reads http_proxy in lower case ONLY, so plaintext HTTP"
	      echo "        would bypass the governed proxy and be audited nowhere."
	      exit 1
	    fi
	    if ! grep -qE "^\s+-e \"$$upper=[^\"]" "$$file"; then
	      echo "  FAIL: $$file sets $$var but not a non-empty $$upper — both cases."
	      exit 1
	    fi
	  done
	  checked=$$((checked + 1))
	  echo "  ok $$file (both cases of http/https/no_proxy)"
	done
	# Fail closed on a vacuous pass, like the LAUNCHERS and SPDX globs above. At least
	# one tier has governed egress by definition, so "every file skipped" means the
	# detection above stopped matching — and this guard would report success having
	# checked nothing at all.
	if [ "$$checked" -eq 0 ]; then
	  echo "  FAIL: neither sandbox-lib.sh nor any launcher was found to set proxy env,"
	  echo "        so this guard checked nothing. Tier 1 has governed egress, wired in"
	  echo "        sandbox-lib.sh (sc_governed_egress) — did the -e lines change shape?"
	  exit 1
	fi
	echo "== host config home: Makefile and sandbox-lib.sh agree =="
	# Two spellings of one path, in two languages that cannot read each other:
	# make has no way to source bash, and the launchers have no way to read a
	# Makefile. Drift here is silent and expensive — `make mcp-up` would warn about
	# permissions on a directory nobody uses while the launcher mounted
	# marketplaces from somewhere else. Invoke BOTH and compare, rather than
	# grepping for a literal, so the check tests the resolved value including the
	# XDG_CONFIG_HOME branch.
	lib=$$(bash -c '. ./sandbox-lib.sh && sc_config_home')
	mk="$(DOCKADE_CONFIG_HOME)"
	if [ "$$lib" != "$$mk" ]; then
	  echo "  FAIL: sandbox-lib.sh says '$$lib' but the Makefile says '$$mk'."
	  echo "        sc_config_home and DOCKADE_CONFIG_HOME must resolve identically."
	  exit 1
	fi
	# And again with XDG_CONFIG_HOME set, which is the branch a dev machine with a
	# default $$HOME never exercises — the two implementations could agree on the
	# fallback and disagree on the spec-mandated override.
	lib=$$(XDG_CONFIG_HOME=/tmp/xdg-probe bash -c '. ./sandbox-lib.sh && sc_config_home')
	mk=$$(XDG_CONFIG_HOME=/tmp/xdg-probe MAKEFLAGS= $(PROBE_MAKE) --no-print-directory print-config-home)
	if [ "$$lib" != "$$mk" ]; then
	  echo "  FAIL: with XDG_CONFIG_HOME set, sandbox-lib.sh says '$$lib' but the"
	  echo "        Makefile says '$$mk'. One of them ignores XDG_CONFIG_HOME."
	  exit 1
	fi
	echo "  ok — both resolve to $(DOCKADE_CONFIG_HOME) (and honour XDG_CONFIG_HOME)"
	echo "== marketplace mounts are READ-ONLY =="
	# A writable plugin tree is a cross-session channel, not a convenience: the
	# agent edits a skill or a hook, and it lands in its own context — or executes —
	# on the next boot, outside the review that /workspace commits get. `:ro` is the
	# whole mitigation, and it is one character from being absent, so assert it
	# rather than trusting the comment next to it.
	# sandbox-lib.sh is in the file set, not just the launchers: Claude's tier builds
	# the mount in sc_marketplaces, and a future tier might inline one instead. Both
	# places must obey the rule, so both are searched.
	mounted=0
	for f in $(LAUNCHERS) sandbox-lib.sh; do
	  tot=$$(grep -cE -- '-v "[^"]*":/marketplaces' "$$f" || true)
	  [ "$$tot" -gt 0 ] || continue
	  ro=$$(grep -cE -- '-v "[^"]*":/marketplaces:ro' "$$f" || true)
	  if [ "$$tot" != "$$ro" ]; then
	    echo "  FAIL: $$f constructs $$tot /marketplaces mount(s) but only $$ro carry :ro."
	    exit 1
	  fi
	  mounted=$$((mounted + tot))
	  echo "  ok $$f ($$tot mount(s), all :ro)"
	done
	if [ "$$mounted" -eq 0 ]; then
	  echo "  FAIL: nothing constructs a /marketplaces mount, so this guard checked"
	  echo "        nothing. Claude's tier does (sc_marketplaces) — did the mount change shape?"
	  echo "        If the feature was removed deliberately, remove this guard too."
	  exit 1
	fi
	echo "== reference mounts are READ-ONLY =="
	# Same one-character mitigation as above, for the operator's own directories
	# (SANDBOX_REFS, built in sc_refs). Writable, the agent edits a host checkout
	# it was handed only to read, outside the review /workspace commits get.
	mounted=0
	for f in $(LAUNCHERS) sandbox-lib.sh; do
	  tot=$$(grep -cE -- '-v "[^"]*":/refs/' "$$f" || true)
	  [ "$$tot" -gt 0 ] || continue
	  ro=$$(grep -cE -- '-v "[^"]*":/refs/[^ ]*:ro\)?$$' "$$f" || true)
	  if [ "$$tot" != "$$ro" ]; then
	    echo "  FAIL: $$f constructs $$tot /refs mount(s) but only $$ro carry :ro."
	    exit 1
	  fi
	  mounted=$$((mounted + tot))
	  echo "  ok $$f ($$tot mount(s), all :ro)"
	done
	if [ "$$mounted" -eq 0 ]; then
	  echo "  FAIL: nothing constructs a /refs mount, so this guard checked nothing."
	  echo "        sc_refs does — did the mount change shape?"
	  exit 1
	fi
	echo "== operator mounts are READ-ONLY =="
	# The same again for the operator's own files (sc_operator_config). Writable,
	# the agent edits the instructions or settings every later launch of its tier
	# appends or merges.
	mounted=0
	for f in $(LAUNCHERS) sandbox-lib.sh; do
	  tot=$$(grep -cE -- '-v "[^"]*":/operator/' "$$f" || true)
	  [ "$$tot" -gt 0 ] || continue
	  ro=$$(grep -cE -- '-v "[^"]*":/operator/[^ ]*:ro\)?$$' "$$f" || true)
	  if [ "$$tot" != "$$ro" ]; then
	    echo "  FAIL: $$f constructs $$tot /operator mount(s) but only $$ro carry :ro."
	    exit 1
	  fi
	  mounted=$$((mounted + tot))
	  echo "  ok $$f ($$tot mount(s), all :ro)"
	done
	if [ "$$mounted" -eq 0 ]; then
	  echo "  FAIL: nothing constructs an /operator mount, so this guard checked nothing."
	  echo "        sc_operator_config does — did the mount change shape?"
	  exit 1
	fi
	echo "== every tracked source file carries an SPDX header =="
	# CONTRIBUTING.md tells contributors to add one, and a documented convention with
	# nothing enforcing it is the kind that holds at 100% until it quietly does not.
	# The reason is concrete: `SPDX-License-Identifier` in the file is what lets a
	# licence scanner answer correctly without parsing LICENSE.
	#
	# SOURCE only, and the boundary is not fussiness — it is what can carry a comment
	# and what a scanner cares about. JSON has no comment syntax at all, so
	# user-settings.json and opencode.json could not comply if asked. Markdown, the
	# linter configs, requirements.txt, the policy allowlist and the baked dotfiles are
	# settings and data rather than works, and none of them carries a header today; a
	# guard demanding one would be inventing a convention rather than holding an
	# existing one. The glob below is exactly the set where it IS held.
	#
	# Read from the INDEX (git ls-files) rather than a find, so a new file is covered
	# the moment it is staged and untracked scratch files never fail the gate. The
	# header must be in the FIRST THREE lines: below that it is prose, not a header,
	# and tools that look for it stop reading.
	if git rev-parse --git-dir >/dev/null 2>&1; then
	  spdx_files=$$(git ls-files '*.py' '*.sh' '*.js' '*.html' \
	                             'Makefile' 'docker-compose.yml' 'mcp-servers.yml' \
	                             'mcp-local.example.yml' \
	                             '*Dockerfile' '.github/workflows/*.yml')
	  if [ -z "$$spdx_files" ]; then
	    echo "  FAIL: the SPDX glob matched nothing — it would check silently. Renamed?"
	    exit 1
	  fi
	  missing=0
	  for f in $$spdx_files; do
	    if ! grep -q 'SPDX-License-Identifier' <<< "$$(head -3 "$$f")"; then
	      echo "  FAIL: $$f has no SPDX-License-Identifier in its first 3 lines"
	      missing=1
	    fi
	  done
	  [ "$$missing" = 0 ] || { echo "        add: SPDX-License-Identifier: Apache-2.0"; exit 1; }
	  echo "  ok — $$(echo "$$spdx_files" | wc -w) source files"
	else
	  echo "  SKIP (not a git checkout — nothing to read the index from)"
	fi
	echo "== referenced files exist (Dockerfile COPY / entrypoint) =="
	for f in $(REFFILES); do
	  if [ -f "$$f" ]; then echo "  ok $$f"; else echo "  MISSING $$f"; exit 1; fi
	done
	echo "== control-net isolation (sandbox must have no path to the control plane) =="
	# Checked for EVERY launcher via the LAUNCHERS glob, not one hardcoded name: a
	# new tier's launcher must not be able to attach to the control plane merely
	# because nobody remembered to add it to this guard. Empty glob = fail closed.
	if [ -z "$(LAUNCHERS)" ]; then
	  echo "  FAIL: no run-*-sandbox.sh launcher found — the control-net guard would"
	  echo "        silently check nothing. Did a launcher get renamed?"
	  exit 1
	fi
	for launcher in $(LAUNCHERS); do
	  # mcp-net is not in the pattern: each launcher names it, in the comment over its
	  # sc_refuse_dual_homed call.
	  if grep -qE 'control-(ui-)?net|((tool|git)-)?authorize-net|git-egress-net|tasks-(operator|ui)-net' "$$launcher"; then
	    echo "  FAIL: $$launcher references a control-plane network — no sandbox tier"
	    echo "        may EVER attach to control-net, control-ui-net, authorize-net,"
	    echo "        tool-authorize-net, git-authorize-net, git-egress-net,"
	    echo "        tasks-operator-net or tasks-ui-net (the agent must have no route"
	    echo "        to the control plane, the authorize nets reach it just as"
	    echo "        directly as the others, a sandbox on git-egress-net would reach"
	    echo "        the proxy as client class git, and the last two are where the"
	    echo "        task registry takes the operator's writes with no token, and the"
	    echo "        page that sends them)"
	    exit 1
	  fi
	done
	# The security-load-bearing nets MUST each be internal: sandbox-net (the
	# agent's only net), the control paths — control-net (management) and the
	# enforcer bridges, authorize-net (the proxy's route to /authorize),
	# tool-authorize-net (the MCP gateway's) and git-authorize-net (the git
	# service's), each of which reaches the control
	# plane just as directly — and mcp-net, whose internal-ness is what leaves the
	# egress proxy as the only way an MCP server container gets off the machine, from a
	# container holding a write-capable credential — git-egress-net, the same for the git
	# service, which holds read tokens — and tasks-operator-net, where the
	# task registry's operator listener answers with no token. Check each BY NAME — a bare count of 'internal:
	# true' can't tell that the RIGHT nets are the internal ones (a future edit
	# could flip sandbox-net to non-internal while some other net gained
	# 'internal: true', and a count would still pass). awk isolates each top-level
	# network block (2-space key .. next 2-space key) and asserts 'internal: true'
	# appears inside it. tests/test_topology.py asserts the same property from the
	# other side, along with who is attached to what; this stays because it is the
	# one that runs in `make consistency` alongside the launcher check above.
	for net in sandbox-net control-net authorize-net tool-authorize-net \
	           git-authorize-net git-egress-net mcp-net tasks-operator-net; do
	  if ! awk -v net="$$net" '
	        $$0 ~ "^  " net ":" {inb=1; next}
	        inb && /^  [A-Za-z]/ {inb=0}
	        inb && /^[[:space:]]*internal:[[:space:]]*true[[:space:]]*$$/ {ok=1}
	        END {exit(ok?0:1)}' docker-compose.yml; then
	    echo "  FAIL: network '$$net' is not declared 'internal: true' in docker-compose.yml"
	    echo "        — the agent would gain a route off its isolation net / to the control plane"
	    exit 1
	  fi
	done
	echo "  ok — no launcher attaches the sandbox to a control network; sandbox-net, control-net, authorize-net, tool-authorize-net, git-authorize-net, git-egress-net, mcp-net and tasks-operator-net all internal"

# No `##` description, so it stays out of `make help`: it exists for the config-home
# drift guard above, which needs make's own answer under a modified environment.
print-config-home:
	@printf '%s\n' "$(DOCKADE_CONFIG_HOME)"

test: ## Run the governance unit tests (dependency-free; python -m unittest)
	@echo "== unit tests (python -m unittest) =="
	# -W ignore::ResourceWarning: the app opens a short-lived sqlite connection
	# per call (`with _connect() as conn:`) and relies on prompt finalization to
	# close it — fine in production (ResourceWarning is ignored by default), but
	# unittest, given no -W, and PYTHONWARNINGS=default or -X dev un-ignore it, and
	# the finalizer's "unclosed database" notice would spam the gate. Not a leak;
	# filtered here, not worked around in the app.
	#
	# -W default::DeprecationWarning: given any -W, unittest leaves Python's own
	# filters in place, and those hide a deprecation until the release that removes
	# the API. Printed, not an error: a deprecation does not fail the run.
	#
	# DOCKADE_REQUIRE_TOOLS is passed through EXPLICITLY rather than exported: the
	# app.js tests need `node` and skip without it, which strict mode must turn into
	# a failure (see tests/test_control_plane_ui_js.py). An empty value is falsy on
	# the Python side, so the default stays "skip".
	DOCKADE_REQUIRE_TOOLS=$(REQUIRE_TOOLS) \
	  python3 -W ignore::ResourceWarning -W default::DeprecationWarning -m unittest discover -s tests -t tests -v

# Only the modules that execute addon.py: in production it runs on the Python in
# mitmproxy's image, which may be another minor than the services', so CI runs these on
# that one as well. tests/test_egress_python_pin.py holds the list complete. The -W
# flags are `test`'s, for the reasons given there.
test-egress-addon: ## Run only the egress addon's tests, on `python3` (CI: on the proxy's Python minor, MITMPROXY_PYTHON in proxies/egress/Dockerfile)
	@echo "== egress addon tests on $$(python3 --version) =="
	cd tests
	DOCKADE_REQUIRE_TOOLS=$(REQUIRE_TOOLS) \
	  python3 -W ignore::ResourceWarning -W default::DeprecationWarning -m unittest -v test_egress_addon test_egress_hooks

# The agent instructions each sandbox image ships are rendered, and the renders are
# committed: tests/test_instructions.py fails when one is not a fresh render.
instructions: ## Render each tier's agent instructions from <tier>/instructions.md and sandbox-common/instructions/
	@python3 sandbox-common/instructions/render.py

# The two browser targets' shared steps, as shell functions. `harness_install` puts the
# pinned playwright-core in place from the harness's lockfile unless it is there
# already; `serve_page <ui> <dir>` lays a page out in <dir> as its image serves it, the
# UI's files and ui-common/'s in one directory, with the guards.py that holds the CSP its
# server sends, which the harness reads (servedPolicy, in page.js).
define UI_HARNESS_SH
harness=tests/ui-harness
harness_install() {
  pinned=$$(node -p 'require("./'$$harness'/package.json").dependencies["playwright-core"]')
  installed=$$(node -p 'try { require("./'$$harness'/node_modules/playwright-core/package.json").version } catch { "" }')
  if [ "$$installed" != "$$pinned" ]; then
    echo "== installing playwright-core $$pinned from the harness's lockfile =="
    PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci --prefix "$$harness" --no-audit --no-fund --ignore-scripts
  fi
}
serve_page() {
  for d in "$$1" ui-common; do cp "$$d"/*.js "$$2/"; done
  cp "$$1/index.html" ui-common/guards.py "$$2/"
}
endef

# Not part of `check`: it needs a browser and an npm install, and its question — does
# the page still do what it did on the base — only has an answer on a branch. Both runs
# use THIS tree's harness and scenario, so steps a branch adds run against the base too.
# UI_DIFF_PAGE picks the page: approval (control-plane-ui) or tasks (tasks-ui).
UI_DIFF_BASE ?= main
UI_DIFF_PAGE ?= approval
ui-diff: ## Run a page's scenario (UI_DIFF_PAGE=approval|tasks) on UI_DIFF_BASE (default main) and on this tree in a headless browser, and diff the two
	@$(UI_HARNESS_SH)
	case "$(UI_DIFF_PAGE)" in
	  approval) ui=control-plane-ui;;
	  tasks) ui=tasks-ui;;
	  *) echo "UI_DIFF_PAGE is approval or tasks, not $(UI_DIFF_PAGE)"; exit 2;;
	esac
	harness_install
	# The transcripts are kept, pass or fail: a pass has an empty diff, so they are its
	# only record, and comparing two runs' is how a scenario's determinism is checked.
	# Each run gets its own directory because runs may be concurrent, and each start
	# prunes this user's runs older than a day, so what piles up is bounded. A run that
	# ends before it names its directory has nothing to read, and removes it.
	tmp=$${TMPDIR:-/tmp}
	find -H "$$tmp" -mindepth 1 -maxdepth 1 -type d -name 'dockade-ui-diff.*' \
	  -user "$$(id -u)" -mmin +1440 -exec rm -rf {} + \
	  || echo "== ui-diff: could not remove every run older than a day from $$tmp; going on =="
	out=$$(mktemp -d "$$tmp/dockade-ui-diff.XXXXXX")
	trap 'rm -rf "$$out"' EXIT
	# Each page as its image serves it, with its own version's guards.py for the CSP. A
	# base from before that file has only what it had, and the harness ends naming it.
	base_dirs=$$(git ls-tree -d --name-only "$(UI_DIFF_BASE)" "$$ui" ui-common)
	mkdir "$$out/base" "$$out/tree"
	if [ -n "$$base_dirs" ]; then
	  git archive "$(UI_DIFF_BASE)" $$base_dirs | tar -x -C "$$out"
	  for d in $$base_dirs; do cp "$$out/$$d"/*.js "$$out/base/"; done
	  cp "$$out/$$ui/index.html" "$$out/ui-common/guards.py" "$$out/base/" 2>/dev/null || true
	fi
	serve_page "$$ui" "$$out/tree"
	# A run whose step failed still writes its transcript, so the diff runs either way.
	failed=""
	echo "== $(UI_DIFF_BASE) =="
	node "$$harness/harness.js" "$$out/base" "$$out/base.txt" "$(UI_DIFF_PAGE)" >/dev/null \
	  || failed="$$failed $(UI_DIFF_BASE)"
	[ -s "$$out/base.txt" ] || exit 1   # the harness could not run at all
	echo "== this tree =="
	node "$$harness/harness.js" "$$out/tree" "$$out/tree.txt" "$(UI_DIFF_PAGE)" \
	  || failed="$$failed this-tree"
	[ -s "$$out/tree.txt" ] || exit 1
	# The steps that differ, by their own headings (harness.js). In the C locale, since
	# some awks compare strings by collation, where two symbols can be equal.
	LC_ALL=C awk -v base="$(UI_DIFF_BASE)" '
	  FNR == 1 { side++ }
	  /^== step / { step = $$0; has[side, step]; if (!(step in seen)) { seen[step]; order[++n] = step } }
	  { text[side, step] = text[side, step] $$0 "\n" }
	  END {
	    for (i = 1; i <= n; i++) {
	      step = order[i]
	      if (!((2, step) in has)) print step " (only on " base ")"
	      else if (!((1, step) in has)) print step " (only on this tree)"
	      else if (text[1, step] != text[2, step]) print step
	    }
	  }' "$$out/base.txt" "$$out/tree.txt"
	trap - EXIT   # from here every path names the directory
	if diff -u --label "$(UI_DIFF_BASE)" --label "this tree" "$$out/base.txt" "$$out/tree.txt" \
	   && [ -z "$$failed" ]; then
	  echo "== the page behaves the same; transcripts in $$out =="
	else
	  echo "== the page behaves differently$${failed:+ (a step failed on:$$failed)};" \
	       "transcripts in $$out =="
	  exit 1
	fi

# The services' pinned Python packages, for a test that runs the services themselves.
# `test_deps <requirements file>...` installs them the first time and whenever a file
# changes, later runs fetching nothing, and sets `deps` to the directory for PYTHONPATH;
# or it fails, with the reason in `why`.
#
# Under TEST_DEPS in a directory per interpreter and platform, because the host and the
# container share this checkout and pydantic_core is compiled. `--target` and not a venv,
# which cannot be renamed and links to one machine's python3. Installed beside its place
# and moved in whole, as `make metrics` does and for its reasons.
TEST_DEPS ?= .test-deps
TEST_DEPS_PIP ?= python3 -m pip
define TEST_DEPS_SH
test_deps() {
  deps="" why=""
  # The install deletes a directory under TEST_DEPS, and make reads that from the
  # environment too.
  case "$(TEST_DEPS)" in
    .test-deps|*/.test-deps) ;;
    *) echo "TEST_DEPS must name a .test-deps directory, not '$(TEST_DEPS)'"; exit 2;;
  esac
  command -v python3 >/dev/null 2>&1 || { why="python3 is not installed"; return 1; }
  tag=$$(python3 -c 'import sys, sysconfig; print(f"{sys.implementation.cache_tag}-{sysconfig.get_platform()}")') \
    || { why="python3 does not run"; return 1; }
  place="$(TEST_DEPS)/$$tag"
  if cat "$$@" | cmp -s - "$$place/.requirements"; then deps=$$place; return 0; fi
  $(TEST_DEPS_PIP) --version >/dev/null 2>&1 || { why="python3 has no pip"; return 1; }
  echo "== installing $$* into $$place =="
  # Chained, since a function called as a condition runs without `set -e`.
  if (
    mkdir -p "$(TEST_DEPS)" && new=$$(mktemp -d "$$place.new.XXXXXX") || exit 1
    trap 'rm -rf "$$new"' EXIT
    files=()
    for f in "$$@"; do files+=(-r "$$f"); done
    $(TEST_DEPS_PIP) install --quiet --disable-pip-version-check --no-deps \
        --only-binary=:all: --target "$$new" "$${files[@]}" \
      && cat "$$@" > "$$new/.requirements" || exit 1
    # Another run may have installed the same meanwhile and be running on it: keep its.
    # A check, not a lock, so two that finish together can still collide.
    if cat "$$@" | cmp -s - "$$place/.requirements"; then exit 0; fi
    # The stamp first, so a removal cut short leaves nothing that reads as installed.
    rm -f "$$place/.requirements" && rm -rf "$$place" && mv "$$new" "$$place"
  ); then deps=$$place; return 0; fi
  why="pip could not install $$*"
  return 1
}
endef

# The approval page and the tasks page against expected values
# (tests/ui-harness/approval.test.js and failing-state.test.js, which share the approval
# page's served dir, and tests/ui-harness/tasks.test.js), and the approval page on the
# real services (tests/ui-harness/real-backend.test.js). Not part of
# `check` or `test`, which stay browser-free: control-plane-ui/DESIGN.md says why. CI
# runs it in its own job; `make ui-test DOCKADE_REQUIRE_TOOLS=1` is that job's command.
# A missing node or browser SKIPs, and FAILs under DOCKADE_REQUIRE_TOOLS. An npm install
# that fails, offline say, fails in either mode: the tools were there and the run was not.
# The services' Python packages are the exception: without python3 or pip, or when their
# install fails, only the file that needs them SKIPs (FAILs under DOCKADE_REQUIRE_TOOLS),
# since the other three can still run and say something.
# Each file runs whatever the ones before it came to, and the target fails if any did.
UI_TEST_REQUIREMENTS ?= control-plane/requirements.txt control-plane-ui/requirements.txt
ui-test: ## Run the approval and tasks pages' browser tests with expected values (needs node and a headless Chromium; python3 with pip for those on the real backend)
	@$(UI_HARNESS_SH)
	$(TEST_DEPS_SH)
	miss() {
	  if [ -n "$(REQUIRE_TOOLS)" ]; then
	    echo "  FAIL: $$1, and DOCKADE_REQUIRE_TOOLS is set —"
	    echo "        refusing to report success for a check that never ran."
	    exit 1
	  fi
	  echo "SKIP ui-test ($$1)"
	  exit 0
	}
	command -v node >/dev/null 2>&1 || miss "node is not installed"
	browser=$$(cd "$$harness" && node --input-type=module \
	  -e 'import { BROWSER } from "./page.js"; console.log(BROWSER)')
	[ -x "$$browser" ] || miss "no browser at $$browser (UI_HARNESS_BROWSER names one)"
	harness_install
	out=$$(mktemp -d "$${TMPDIR:-/tmp}/dockade-ui-test.XXXXXX")
	trap 'rm -rf "$$out"' EXIT
	mkdir "$$out/approval" "$$out/tasks"
	serve_page control-plane-ui "$$out/approval"
	serve_page tasks-ui "$$out/tasks"
	version=$$("$$browser" --version 2>/dev/null || echo "$$browser")
	failed=""
	echo "== ui-test: the approval page, $$version =="
	node "$$harness/approval.test.js" "$$out/approval" || failed="$$failed approval"
	echo "== ui-test: the approval page's failing states, $$version =="
	node "$$harness/failing-state.test.js" "$$out/approval" || failed="$$failed failing-state"
	echo "== ui-test: the tasks page, $$version =="
	node "$$harness/tasks.test.js" "$$out/tasks" || failed="$$failed tasks"
	echo "== ui-test: the approval page on the real backend, $$version =="
	if test_deps $(UI_TEST_REQUIREMENTS); then
	  node "$$harness/real-backend.test.js" "$$out/approval" "$$deps" \
	    || failed="$$failed real-backend"
	elif [ -n "$(REQUIRE_TOOLS)" ]; then
	  echo "  FAIL: $$why, and DOCKADE_REQUIRE_TOOLS is set"
	  failed="$$failed real-backend"
	else
	  echo "SKIP the real-backend tests ($$why)"
	fi
	if [ -n "$$failed" ]; then
	  echo "== ui-test: failed on:$$failed =="
	  exit 1
	fi

# A map of where the code's size and complexity sit, for reading: nothing in check,
# lint, consistency or CI runs the report (make test runs this recipe only with stub
# tools), and no number in it fails anything, since a number to stay under becomes a
# guard to appease. metrics/report.py says what it counts.
#
# Its two tools are pinned, and installed by the target itself, into METRICS_TOOLS, the
# first time and whenever a pin changes; later runs fetch nothing. scc is pinned as the
# images pin hadolint: a version, and the sha256 of each arch's release archive from the
# release's checksums.txt. lizard and its closure are pinned with hashes in
# metrics/tools.lock. The install goes to a fresh directory beside METRICS_TOOLS, so the
# move into place is a rename, and replaces the old one whole: pip --target into a used
# directory would leave the old version loaded.
METRICS_TOOLS ?= .metrics-tools
METRICS_TOP ?= 20
METRICS_COMPONENT ?=
METRICS_PIP ?= python3 -m pip
METRICS_REPORT ?= python3 metrics/report.py
SCC_VERSION := v4.1.0
SCC_SHA256_X86_64 := c7328436d3027f4357d3d7853f7dc3ac2bbcb4ca08f1adad91a27c593884079b
SCC_SHA256_ARM64 := 6e0d2a1f8d3540ba7df185477dec40bb7340f1b214bfd303147de5cad2bd7b8b
metrics: ## Print where the code's size and complexity sit, ranked (METRICS_TOP=20, METRICS_COMPONENT=a,b)
	@tools="$(METRICS_TOOLS)"
	# The install below deletes METRICS_TOOLS whole, and make reads it from the
	# environment too, so only a directory named for this use is ever deleted.
	case "$$tools" in
	  .metrics-tools|*/.metrics-tools) ;;
	  *) echo "make metrics: METRICS_TOOLS must name a .metrics-tools directory, not '$$tools'"
	     exit 2;;
	esac
	pinned=$$( { echo "scc==$(SCC_VERSION)"
	             sed -n 's/^\([^#= ][^= ]*\)==\([^ ]*\) .*/\1==\2/p' metrics/tools.lock; } \
	           | tr 'A-Z' 'a-z' | sort)
	installed=$$( { "$$tools/bin/scc" --version || true; ls "$$tools/lib" || true; } 2>/dev/null \
	              | sed -n -e 's/^scc version /scc==v/p' \
	                       -e 's/^\(.*\)-\([^-]*\)\.dist-info$$/\1==\2/p' \
	              | tr 'A-Z' 'a-z' | sort)
	if [ "$$installed" != "$$pinned" ]; then
	  case "$$(uname -m)" in
	    x86_64|amd64) arch=x86_64; sha=$(SCC_SHA256_X86_64);;
	    aarch64|arm64) arch=arm64; sha=$(SCC_SHA256_ARM64);;
	    *) echo "make metrics: scc has no pin for $$(uname -m)"; exit 1;;
	  esac
	  echo "== metrics: installing scc $(SCC_VERSION) and metrics/tools.lock into $$tools =="
	  mkdir -p "$$(dirname "$$tools")"
	  new=$$(mktemp -d "$$tools.new.XXXXXX")
	  trap 'rm -rf "$$new"' EXIT
	  url=https://github.com/boyter/scc/releases/download/$(SCC_VERSION)/scc_Linux_$$arch.tar.gz
	  if ! curl -fsSL -o "$$new/scc.tar.gz" "$$url"; then
	    echo "make metrics: could not fetch $$url"; exit 1
	  fi
	  if ! (cd "$$new" && echo "$$sha  scc.tar.gz" | sha256sum -c --quiet -); then
	    echo "make metrics: $$url is not the archive SCC_SHA256_* pins"; exit 1
	  fi
	  mkdir "$$new/bin"
	  tar -xzf "$$new/scc.tar.gz" -C "$$new/bin" scc
	  rm "$$new/scc.tar.gz"
	  if ! $(METRICS_PIP) install --quiet --require-hashes --no-deps --only-binary=:all: \
	         --target "$$new/lib" -r metrics/tools.lock; then
	    echo "make metrics: pip could not install metrics/tools.lock"; exit 1
	  fi
	  rm -rf "$$tools"
	  mv "$$new" "$$tools"
	  trap - EXIT
	fi
	$(METRICS_REPORT) --tools "$$tools" --top "$(METRICS_TOP)" --component "$(METRICS_COMPONENT)"

verify-build: ## Assert every default image still builds, each service image refuses bad settings and the egress proxy closes unchecked tunnels (skipped if docker unavailable)
	@if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	  if [ -n "$(REQUIRE_TOOLS)" ]; then
	    echo "  FAIL: docker is unavailable and DOCKADE_REQUIRE_TOOLS is set —"
	    echo "        the build verification is the ONLY check that a Dockerfile edit"
	    echo "        (or a COPY of a file that does not exist) still builds, so"
	    echo "        skipping it silently is exactly what strict mode exists to stop."
	    exit 1
	  fi
	  echo "SKIP build verification (docker unavailable)"; exit 0
	fi
	# Cache-respecting builds: the first run is slow, repeats are near-instant when
	# nothing changed. Covers every Dockerfile — the compose services here, and
	# EVERY sandbox tier (not compose services) via its launcher. `--profile tasks`
	# because compose builds only the services its active profiles enable, and the
	# task registry and its page are the profile-gated services built here
	# (tests/test_topology.py holds this to every such profile).
	#
	# Default sandbox images only: DEFAULT_IMAGE_ENV clears SANDBOX_JDK and every
	# tier's image variable (see its comment above).
	echo "== docker compose build (the compose services) =="
	$(COMPOSE) --profile tasks build
	for launcher in $(LAUNCHERS); do
	  echo "== sandbox image build ($$launcher --build-only) =="
	  $(DEFAULT_IMAGE_ENV) "./$$launcher" --build-only
	done
	echo "== service images refuse bad settings =="
	$(CHECK_REFUSALS)
	echo "== the egress proxy closes a tunnel it cannot check =="
	$(CHECK_EGRESS_TUNNEL)

# One container per refusal in the script's table, each expected to exit with its guard's
# message. verify-build runs the script itself, so nothing is built twice.
CHECK_REFUSALS ?= python3 tests/_refusal_cases.py
check-refusals: ## Build the service images and assert each refuses to start on bad settings (skipped if docker unavailable)
	@if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	  if [ -n "$(REQUIRE_TOOLS)" ]; then
	    echo "  FAIL: docker is unavailable and DOCKADE_REQUIRE_TOOLS is set"
	    exit 1
	  fi
	  echo "SKIP refusal checks (docker unavailable)"; exit 0
	fi
	$(COMPOSE) --profile tasks build
	$(CHECK_REFUSALS)

# The egress addon under the mitmproxy and Python its image ships, which the unit tests
# stub. One container with no network: the script brings its own clients, /authorize and
# upstream. It goes in on stdin, so nothing is mounted and the image holds no test code.
CHECK_EGRESS_TUNNEL ?= docker run --rm -i --network none --pull never --entrypoint python3 dockade-egress-proxy - < tests/_egress_tunnel.py
check-egress-tunnel: ## Build the egress proxy and assert only a checked TLS handshake gets through its tunnels (skipped if docker unavailable)
	@if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	  if [ -n "$(REQUIRE_TOOLS)" ]; then
	    echo "  FAIL: docker is unavailable and DOCKADE_REQUIRE_TOOLS is set"
	    exit 1
	  fi
	  echo "SKIP egress tunnel check (docker unavailable)"; exit 0
	fi
	$(COMPOSE) build egress-proxy
	$(CHECK_EGRESS_TUNNEL)

# ── shared infrastructure (docker-compose.yml) ──────────────────────────────

# Warn on a secrets directory anyone but its owner can read. Its own target because
# TWO paths now expose these files: `mcp-up` starts a server that may read one, and
# `up` starts the gateway, which bind-mounts the whole directory. A check that ran
# only on the first would go quiet exactly when the files became more exposed.
#
# Checked rather than fixed: a mode this loose is a decision someone made, and
# silently chmod-ing another person's files from a build target is worse than saying
# so. A warning, not a failure — the operator may have a reason, and a hard stop here
# would take down infra that has nothing to do with the credential.
#
# After `secrets-dir` in the graph rather than in a recipe, so `make -j` cannot check a
# directory not yet made and `make -n` stays a dry run. So `mcp-up` makes it too.
secrets-perm-check: secrets-dir git-secrets-dir
	@# Any group or other bit, one -perm test each: GNU find's shorthand, -perm /077, is
	# not POSIX, and a find that refuses the test must not pass for a clean mode. -H, as
	# a link's own mode says nothing about the file it points at.
	warn_mode() {
	  local found
	  if ! found="$$(find -H "$$1" -maxdepth 0 \( -perm -040 -o -perm -020 -o -perm -010 \
	      -o -perm -004 -o -perm -002 -o -perm -001 \))"; then
	    echo "WARNING: the mode of $$1 was not checked — find failed on it."
	  elif [ -n "$$found" ]; then
	    echo "WARNING: $$1 is group/world-readable — chmod 600 (700 for the dir)."
	  fi
	}
	if [ -d "$(MCP_SECRETS)" ]; then
	  for f in "$(MCP_SECRETS)" "$(MCP_SECRETS)"/*.json; do
	    [ -e "$$f" ] || continue
	    warn_mode "$$f"
	  done
	fi
	for f in "$(GIT_SECRETS)" "$(GIT_SECRETS)"/*.read "$(GIT_SECRETS)"/*.write; do
	  [ -e "$$f" ] || continue
	  warn_mode "$$f"
	done
	DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" MCP_SECRETS="$(MCP_SECRETS)" GIT_SECRETS="$(GIT_SECRETS)" ./secrets-store.sh perm-check

# The one place MCP_SECRETS is made: as the invoking user, before any compose call
# that can (re)create the gateway (directly, or through secrets-perm-check). Compose will not make it (`create_host_path:
# false` on the gateway's mount, docker-compose.yml), so the gateway refuses to start
# without it rather than have dockerd make it as root. `-p` makes the parents too, as
# the user at the umask's mode; only `secrets/` itself is 0700.
#
# When $(SECRETS_STORE) exists, this target makes nothing and refuses unless
# MCP_SECRETS is an unlocked tmpfs holding the epoch marker (`secrets-unlock`).
#
# An existing directory the user cannot write (one root made before this target
# existed) is a warning, for secrets-perm-check's reason: the gateway only reads it.
# A parent that stops the directory being made at all fails, since compose would next.
secrets-dir:
	@if [ -d "$(SECRETS_STORE)" ]; then
	  DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" ./secrets-store.sh check-unlocked "$(MCP_SECRETS)"
	  exit $$?
	fi
	# ls -ld, as stat's options differ between GNU and BSD. -L, as -O below follows a
	# symlink too.
	owner() { ls -ldL "$$1" | awk '{print $$3}'; }
	# How to make a path writable again, by who owns it: chown needs that owner's (or
	# root's) hand, while a directory that is merely read-only to its owner needs chmod.
	advise() {
	  if [ -O "$$1" ]; then
	    echo "  It is yours but not writable: chmod u+w \"$$1\" (700 for secrets/)."
	  else
	    echo "  It is owned by $$(owner "$$1"): have it chowned to you, mode 700"
	    echo "  (sudo chown $$(id -u):$$(id -g) \"$$1\")."
	  fi
	}
	if ! mkdir -p -m 700 "$(MCP_SECRETS)"; then
	  at="$(MCP_SECRETS)"
	  while [ ! -e "$$at" ]; do at=$$(dirname "$$at"); done
	  if [ ! -d "$$at" ]; then
	    echo "ERROR: cannot make $(MCP_SECRETS): $$at is not a directory."
	  else
	    echo "ERROR: cannot make $(MCP_SECRETS): $$at is not writable by you (owner: $$(owner "$$at"))."
	    advise "$$at"
	  fi
	  exit 1
	fi
	if [ ! -w "$(MCP_SECRETS)" ]; then
	  echo "WARNING: $(MCP_SECRETS) is not writable by you (owner: $$(owner "$(MCP_SECRETS)"))."
	  advise "$(MCP_SECRETS)"
	fi

# GIT_SECRETS, made as the invoking user at 0700 before any target that can (re)create
# the git service, for secrets-dir's reason: its mount has `create_host_path: false`.
# Made, never chmod-ed: an existing directory's mode is secrets-perm-check's to warn
# about. Under $(SECRETS_STORE) it makes nothing and refuses until GIT_SECRETS is
# unlocked, as secrets-dir does: a store unlocked before it held git tokens has the
# gateway's tmpfs and not this one.
git-secrets-dir:
	@if [ -d "$(SECRETS_STORE)" ]; then
	  DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" ./secrets-store.sh check-unlocked "$(GIT_SECRETS)"
	  exit $$?
	fi
	if ! mkdir -p -m 700 "$(GIT_SECRETS)"; then
	  echo "ERROR: cannot make $(GIT_SECRETS) — the git service will not start without it."
	  exit 1
	fi

secrets-init: ## Initialize the age-encrypted store for MCP secrets and git tokens under $(DOCKADE_CONFIG_HOME)/secrets-store/ (imports secrets/*.json and *.expiry, git-secrets/*.read and *.write)
	@DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" ./secrets-store.sh init

secrets-set: ## Store or rotate one MCP server secret (JSON on stdin), optional EXPIRES= or IN=: make secrets-set SERVER=mcp-github
	@if [ -z "$(SERVER)" ]; then echo "usage: make secrets-set SERVER=mcp-github [EXPIRES=...|IN=...] < secret.json"; exit 2; fi
	DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" MCP_SECRETS="$(MCP_SECRETS)" EXPIRES="$(EXPIRES)" IN="$(IN)" ./secrets-store.sh set "$(SERVER)"

git-token-set: ## Store or rotate one git token in the encrypted store (one line on stdin): make git-token-set OWNER=acme KIND=read|write
	@if [ -z "$(OWNER)" ] || [ -z "$(KIND)" ]; then echo "usage: make git-token-set OWNER=acme KIND=read|write < token"; exit 2; fi
	DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" GIT_SECRETS="$(GIT_SECRETS)" ./secrets-store.sh git-set "$(OWNER)" "$(KIND)"

credential-expiry: ## Record or clear an MCP server credential's expiry: make credential-expiry SERVER=mcp-github EXPIRES=...|IN=...|CLEAR=1
	@if [ -z "$(SERVER)" ]; then echo "usage: make credential-expiry SERVER=mcp-github {EXPIRES=...|IN=...|CLEAR=1}"; exit 2; fi
	DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" MCP_SECRETS="$(MCP_SECRETS)" EXPIRES="$(EXPIRES)" IN="$(IN)" CLEAR="$(CLEAR)" ./secrets-store.sh expiry "$(SERVER)"

secrets-unlock: ## Decrypt the secrets store into tmpfs ($XDG_RUNTIME_DIR/dockade/secrets and git-secrets) and reconcile bound containers
	@DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" DOCKADE_COMPOSE="$(COMPOSE)" ./secrets-store.sh unlock

up: secrets-perm-check ## Bring up the shared infra (every compose service without a profile), building if needed
	# --wait: return when the services are HEALTHY, not merely created, so this
	# target's success means the infra can actually serve. Only services without a
	# profile are STARTED — optional services (the LLM, the task registry) are
	# profile-gated and brought up by their own targets or
	# `docker compose --profile ... up`, so a multi-minute model load never counts
	# against the timeout here. A timeout is therefore a real failure.
	#
	# Profile-gating keeps the llm-* services from RUNNING, but NOT from being
	# interpolated: compose expands variables across the whole file before it selects
	# services, so a required-variable (`:?`) reference inside a profile-gated
	# service aborts this target too. Verified the hard way. Hence the llm-*
	# services use bogus defaults instead — see docker-compose.yml.
	$(COMPOSE) up -d --build --wait --wait-timeout 120

down: ## Stop the shared infra (keeps the named volumes)
	$(COMPOSE) down

# The catalogue servers are profile-gated AND live in a second compose file, so
# starting one by hand means both -f flags and the profile name — easy to get
# subtly wrong, and a bare `docker compose --profile mcp-github up -d` fails with
# "no such service" because it never reads mcp-servers.yml. These targets exist so
# the -f pair has exactly one definition (COMPOSE, above) rather than living in
# anyone's shell history.
mcp-up: secrets-perm-check ## Start one catalogue MCP server: make mcp-up SERVER=github
	@if [ -z "$(SERVER)" ]; then
	  echo "usage: make mcp-up SERVER=github   (profiles: $$(grep -oE '^ +- mcp-[^ ]+' mcp-servers.yml | sed 's/.*- //' | tr '\n' ' '))"
	  exit 2
	fi
	# No credential is passed in: measured, github-mcp-server ignores its env token in
	# http mode and takes a per-request bearer, so the container holds nothing and this
	# target has nothing secret to plumb. See mcp-servers.yml. A server that DOES take
	# an env credential reads it from $(MCP_SECRETS) — never from a repo `.env`.
	#
	# --wait returns when the container is running and its dependencies are
	# healthy, so a failure here is real rather than a race. If it exits
	# immediately, read its log before re-running.
	$(COMPOSE) --profile mcp-$(SERVER) up -d --wait --wait-timeout 60 mcp-$(SERVER)

mcp-down: ## Stop one catalogue MCP server: make mcp-down SERVER=github
	@if [ -z "$(SERVER)" ]; then echo "usage: make mcp-down SERVER=github"; exit 2; fi
	# stop+rm rather than `down`, which would take the shared infra with it.
	$(COMPOSE) stop mcp-$(SERVER)
	$(COMPOSE) rm -f mcp-$(SERVER)

mcp-ps: ## List the running containers on mcp-net (no stopped ones): egress proxy, tool gateway, task registry if started, catalogue servers, servers outside the catalogue, unpinned ones in the dynamic pool
	docker network inspect mcp-net \
	  -f '{{range .Containers}}{{printf "%-16s %s\n" .Name .IPv4Address}}{{end}}'

# The task registry (task-registry/DESIGN.md) is optional: `make up` leaves it alone,
# and this adds it. Its secret is the one the gateway sends for server `tasks`, and
# nobody issues it, so the first start writes one, beside the other servers' files and
# read the same way (DESIGN.md, "The secret's path is derived from the server name"):
# random, mode 0600, never overwritten (encrypted into $(SECRETS_STORE)/tasks.json.age
# when a store is present). The registry reads it at start and the gateway on every
# call, so rotation is deleting the file (or running `make secrets-set SERVER=tasks`),
# then `make tasks-down tasks-up`.
tasks-up: secrets-perm-check ## Start the task registry and its page (optional); writes its secret on the first start
	@secret="$(MCP_SECRETS)/tasks.json"
	if [ -d "$(SECRETS_STORE)" ]; then
	  if [ ! -e "$(SECRETS_STORE)/tasks.json.age" ]; then
	    if [ ! -w "$(MCP_SECRETS)" ]; then
	      echo "tasks-up: cannot write $$secret; make $(MCP_SECRETS) writable as above, and run this again."
	      exit 1
	    fi
	    if [ -e "$$secret" ]; then
	      DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" MCP_SECRETS="$(MCP_SECRETS)" ./secrets-store.sh set tasks < "$$secret"
	      echo "stored $$secret -> $(SECRETS_STORE)/tasks.json.age"
	    else
	      token=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
	      printf '{"token": "%s", "note": "written by make tasks-up"}\n' "$$token" \
	        | DOCKADE_CONFIG_HOME="$(DOCKADE_CONFIG_HOME)" MCP_SECRETS="$(MCP_SECRETS)" ./secrets-store.sh set tasks
	      echo "wrote $$secret"
	    fi
	  fi
	elif [ ! -e "$$secret" ]; then
	  # Made before the file is opened, so a failure leaves no empty file behind for
	  # the next run to keep. URL-safe, so it goes into the JSON as it is.
	  token=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
	  # secrets-dir only warns on a directory you cannot write, since the gateway only
	  # reads it; this writes a file there, so it stops before a bare "Permission denied".
	  if [ ! -w "$(MCP_SECRETS)" ]; then
	    echo "tasks-up: cannot write $$secret; make $(MCP_SECRETS) writable as above, and run this again."
	    exit 1
	  fi
	  (umask 077; set -C
	   printf '{"token": "%s", "note": "written by make tasks-up"}\n' "$$token" > "$$secret")
	  echo "wrote $$secret"
	fi
	$(COMPOSE) --profile tasks up -d --build --wait --wait-timeout 120 tasks tasks-ui
	# Asked of compose rather than spelled here, so a port set in .env is the one shown.
	echo "The work list: http://$$($(COMPOSE) --profile tasks port tasks-ui 8091)/"
	echo "Registered yet? The UI's Tools tab: server tasks, port 8110, path /mcp, header"
	echo "Authorization, template 'Bearer {secret}'. Its tools are denied until rules allow them."

tasks-down: ## Stop the task registry and its page (keeps its store and its secret)
	# stop+rm rather than `down`, which would take the shared infra with it.
	$(COMPOSE) stop tasks-ui tasks
	$(COMPOSE) rm -f tasks-ui tasks

# A well-formed DUMMY, and both halves matter. Enumeration never calls GitHub, so no
# real credential is needed to read a server's tool surface — but the bearer is
# format-checked before that is discovered, and `Bearer not-a-real-token` is refused
# outright (NOTES.md, "Driving the server by hand"). Override to compare against what a
# real token returns: `make mcp-tools SERVER=github MCP_PROBE_TOKEN=$$tok`.
MCP_PROBE_TOKEN ?= ghp_000000000000000000000000000000000000
# The first catalogue server's transport, which is the image's own default rather than
# anything this repo chose. For a server that listens elsewhere, pass the port and path
# it is registered with: `make mcp-tools SERVER=x MCP_PORT=3000 MCP_PATH=/v1/mcp`.
MCP_PORT ?= 8082
MCP_PATH ?= /mcp
# Pinned by tag and multi-arch index digest, for mcp-servers.yml's reason (a credential
# within reach) and in proxies/egress/Dockerfile's form: the tag is kept for reading,
# the @sha256 digest is what Docker enforces. `mcp-tools` runs this container on mcp-net
# beside the catalogue's servers and any server run outside the catalogue as a compose
# project of its own, which hold credentials; `gateway-tools` runs it on sandbox-net,
# the agent's own position, facing the gateway; and MCP_PROBE_TOKEN can be overridden
# with a real token, which then sits in the container's arguments.
#
# To bump: move tag and digest together. Run
#   docker buildx imagetools inspect curlimages/curl:<tag>
# on the tag alone and take the top-level `Digest:` of an index listing at least amd64
# and arm64 (not one platform's manifest, so the pin resolves on any host architecture).
# That comparison is the check: Docker pulls a tag-plus-digest reference by digest and
# ignores the tag, so a digest that belongs to another release or platform still pulls.
# Keep tests/test_curl_image_pin.py passing, then run `make gateway-tools` against a
# running stack.
CURL_IMAGE ?= curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c

# Reads the reply on stdin, SSE or plain JSON. Exists mostly to make the failure modes
# legible: the server answers a bad bearer with a bare line of prose and no JSON at all,
# which `jq` reports as a parse error rather than as what happened.
# Takes the response by tool-gateway/discovery.py's rule, not the first payload.
define MCP_TOOLS_PY
import json, os, re, sys

# The JSON-RPC id in the mcp-tools recipe's -d body.
REQUEST_ID = 1

raw = sys.stdin.read()
# Not splitlines(), which also splits on characters JSON allows raw in a string, such as
# U+2028. A CRLF leaves an empty line, which is no payload.
payloads = [line[5:].removeprefix(" ") for line in re.split(r"[\r\n]", raw)
            if line.startswith("data:")] or [raw.strip()]

reply = None
message = None
first_json = None
first_non_json = None
for payload in payloads:
    if not payload.strip():
        continue
    try:
        parsed = json.loads(payload)
    except ValueError:
        if first_non_json is None:
            first_non_json = payload
        continue
    if first_json is None:
        first_json = payload
    if not isinstance(parsed, dict):
        continue
    ident = parsed.get("id")
    if "method" not in parsed and (
        ident is None or (not isinstance(ident, bool) and ident == REQUEST_ID)
    ):
        reply = payload
        message = parsed
        break

if os.environ.get("MCP_RAW"):
    if reply is not None:
        print(reply)
        sys.exit(0)
    if first_json is not None:
        print(first_json)
        sys.exit(0)
if message is None:
    shown = (
        first_non_json if first_non_json is not None
        else (first_json if first_json is not None else payloads[0])
    )
    sys.exit(f"mcp-tools: not an MCP reply — the server said: {shown.strip()[:200]!r}")
if "error" in message:
    sys.exit(f"mcp-tools: the server returned an error — {message['error']}")
result = message.get("result")
tools = result.get("tools") if isinstance(result, dict) else None
if not isinstance(tools, list) or not all(
    isinstance(tool, dict) and isinstance(tool.get("name"), str) for tool in tools
):
    sys.exit(f"mcp-tools: not an MCP reply — the server said: {reply[:200]!r}")
tools = sorted(tools, key=lambda t: t["name"])

for tool in tools:
    notes = tool.get("annotations", {})
    kind = "RO" if notes.get("readOnlyHint") else "RW"
    print(f"{kind}  {tool['name']:<32} {notes.get('title', '')}")
    # A REQUIRED enum is a dispatcher: one tool name standing for several operations,
    # so a rule keyed on the name alone decides all of them together. Shown at the
    # point of listing because it is invisible in a bare list of names.
    schema = tool.get("inputSchema", {})
    properties = schema.get("properties", {})
    for field in schema.get("required", []):
        choices = properties.get(field, {}).get("enum")
        if choices:
            print(f"      {field}: {', '.join(choices)}")

writes = sum(1 for t in tools if not t.get("annotations", {}).get("readOnlyHint"))
total = len(json.dumps(result))
icons = sum(len(json.dumps(t.get("icons", []))) for t in tools)
print(f"\n{len(tools)} tools, {writes} not read-only; "
      f"{total} bytes of which {round(100 * icons / total)}% is icons")
endef
export MCP_TOOLS_PY

mcp-tools: ## List one server's tools and read-only hints: make mcp-tools SERVER=github [RAW=1]
	@if [ -z "$(SERVER)" ]; then echo "usage: make mcp-tools SERVER=github   [RAW=1 for the raw JSON]"; exit 2; fi
	names=$$(docker ps --format '{{.Names}}')
	if ! grep -qx 'mcp-$(SERVER)' <<< "$$names"; then
	  echo "mcp-tools: mcp-$(SERVER) is not running — make mcp-up SERVER=$(SERVER)"
	  exit 2
	fi
	addr=$$(docker inspect --type container \
	  --format '{{with index .NetworkSettings.Networks "mcp-net"}}{{.IPAddress}}{{end}}' \
	  'mcp-$(SERVER)')
	if [ -z "$$addr" ]; then
	  echo "mcp-tools: mcp-$(SERVER) has no mcp-net address — make mcp-up SERVER=$(SERVER)" >&2
	  exit 2
	fi
	# A throwaway container ON mcp-net, because the network is internal with no
	# published ports: nothing on the host has a path in, which is the property
	# boundary-check.sh proves from the other side. It dials the inspected mcp-net
	# address of the container named mcp-$(SERVER), keeping the name as Host, because
	# the name alone can also answer from a same-named service of another project and
	# MCP_PROBE_TOKEN may be a real token. The gateway instead refuses a name with two
	# mcp-net answers (`_placed`, tool-gateway/discovery.py), so where the gateway would
	# refuse, this still lists the catalogue server's tools: it shows what the server
	# serves, not whether the gateway can reach it. The image pull happens before the
	# network is attached, so `internal:` does not block it, and the container takes a
	# dynamic address out of mcp-net's pool, which is why the real servers pin theirs.
	#
	# Three details are measured rather than guessed (NOTES.md): the Authorization
	# header is mandatory and format-checked, the server is stateless so `tools/list`
	# needs no `initialize` handshake and no session header, and the reply is SSE.
	# A sessionless probe on purpose: a server that issues sessions answers it with a
	# 400, where the gateway goes on to MCP revision 2026-07-28, and to a session if
	# the server does not speak that (tool-gateway/sessions.py).
	# --noproxy, so a proxy variable in the container cannot send the bearer to a proxy.
	docker run --rm --network mcp-net $(CURL_IMAGE) \
	  --noproxy '*' -sS -X POST 'http://mcp-$(SERVER):$(MCP_PORT)$(MCP_PATH)' \
	  --resolve "mcp-$(SERVER):$(MCP_PORT):$$addr" \
	  -H 'Authorization: Bearer $(MCP_PROBE_TOKEN)' \
	  -H 'Content-Type: application/json' \
	  -H 'Accept: application/json, text/event-stream' \
	  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
	  | MCP_RAW='$(RAW)' python3 -c "$$MCP_TOOLS_PY"

# The gateway's agent-facing leg, BY ADDRESS. The gateway is triple-homed, so its name
# resolves to whichever leg Docker's DNS returns and two of the three would be the wrong
# one — the same reason the gateway itself dials the control plane by address. Held equal
# to compose by tests/test_topology.py, so a re-pin cannot leave this probing nothing.
GATEWAY_ADDR ?= 172.30.0.11
GATEWAY_PORT ?= 8100

# Reads the gateway's reply. Plain JSON rather than SSE — that is the gateway's own
# choice and not the servers' — but both shapes are accepted here for the reason
# discovery.py accepts both: the day one changes, a probe that silently printed nothing
# would be worse than one that kept working.
define GATEWAY_TOOLS_PY
import json, os, sys

raw = sys.stdin.read()
payloads = [line[6:] for line in raw.splitlines() if line.startswith("data: ")]
body = payloads[0] if payloads else raw.strip()
if not body:
    sys.exit("gateway-tools: empty reply — is tool-gateway serving?")
try:
    message = json.loads(body)
except ValueError:
    sys.exit(f"gateway-tools: not an MCP reply — the gateway said: {body[:200]!r}")
if os.environ.get("MCP_RAW"):
    print(json.dumps(message, indent=2))
    sys.exit(0)
if "error" in message:
    sys.exit(f"gateway-tools: the gateway returned an error — {message['error']}")

def count(n, noun):
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"

# Split on the SEPARATOR being there at all, which is how the gateway itself tells its
# own tools from proxied ones: every proxied name carries `<server>__`, and a native one
# cannot, so a missing separator is the whole discriminator (tool-gateway/surface.py).
servers, native = {}, []
for tool in message["result"]["tools"]:
    server, sep, name = tool["name"].partition("__")
    if sep:
        servers.setdefault(server, []).append(name)
    else:
        native.append(tool["name"])

for server in sorted(servers):
    print(server)
    for name in sorted(servers[server]):
        print(f"  {name}")
if native:
    print("the gateway's own")
    for name in sorted(native):
        print(f"  {name}")

proxied = sum(len(names) for names in servers.values())
if not proxied:
    # The empty surface is a real steady state — a fresh install, or every rule denied —
    # so it gets a sentence of its own rather than the summary below with zeroes in it.
    # The probe cannot tell the two causes apart from `tools/list`, and says so instead
    # of picking one. Printed and exited ZERO, unlike every other exit in here: those
    # are failures to get an answer, and this IS the answer.
    print("\nno tools from any server. Either none is enabled, or nothing on one is "
          "ruled allow or ask — both are the same empty surface from the agent's side.")
    sys.exit(0)

print(f"\n{count(proxied, 'tool')} from {count(len(servers), 'server')} — each is "
      f"ruled allow or ask. A tool with no rule, a denied one, and a tool no server "
      f"exposes are all absent, and absent means the same thing for all three.")
endef
export GATEWAY_TOOLS_PY

gateway-tools: ## List what the gateway serves the AGENT: make gateway-tools [RAW=1]
	@names=$$(docker ps --format '{{.Names}}')
	if ! grep -qx 'tool-gateway' <<< "$$names"; then
	  echo "gateway-tools: tool-gateway is not running — make up"
	  exit 2
	fi
	# A throwaway container on SANDBOX-NET, which is the agent's own position and the
	# only one this listener is served on. Probing from anywhere else would either fail
	# (the point of the single-address bind) or need a published port, which would put
	# the agent's tool surface on the host.
	#
	# No Authorization header, unlike mcp-tools: the gateway authenticates nobody. Its
	# leg is reachable by the sandbox alone, and a credential the agent had to hold
	# would be a credential the agent holds.
	docker run --rm --network sandbox-net $(CURL_IMAGE) \
	  --noproxy '*' -sS -X POST 'http://$(GATEWAY_ADDR):$(GATEWAY_PORT)/mcp' \
	  -H 'Content-Type: application/json' \
	  -H 'Accept: application/json, text/event-stream' \
	  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
	  | MCP_RAW='$(RAW)' python3 -c "$$GATEWAY_TOOLS_PY"

destroy: ## Stop infra AND delete its volumes: egress audit, tool audit, tool response content, control-plane store (destructive); leaves the task registry and its store
	$(COMPOSE) down -v

# Retention window for `audit-prune`, in days. A variable, not a literal in the
# script, so operators tune it without editing the recipe: `make audit-prune
# AUDIT_RETENTION_DAYS=90`. Kept out of prose elsewhere on purpose — this is the
# one place the number lives (numbers in prose rot; AGENTS.md).
AUDIT_RETENTION_DAYS ?= 30

audit-prune: ## Trim audit rows and unspent call tokens older than AUDIT_RETENTION_DAYS (default 30) and reclaim disk, in short batches beside a live stack; leaves policy + approvals intact (operator-run)
	@# Retention for the audit table, and for the call tokens a pinned call's outcome
	@# never came back to spend (store._TOOL_CALL_TOKENS_DDL). This is NOT `make
	@# destroy`: that deletes the whole volume — policy rules, approvals and the
	@# ingest cursor with it — and is the fresh-start. This trims old DECISIONS to a
	@# window and hands the freed disk back, leaving everything standing (rules,
	@# pending/resolved approvals, the ingest offset) untouched. Deliberately manual:
	@# the audit trail is what this design exists to keep trustworthy, so thinning it
	@# is an operator's decision, never a timer's.
	@#
	@# Runs against the LIVE control plane over docker exec, using the image's own
	@# python3 and stdlib sqlite3, plus one file it ships only to be run
	@# (control-plane/audit_prune.py). It works in short batches, so a decision waits
	@# for one batch, never for the whole prune. exec starts in the image's WORKDIR,
	@# where the file and the two modules it imports, store and env_numbers, are.
	@#
	@# exec runs the CONTAINER's filesystem, not the image's, so the check is of the
	@# running container: a rebuilt image under an old container would pass an image
	@# check, then fail with python's "can't open file".
	@if ! docker exec control-plane test -f audit_prune.py; then
	  echo "control-plane is not running, or runs an image that predates audit_prune.py — make up starts or recreates it"
	  exit 1
	fi
	docker exec -e AUDIT_RETENTION_DAYS=$(AUDIT_RETENTION_DAYS) control-plane \
	  python3 audit_prune.py

# Where `make backup` writes: OUTSIDE this repo, beside MCP_SECRETS and the
# encrypted secrets store, and for the same reason. A backup is the crown-jewel state — every host the agent has ever asked
# for, and the operator's whole policy — and a sandbox launched with dockade as its
# workspace bind-mounts this tree read-write. A copy in the tree is one the agent
# can read whole and edit, and `restore` checks a file's shape, not its provenance,
# so an in-tree backup is a store the agent gets to write. Gitignoring `backups/`
# stays as the belt for anyone who points BACKUP_DIR back here by hand.
BACKUP_DIR ?= $(DOCKADE_CONFIG_HOME)/backups

# The image and volume `backup`/`restore` hand to `docker run`. Both are fixed in
# docker-compose.yml (the service's `image:` and the volume's `name:`) and restated
# here because `docker run` takes them as arguments rather than reading the file;
# tests/test_topology.py holds the two spellings together.
CONTROL_IMAGE := dockade-control-plane
CONTROL_VOLUME := dockade-control-state

# `docker run`, and neither of the two obvious alternatives:
#
#   - NOT `docker compose run`. It attaches the service's networks, and control-plane
#     PINS its address on both of them (see docker-compose.yml, and the reasoning in
#     "Pin every address on a network, or none"). A second container asking for an
#     address the running one holds fails at start with "Address already in use", and
#     `compose run` has no --network to override with. Measured, not predicted: this
#     is what the first cut of these targets did, and it failed the moment it met a
#     live stack.
#   - NOT `docker exec`. That needs a RUNNING container, and the moment you most want
#     a backup is the moment the stack is down (before a risky migration, after a bad
#     one).
#
# So the state is reached through the volume rather than through the service, and
# `--network none` follows honestly rather than as a workaround: this touches a file
# and needs a route nowhere — least of all the process holding the crown jewels open.
# `-i` is for `restore`, which feeds the backup on stdin; `backup` reads none.
CONTROL_TOOL = docker run --rm -i --network none \
  -v $(CONTROL_VOLUME):/var/lib/control-plane \
  --entrypoint python3 $(CONTROL_IMAGE)
# The restore tools' exit status for a store replaced with a sidecar of the old one
# left behind: `restore` and `restore-tasks` start nothing on it. store_backup.SIDECAR_LEFT
# and backup.SIDECAR_LEFT.
RESTORE_SIDECAR_LEFT := 3

# Prerequisite of both targets. Without it a missing image sends `docker run` to a
# registry for a name that was never pushed, and a missing volume is worse: docker
# CREATES an empty one, so `restore` would quietly populate a volume compose has
# never adopted and the store would look empty after a restore that reported success.
control-tool-preflight:
	@if ! docker image inspect $(CONTROL_IMAGE) >/dev/null 2>&1; then
	  echo "no $(CONTROL_IMAGE) image — build it first (make up, or make rebuild)"
	  exit 1
	fi
	@if ! docker volume inspect $(CONTROL_VOLUME) >/dev/null 2>&1; then
	  echo "no $(CONTROL_VOLUME) volume — there is no store yet (make up)"
	  exit 1
	fi
	@# Before anything is stopped: an image built before store_backup.py would have
	# `restore` stop the stack for python's "can't open file".
	if ! docker run --rm --network none --entrypoint test $(CONTROL_IMAGE) -f store_backup.py; then
	  echo "the $(CONTROL_IMAGE) image predates store_backup.py — make up rebuilds it"
	  exit 1
	fi

# The same for the task registry's store, for the reasons given above CONTROL_IMAGE,
# CONTROL_TOOL and control-tool-preflight; the registry pins its addresses too. As the
# invoking user, as compose runs the service: a reader of a WAL store needs write access
# to its -shm, and a restored store must be that user's, the directory being sticky.
TASKS_IMAGE := dockade-task-registry
TASKS_VOLUME := dockade-tasks-state
TASKS_TOOL = docker run --rm -i --network none \
  --user $(DOCKADE_UID):$(DOCKADE_GID) \
  -v $(TASKS_VOLUME):/var/lib/task-registry \
  --entrypoint python3 $(TASKS_IMAGE)
# The export needs only the snapshot, which it reads on stdin, so it is given no volume.
TASKS_EXPORT = docker run --rm -i --network none --entrypoint python3 $(TASKS_IMAGE)

tasks-tool-preflight:
	@if ! docker image inspect $(TASKS_IMAGE) >/dev/null 2>&1; then
	  echo "no $(TASKS_IMAGE) image — build it first (make tasks-up)"
	  exit 1
	fi
	@if ! docker volume inspect $(TASKS_VOLUME) >/dev/null 2>&1; then
	  echo "no $(TASKS_VOLUME) volume — the task registry has never run here (make tasks-up)"
	  exit 1
	fi
	@# Before anything is stopped: `make up` never rebuilds the profile's image.
	if ! docker run --rm --network none --entrypoint test $(TASKS_IMAGE) -f backup.py; then
	  echo "the $(TASKS_IMAGE) image predates backup.py — make tasks-up rebuilds it"
	  exit 1
	fi

backup: control-tool-preflight ## Snapshot the control-plane store (policy + approvals + audit), and the task registry's with a markdown export, into BACKUP_DIR (default ~/.config/dockade/backups)
	@# The crown-jewel state, which DESIGN.md says must be backed up independently of
	@# any container — this is that path. Non-destructive and safe to run against a
	@# LIVE stack: `VACUUM INTO` (store_backup.py) takes a read lock and writes a
	@# consistent, compacted copy, so nothing has to be stopped and no decision is
	@# denied while it runs.
	@mkdir -p "$(BACKUP_DIR)"
	@stamp=$$(date -u +%Y%m%dT%H%M%SZ)
	out="$(BACKUP_DIR)/dockade-control-$$stamp.db"
	# Written to `.partial` and renamed only after the check below, so an interrupted
	# transfer never leaves something that looks like a usable backup.
	if ! $(CONTROL_TOOL) store_backup.py snapshot > "$$out.partial"; then
	  rm -f "$$out.partial"
	  echo "backup: FAILED — the control plane's snapshot did not run"
	  exit 1
	fi
	if [ "$$(head -c 15 "$$out.partial" 2>/dev/null)" != "SQLite format 3" ]; then
	  echo "backup: FAILED — the stream is not a SQLite database. Left at $$out.partial"
	  exit 1
	fi
	mv "$$out.partial" "$$out"
	echo "backup: wrote $$out ($$(du -h "$$out" | cut -f1))"
	# The task registry's store, under the same stamp, when there is one
	# (task-registry/DESIGN.md, "Backups"). From here on the exit status is the
	# registry's: the control plane's backup above is already written.
	if ! docker volume inspect $(TASKS_VOLUME) >/dev/null 2>&1; then
	  echo "backup: no $(TASKS_VOLUME) volume, so no task registry store to back up"
	  exit 0
	fi
	if ! docker image inspect $(TASKS_IMAGE) >/dev/null 2>&1; then
	  echo "backup: FAILED — $(TASKS_VOLUME) holds the task registry's store, and there is no $(TASKS_IMAGE) image to read it with (make tasks-up builds it)"
	  exit 1
	fi
	tasks_out="$(BACKUP_DIR)/dockade-tasks-$$stamp"
	if ! $(TASKS_TOOL) backup.py snapshot > "$$tasks_out.db.partial"; then
	  rm -f "$$tasks_out.db.partial"
	  # `make up` never rebuilds the profile's image, so the likely cause is named.
	  echo "backup: FAILED — the task registry's snapshot did not run; an image built before this Makefile has no backup.py (make tasks-up rebuilds it)"
	  exit 1
	fi
	# Empty, with no failure: the volume holds no store yet, which backup.py has said.
	if [ ! -s "$$tasks_out.db.partial" ]; then rm -f "$$tasks_out.db.partial"; exit 0; fi
	if [ "$$(head -c 15 "$$tasks_out.db.partial" 2>/dev/null)" != "SQLite format 3" ]; then
	  echo "backup: FAILED — the task registry's stream is not a SQLite database. Left at $$tasks_out.db.partial"
	  exit 1
	fi
	mv "$$tasks_out.db.partial" "$$tasks_out.db"
	echo "backup: wrote $$tasks_out.db ($$(du -h "$$tasks_out.db" | cut -f1))"
	# Rendered from that file rather than the live store, so the two say the same.
	if ! $(TASKS_EXPORT) export.py < "$$tasks_out.db" > "$$tasks_out.md.partial"; then
	  rm -f "$$tasks_out.md.partial"
	  echo "backup: FAILED — the task registry's export failed, and $$tasks_out.db is whole"
	  exit 1
	fi
	mv "$$tasks_out.md.partial" "$$tasks_out.md"
	echo "backup: wrote $$tasks_out.md"

restore: control-tool-preflight secrets-dir git-secrets-dir ## Replace the control-plane store from a backup: make restore FILE=<BACKUP_DIR>/… (destructive)
	@# The other half of `backup`, and the destructive one: it discards the CURRENT
	@# rules, approvals and audit history. Deliberately manual, deliberately loud,
	@# and it validates the incoming file in two passes — a cheap one before the
	@# stack is touched at all, then the full one in store_backup.py before the replace,
	@# which is the last moment a half-checked file can still be refused.
	@if [ -z "$(FILE)" ]; then
	  echo "usage: make restore FILE=$(BACKUP_DIR)/dockade-control-<stamp>.db"
	  exit 2
	fi
	@if [ ! -f "$(FILE)" ]; then echo "restore: no such file: $(FILE)"; exit 2; fi
	@# The task registry's backups are named for it, and refused here before the stack
	# is stopped rather than by store_backup.py's table check inside the window.
	case "$$(basename "$(FILE)")" in dockade-tasks-*)
	  echo "restore: $(FILE) is a task registry backup — make restore-tasks FILE=… restores it"
	  exit 2;;
	esac
	@# The cheap half of the validation, hoisted to BEFORE the stack is touched. The
	# full check (integrity, the four tables, the schema version) needs the container
	# and therefore the maintenance window, but the mistake people actually make is
	# naming the wrong FILE — and that one is decidable from the first 15 bytes, at no
	# downtime and before the operator is even asked to confirm.
	@if [ "$$(head -c 15 "$(FILE)" 2>/dev/null)" != "SQLite format 3" ]; then
	  echo "restore: $(FILE) is not a SQLite database — nothing was touched"
	  exit 2
	fi
	@if [ -z "$(FORCE)" ]; then
	  printf 'Replace the control-plane store (policy rules, approvals, audit history) with %s? [y/N] ' "$(FILE)"
	  read -r reply
	  case "$$reply" in y|Y|yes) ;; *) echo "restore: aborted"; exit 1;; esac
	fi
	@# The proxy goes down FIRST and comes back last. It fails closed when the
	@# control plane is unreachable, so leaving it up would spend the restore
	@# window denying and auditing real agent requests — filling the very log
	@# being restored with records of the restore. A maintenance window where the
	@# sandbox sees a refused connection is the honest shape of this.
	$(COMPOSE) stop egress-proxy control-plane-ui control-plane
	@# The stack comes back WHATEVER happens next, which is why this is a trap and
	# not a line at the end. store_backup.py refuses a file that fails validation —
	# that is it working — and the first cut let the refusal abort the recipe, so the
	# SAFE path was the one that left the governance plane and the proxy down until
	# someone noticed. A restore that declines to run must cost nothing but the
	# window. Observed, not theorised: `make restore FILE=README.md`. The one
	# exception is a store replaced with a sidecar of the old one left beside it,
	# which the control plane would apply over the restored store if started.
	trap '$(COMPOSE) up -d --wait --wait-timeout 120' EXIT
	status=0
	$(CONTROL_TOOL) store_backup.py restore < "$(FILE)" || status=$$?
	if [ "$$status" -eq $(RESTORE_SIDECAR_LEFT) ]; then
	  trap - EXIT
	  echo "restore: the control plane and the proxy stay stopped while that file is there; remove it, then make up"
	fi
	exit "$$status"

restore-tasks: tasks-tool-preflight ## Replace the task registry's store from a backup: make restore-tasks FILE=<BACKUP_DIR>/dockade-tasks-… (destructive)
	@# `restore` for the registry's store, a target of its own (task-registry/DESIGN.md,
	@# "Backups"). It discards every task, note and history row written since the
	@# backup. The same two passes as `restore`.
	@if [ -z "$(FILE)" ]; then
	  echo "usage: make restore-tasks FILE=$(BACKUP_DIR)/dockade-tasks-<stamp>.db"
	  exit 2
	fi
	@if [ ! -f "$(FILE)" ]; then echo "restore-tasks: no such file: $(FILE)"; exit 2; fi
	@case "$$(basename "$(FILE)")" in dockade-control-*)
	  echo "restore-tasks: $(FILE) is a control-plane backup — make restore FILE=… restores it"
	  exit 2;;
	esac
	@if [ "$$(head -c 15 "$(FILE)" 2>/dev/null)" != "SQLite format 3" ]; then
	  echo "restore-tasks: $(FILE) is not a SQLite database — nothing was touched"
	  exit 2
	fi
	@if [ -z "$(FORCE)" ]; then
	  printf 'Replace the task registry store (every task, note and their history) with %s? [y/N] ' "$(FILE)"
	  read -r reply
	  case "$$reply" in y|Y|yes) ;; *) echo "restore-tasks: aborted"; exit 1;; esac
	fi
	@# Stopped first, since the store and its sidecars are replaced under it, and
	# started again, whatever happens next but a sidecar left behind (as `restore`),
	# only if it was running: a restore the checks refuse must cost nothing but the
	# window (`restore` says how that was learned). A registry that was stopped stays
	# stopped. Its page is started with it, as `tasks-up` does, since compose may stop
	# a dependent with the service it needs.
	running=$$($(COMPOSE) --profile tasks ps -q --status running tasks)
	$(COMPOSE) --profile tasks stop tasks
	if [ -n "$$running" ]; then
	  trap '$(COMPOSE) --profile tasks up -d --wait --wait-timeout 120 tasks tasks-ui' EXIT
	else
	  echo "restore-tasks: the registry was not running, and stays stopped (make tasks-up)"
	fi
	status=0
	$(TASKS_TOOL) backup.py restore < "$(FILE)" || status=$$?
	if [ "$$status" -eq $(RESTORE_SIDECAR_LEFT) ]; then
	  trap - EXIT
	  echo "restore-tasks: the registry stays stopped while that file is there; remove it, then make tasks-up"
	fi
	exit "$$status"

rebuild: secrets-dir git-secrets-dir ## Rebuild every default image from scratch — proxy, control plane, UI, gateway, git service, task registry, every sandbox tier — then recreate the infra
	# Deliberately does NOT `down` first. A build touches no running container, so
	# taking the governance plane offline for the whole --no-cache build bought
	# nothing and cost real downtime; the only unavoidable interruption is the
	# container recreate at the end, which `up -d` does in seconds. It also avoids
	# a trap: `compose down` acts on the whole project and can stop profile-gated
	# services (the local LLM), which the following `up -d` would NOT restart,
	# because their profile is not active.
	#
	# Sandbox images are rebuilt but not relaunched — they are ephemeral
	# (`docker run --rm`) and per-workspace, so a running session keeps the image
	# it started with and the next launch of its tier picks up the new one. Nothing
	# to recreate.
	#
	# The task registry's and its page's images too (see verify-build for the profile).
	# The `up` below leaves them alone; `make tasks-up` recreates both on the new images.
	#
	# Default sandbox images only, DEFAULT_IMAGE_ENV cleared as in verify-build (see
	# its comment above): a JDK variant or derived tag is rebuilt by hand (README.md,
	# "Java in the sandbox", and the launcher's SANDBOX_IMAGE comment).
	$(COMPOSE) --profile tasks build --no-cache
	for launcher in $(LAUNCHERS); do $(DEFAULT_IMAGE_ENV) "./$$launcher" --build-only --no-cache; done
	$(COMPOSE) up -d --wait --wait-timeout 120

logs-ep: ## Follow the egress-proxy log — the live per-connection audit stream
	$(COMPOSE) logs -f egress-proxy

logs-cp: ## Follow the control-plane log (policy seed + decisions)
	$(COMPOSE) logs -f control-plane

logs-tg: ## Follow the tool-gateway log — decisions taken and how each call ENDED
	$(COMPOSE) logs -f tool-gateway

# How many outcome records `tool-outcomes` shows. A tail, not a window: this is the
# raw stream, and the queryable view of it is the control plane's audit (which is
# where it lands once ingested).
OUTCOMES ?= 20

tool-outcomes: ## Show the last $$OUTCOMES tool-call outcomes from the gateway's own stream
	# What the gateway recorded and the control plane drains — the record of how each
	# call ENDED, which the authority structurally cannot write: its claim row is
	# written before the call runs.
	#
	# Read from the GATEWAY's side of the volume, where it is writable and current.
	# The control plane's copy is read-only and lags by one drain interval, so a
	# disagreement between the two is a broken ingest rather than a missing record —
	# which is exactly the thing worth being able to tell apart.
	docker exec -e OUTCOMES=$(OUTCOMES) tool-gateway python3 -c "$$TOOL_OUTCOMES_PY"

# The sha256 `tool-content` looks for: the one an OUTCOME line in `make logs-tg`, a
# line of `tool-outcomes`' file, or an audit row carries.
SHA ?=

tool-content: ## Print the response body recorded under SHA=<sha256>, from the gateway's own file
	# What a tool call RETURNED, which the control plane never holds: it has the size
	# and the hash, and the body is in a file only the gateway mounts. Records sharing
	# a hash hold the same body; ts, server and tool tell the calls apart.
	#
	# Read inside the gateway, so it shares the gateway's memory limit: the script reads
	# one line at a time, never a whole file.
	docker exec -e SHA=$(SHA) tool-gateway python3 -c "$$TOOL_CONTENT_PY"

# ── sandbox lifecycle (run-*-sandbox.sh) ────────────────────────────────────

claude: ## Launch a tier-1 (Claude, governed egress) sandbox (WORKSPACE=/path, default $$PWD)
	./run-claude-sandbox.sh "$(WORKSPACE)"

opencode: ## Launch a tier-2 (opencode + local LLM, no egress) sandbox (WORKSPACE=/path)
	./run-opencode-sandbox.sh "$(WORKSPACE)"

agy: ## Launch a tier-1 (Antigravity agy, governed egress) sandbox (WORKSPACE=/path)
	./run-antigravity-sandbox.sh "$(WORKSPACE)"

boundary: ## Run boundary-check.sh in a running sandbox (SANDBOX=<container name>, default claude-sandbox; GIT_REPO=<owner/repo> a rule allows, to probe a fetch and a refused push through the git service)
	docker exec -it --user sandbox $(if $(GIT_REPO),-e BOUNDARY_GIT_REPO="$(GIT_REPO)") "$(SANDBOX)" /usr/local/bin/boundary-check.sh

check-boundary: up ## Stand the infra up and assert containment from inside a throwaway tier-1 sandbox (what CI runs)
	# The repo's only AUTOMATED evidence that the containment boundary holds.
	# `make check` structurally cannot reach it: shellcheck reads init-firewall.sh
	# as text and tests/test_topology.py reads the compose files as text, so
	# between them they assert what the boundary is DECLARED to be. Nothing there
	# arms a firewall or tries to leave a container. This does, as the agent.
	#
	# Deliberately NOT part of `make check`, which is a static gate that must stay
	# fast and runnable anywhere: this one needs a live docker daemon, builds an
	# image if it is missing, and takes minutes.
	#
	# Deliberately NON-DESTRUCTIVE, because an operator may well run it against
	# live infrastructure: `up` keeps the volumes, and nothing here calls
	# `destroy` — the audit store is the crown jewel, and no test target gets to
	# delete it. It does not leave running agent sessions untouched, though. `up`
	# builds, so infra whose image or config changed since the last `up` is
	# recreated under them. And the throwaway sandbox boots as any tier-1 launch
	# does: its boot writes the config volume every running Claude sandbox shares
	# (it reinstalls settings.json and the user CLAUDE.md from its own image, and
	# merges the operator's settings.json and appends their CLAUDE.md when
	# ~/.config/dockade/claude holds them; when ~/.config/dockade/claude/Dockerfile
	# exists it also builds and checks that overlay image instead, and may ask
	# on a changed context or require SANDBOX_OVERLAY_ALLOW off a terminal),
	# and its image need not match a running session's (a newer build, or a JDK
	# variant left unrebuilt), and a running session, or one started after, reads
	# those writes. That boot touches running sessions as launching one more session
	# would. The boot's writes are made in sandbox-common/entrypoint.sh and
	# claude-sandbox/tier-setup.sh.
	#
	# `boundary` is the sibling for the case where you already HAVE a sandbox
	# running (and is the only way to check tier 2, whose own probes need the local
	# model server up). This one owns the whole lifecycle instead, which is what
	# makes it usable from a runner with no TTY and nothing running.
	#
	# `up` as a prerequisite, then one line, because the launcher does the work:
	# --boundary-check runs the check as the container's command, so the container's
	# exit status IS the verdict and there is no container left to clean up, inspect
	# or name-manage. See the launch-mode comment in run-claude-sandbox.sh for why
	# that beats exec'ing into a long-running one.
	SANDBOX_NAME="$(BOUNDARY_SANDBOX)" ./run-claude-sandbox.sh "$(WORKSPACE)" --boundary-check

split-check: ## Assert the running proxy reaches /authorize and NOT the management API, the gateway's bridge or the git bridge
	# The API-surface split, checked where it actually applies. boundary-check.sh
	# cannot do this: it runs in the SANDBOX, which has no route to any of those listeners
	# and gets a relay-guard 403 long before reachability is in question. The claim
	# here is about the PROXY's own routes, so it has to run in the proxy.
	#
	# Both directions, because either alone is satisfiable by a broken deployment:
	# a proxy that reaches nothing passes the negative check while governance is
	# down, and a proxy that reaches everything passes the positive one.
	#
	# python3 rather than curl — it is mitmproxy's own interpreter, so this adds no
	# tooling to the choke-point image (same reasoning as that container's
	# healthcheck in docker-compose.yml).
	docker exec egress-proxy python3 -c "$$SPLIT_CHECK_PY"

# Kept as a variable so the Python above stays readable and quoting stays sane.
define SPLIT_CHECK_PY
import socket, sys
ok = True

def connect(host, port):
    """Four outcomes, not two, because they prove different things.

    reached   — connected.
    refused   — the packet ARRIVED and something answered with an RST. The subnet
                is routable and the port is shut by luck, which is not a boundary.
    dropped   — no path (timeout / EHOSTUNREACH / ENETUNREACH).
    unresolved— the name did not resolve, so NOTHING WAS TESTED. Distinguished
                because a negative probe that never left the host would otherwise
                report PASS: with the control plane stopped, Docker's embedded DNS
                stops answering for it, and 'the management API is not served
                here' became true for the wrong reason.
    """
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, port))
        return "reached", "connected"
    except socket.gaierror as e:
        return "unresolved", f"name does not resolve ({e})"
    except ConnectionRefusedError:
        return "refused", "REFUSED - host is reachable, nothing listening"
    except (socket.timeout, TimeoutError):
        return "dropped", "no answer (packets dropped)"
    except OSError as e:
        return "dropped", f"{type(e).__name__}: {e}"
    finally:
        s.close()

def check(host, port, expect, label):
    """One expected outcome per probe, named. This replaced a pair of booleans
    (`want` plus a `routable_is_failure` override) that between them encoded three
    real answers and one meaningless combination — accidental complexity from
    patching this twice. Naming the outcome is also STRICTER: the authorize-net
    management probe below asserts `refused` specifically, so it now proves the
    packet arrived and found no listener, where before it passed on any failure
    to connect at all."""
    global ok
    state, how = connect(host, port)
    if state == "unresolved":
        # Never the expected outcome, so always a failure. The wording splits
        # because the two cases need different words: a probe that should have
        # CONNECTED is a live outage, and that line must not be buried; one that
        # should have been refused or dropped is simply untested, and would have
        # been satisfied for the wrong reason.
        ok = False
        if expect == "reached":
            print(f"  FAIL {label}\n       {host}:{port} -> {how}"
                  f" - the proxy cannot ask, so egress is failing closed")
        else:
            print(f"  SKIP {label}\n       {host}:{port} -> {how}"
                  f" - nothing was tested, so this proves nothing")
        return
    good = state == expect
    ok = ok and good
    note = ""
    if not good and state == "refused":
        note = " - the packet ARRIVED; this subnet is routable and the port is " \
               "closed by luck, which is not a boundary"
    print(f"  {'PASS' if good else 'FAIL'} {label}\n"
          f"       {host}:{port} -> {how} (expected: {expect}){note}")

# Best-effort, and it must stay that way. This line once raised gaierror and took
# the whole check down with a traceback, at the exact moment the check had
# something useful to say: the control plane was stopped, so its name no longer
# resolved (Docker's embedded DNS answers for running containers only). A
# diagnostic that aborts the diagnosis is worse than no diagnostic.
try:
    addrs = sorted({a[4][0] for a in socket.getaddrinfo("control-plane", None)})
    print(f"  control-plane resolves to {', '.join(addrs)} from inside the proxy")
except OSError as e:
    print(f"  control-plane does NOT resolve from inside the proxy ({e}) - it is "
          f"probably not running; `docker compose ps -a`")

# By NAME: what the proxy actually talks to. Resolves to the authorize-net
# address, because that is the only network the two containers share. The second
# probe expects REFUSED rather than merely "not connected", and that is the whole
# evidence for the bind split: the packet reaches the control plane and finds no
# listener on that address, because management binds 172.31.0.2 alone.
check("control-plane", 8091, "reached",
      "authorize listener - the proxy must be able to ask")
check("control-plane", 8090, "refused",
      "management API is not served on the authorize-net address")

# By LITERAL control-net address: the other half of the argument, and the half
# that is Docker's behaviour rather than ours (inter-bridge forwarding dropped,
# both nets internal). Both expect DROPPED - no path at all, as against the
# refusal above, which is what distinguishes "unroutable subnet" from "reachable
# host, no listener". Port 8091 first, and it is the POSITIVE CONTROL: the
# authorize listener binds the wildcard, so it IS listening on 172.31.0.2:8091.
# If that is unreachable the subnet is genuinely closed, which is what makes the
# 8090 result below mean something beyond one shut port.
check("172.31.0.2", 8091, "dropped",
      "control-net subnet is unroutable (probing a port that IS listening)")
check("172.31.0.2", 8090, "dropped",
      "management API unreachable at its own address - no self-approval path")

# The MCP gateway's bridge, probed the same two ways and for a sharper reason: a
# bypassed relay guard must not reach the CLAIM endpoint, which is the one place
# the control plane releases an approved tool call. Two enforcers sharing a route
# is the lateral edge the second bridge exists to prevent, so this is where that
# claim is measured rather than asserted.
check("control-plane", 8092, "refused",
      "tool bridge is not served on the authorize-net address")
check("172.27.0.2", 8091, "dropped",
      "tool-authorize-net subnet is unroutable (probing a port that IS listening)")
check("172.27.0.2", 8092, "dropped",
      "tool bridge unreachable at its own address - the proxy cannot spend an "
      "approved ask")
# The git service's bridge, probed the same two ways: a bypassed relay guard must
# not reach /git/authorize or /git/push, which raise repo and push cards and can pin
# workers under the shared hold caps.
check("control-plane", 8093, "refused",
      "git bridge is not served on the authorize-net address")
check("172.23.0.2", 8091, "dropped",
      "git-authorize-net subnet is unroutable (probing a port that IS listening)")
check("172.23.0.2", 8093, "dropped",
      "git bridge unreachable at its own address - the proxy cannot ask repo policy")
sys.exit(0 if ok else 1)
endef
export SPLIT_CHECK_PY

# Body of `tool-outcomes` (see the target above). Reads the gateway's own JSONL
# stream and prints it one line per record, newest last.
#
# Deliberately incurious, like the control plane's ingest: a line that does not parse
# is COUNTED and skipped, never guessed at. A half-written tail is normal here — this
# reads a file another process is appending to — so silently dropping one is right,
# and saying how many were dropped is what keeps "unparseable" from looking like
# "nothing happened".
define TOOL_OUTCOMES_PY
import json, os, time

path = os.environ.get("GATEWAY_AUDIT_LOG", "/var/log/tool-gateway/audit.jsonl")
show = int(os.environ.get("OUTCOMES", "20"))
try:
    with open(path) as f:
        lines = f.read().splitlines()
except OSError as e:
    raise SystemExit(f"tool-outcomes: cannot read {path} ({e})")

rows, bad = [], 0
for line in lines[-show * 2:]:
    if not line.strip():
        continue
    try:
        rows.append(json.loads(line))
    except ValueError:
        bad += 1

if not rows:
    print(f"tool-outcomes: no outcomes recorded yet in {path}")
    raise SystemExit(0)

for r in rows[-show:]:
    when = time.strftime("%H:%M:%S", time.localtime(r.get("ts", 0)))
    # The agent's resume token on a held call; a line from a gateway older than
    # resume tokens names the approval id instead.
    if r.get("resume_token"):
        who = f"token={r['resume_token']}"
    elif r.get("approval_id"):
        who = f"approval={r['approval_id']}"
    else:
        who = "-"
    line = (f"{when}  {r.get('status','?'):<16} "
            f"{r.get('server','?')}__{r.get('tool','?')}  {who}")
    if r.get("reason"):
        line += f"\n{' ' * 10}:: {r['reason']}"
    print(line)
print(f"-- {len(rows[-show:])} of {len(rows)} recent record(s)"
      + (f", {bad} unparseable line(s) skipped" if bad else ""))
endef
export TOOL_OUTCOMES_PY

# Body of `tool-content` (see the target above). Every record whose sha256 is SHA, from
# the oldest rotated file to the active one, one JSON line each on stdout; the count on
# stderr, so nothing on stdout means nothing found. A line is re-dumped rather than
# echoed, so what reaches the terminal is ASCII with every control character escaped
# (`json.dumps` escapes DEL and everything past it), whatever the file holds. A
# matching line that does not parse (a record torn by a stop mid-write) is counted and
# skipped. Only `.N` siblings are rotations; any other file beside it is not read.
define TOOL_CONTENT_PY
import glob, json, os, re, sys

path = os.environ.get("GATEWAY_CONTENT_LOG", "/var/log/tool-content/responses.jsonl")
sha = os.environ.get("SHA", "").strip().lower()
if not re.fullmatch("[0-9a-f]{64}", sha):
    raise SystemExit("tool-content: give SHA=<sha256>, the 64 hex characters an "
                     "outcome carries")

rotated = []
for name in glob.glob(glob.escape(path) + ".*"):
    suffix = name[len(path) + 1:]
    if suffix.isdigit():
        rotated.append((int(suffix), name))
files = [name for _, name in sorted(rotated, reverse=True)] + [path]

found, bad, needle = 0, 0, sha.encode()
for name in files:
    try:
        f = open(name, "rb")
    except FileNotFoundError:
        continue
    except OSError as e:
        raise SystemExit(f"tool-content: cannot read {name} ({e})")
    with f:
        for line in f:
            if needle not in line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                bad += 1
                continue
            if not isinstance(r, dict) or r.get("sha256") != sha:
                continue
            print(json.dumps(r))
            found += 1
print(f"-- {found} record(s) under {sha} in {path} and its rotations"
      + (f", {bad} unparseable line(s) carrying it skipped" if bad else ""),
      file=sys.stderr)
endef
export TOOL_CONTENT_PY
