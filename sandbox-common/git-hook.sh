#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -uo pipefail

# Every git hook in a tier-1 sandbox: /etc/gitconfig's core.hooksPath names a directory
# holding a copy of this file under each hook name. It runs the repo's own hook of that
# name, which core.hooksPath would otherwise replace, and as pre-commit then scans what
# is staged for secrets with gitleaks.
#
# Mistake-prevention, not a control: `--no-verify` skips it, and a scan that cannot run
# says so and lets the commit through. DESIGN.md, "Secret scan on commit".

hook="${0##*/}"

# `git init` fires reference-transaction before there is a repo to resolve, and a
# failure here would fail the init.
common="$(git rev-parse --git-common-dir 2>/dev/null)" || exit 0
own="$common/hooks/$hook"

if [[ "$hook" != pre-commit ]]; then
    [[ -f "$own" && -x "$own" ]] || exit 0
    exec "$own" "$@"
fi

# First, so that what the repo's own pre-commit stages is scanned too.
if [[ -f "$own" && -x "$own" ]]; then
    "$own" "$@" || exit
fi

not_run() {
    echo "dockade: the secret scan did not run ($1); this commit is not scanned." >&2
    exit 0
}

command -v gitleaks >/dev/null || not_run "gitleaks is not installed"
top="$(git rev-parse --show-toplevel)"
git_dir="$(git rev-parse --absolute-git-dir)"

# Not under TMPDIR: gitleaks diffs the `.` of its source directory, so a TMPDIR inside
# the work tree would narrow the diff to that directory and find nothing.
tmp="$(mktemp -d /tmp/dockade-secret-scan.XXXXXX)" || not_run "no temporary directory"
trap 'rm -rf "$tmp"' EXIT

# gitleaks takes its allowlists from its source directory. This one holds only what HEAD
# has, so a staged or untracked allowlist cannot allow the commit's own finding. The
# exception is a file HEAD's .gitleaks.toml names in `[extend] path`: gitleaks reads
# that from the work tree.
source="$tmp/head"
mkdir "$source"
hint=""
for name in .gitleaks.toml .gitleaksignore; do
    if ! git cat-file blob "HEAD:$name" > "$source/$name" 2>/dev/null; then
        rm "$source/$name"
    elif [[ "$name" == .gitleaks.toml ]]; then
        hint="; is HEAD's .gitleaks.toml valid?"
    fi
done

(
    # Absolute, since gitleaks runs git from $source: the staged diff is still this
    # repo's. A plain commit gives its hook a relative GIT_INDEX_FILE.
    export GIT_DIR="$git_dir" GIT_WORK_TREE="$top"
    if [[ -n "${GIT_INDEX_FILE:-}" && "$GIT_INDEX_FILE" != /* ]]; then
        export GIT_INDEX_FILE="$top/$GIT_INDEX_FILE"
    fi
    # Both outrank the source directory's .gitleaks.toml.
    unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
    # Added after the caller's own pairs. gitleaks parses a coloured diff as empty, and
    # a diff without its prefixes under the wrong path.
    n="${GIT_CONFIG_COUNT:-0}"
    export "GIT_CONFIG_KEY_$n=color.diff" "GIT_CONFIG_VALUE_$n=never"
    export "GIT_CONFIG_KEY_$((n + 1))=diff.noprefix" "GIT_CONFIG_VALUE_$((n + 1))=false"
    export GIT_CONFIG_COUNT="$((n + 2))"
    exec gitleaks git --staged --redact --ignore-gitleaks-allow --no-banner -l error \
        --exit-code 42 -f json -r "$tmp/report" -i "$source" "$source"
) >/dev/null 2>"$tmp/stderr"
status=$?

# File, rule and line only, in the shape .gitleaksignore takes. Never the report's
# Match or Line: this output reaches the model and the transcript.
findings="$(jq -r '.[] | "\(.File):\(.RuleID):\(.StartLine)" | gsub("[[:cntrl:]]"; "?") | "  " + .' \
    "$tmp/report" 2>/dev/null)"

if [[ "$status" -eq 42 || -n "$findings" ]]; then
    cat >&2 <<REFUSED
dockade: commit refused, the staged changes look like they hold a secret (file:rule:line):
${findings:-  (the report could not be read)}
Remove the secret from what is staged and commit again. For a false positive, put the
line above in .gitleaksignore and commit that file alone, by path, before the rest:
  git add .gitleaksignore && git commit -m "Allow a false positive" .gitleaksignore
A .gitleaks.toml works the same way, if it keeps [extend] useDefault = true.
REFUSED
    exit 1
fi

# gitleaks logs a failed `git diff` and still exits 0, so an exit of 0 is not enough.
# Its stderr is not repeated, since it can quote what it read.
[[ "$status" -eq 0 ]] || not_run "gitleaks exited $status$hint"
[[ ! -s "$tmp/stderr" ]] || not_run "gitleaks reported an error$hint"
[[ "$(tr -d '[:space:]' 2>/dev/null < "$tmp/report")" == "[]" ]] \
    || not_run "gitleaks wrote no report$hint"
