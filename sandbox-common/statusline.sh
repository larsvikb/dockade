#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The status line of the Claude and agy sandbox images, one script for both.
#
# Wired via each tier's baked user settings: claude-sandbox/user-settings.json
# (user scope — a managed-scope command status line is gated behind an approval
# dialog the yolo flow suppresses) and antigravity-sandbox/settings.json. The script
# itself stays root-owned and baked, at /etc/claude-code/statusline.sh and
# /etc/antigravity/statusline.sh, so the non-root agent can toggle the pointer but
# not tamper with the code it runs (see DESIGN.md "the paved road"). This is a
# cosmetic default, not an enforced boundary.
#
# The CLI invokes this with a JSON session blob on stdin. We surface:
#   - a sandbox indicator (this is a contained environment, always show it)
#   - the current directory (basename)
#   - the git branch, when inside a repo
#   - the session id's first eight characters. The id names the session's transcript
#     (NOTES.md, "Claude Code puts its session id in every Bash call's environment"),
#     and a task registry records a claim's holder as `claude-` and the whole id, so
#     this tells the operator which terminal wrote a transcript or holds a claim.
#     $DOCKADE_SESSION_ID, when set, wins over .session_id: agy-wrapper.sh exports it
#     per agy start, it is the id agy's claims are made under (`agy-` and the id), and
#     agy's own conversation id, which agy sends as .session_id after its first
#     turn and empty before it, is not (NOTES.md, "agy 1.5.17's status line, before
#     and after a turn"). Nothing sets it for Claude, whose payload id is its
#     registry id
#   - the last octet of the sandbox's `sandbox-net` IPv4 address beside the id
#     (`id c653c65a@.129`). The control plane's egress cards name a requester only
#     by its `sandbox-net` address (`from 172.30.0.129 (sandbox)`), so this maps a
#     card to its terminal by eye. The last octet is unique only because
#     `sandbox-net` is one /24 (`docker-compose.yml`, guarded in
#     `tests/test_topology.py`); if sandboxes ever span networks, show the whole
#     address here and in `sandbox-common/entrypoint.sh`'s initial terminal title.
#     `$DOCKADE_SANDBOX_ADDR` is set by no image and is only a test seam,
#     checked for set-ness so tests can pass empty for "no address"
#   - used context window (tokens + %)
#   - subscription rate-limit usage: Claude's rolling 5-hour and 7-day windows,
#     or agy's quota buckets, each with a ⟳ countdown to when it resets
#
# Context usage and the window's size arrive on stdin (.context_window.*), NOT
# from any API call. The sandbox has no direct egress by design (see DESIGN.md),
# so a network call here would be blocked and would need embedded credentials.
# The size is read rather than inferred from the model id, which does not carry
# it: claude-opus-5-5 has a 1M window and no [1m] suffix. A wrong-typed or
# out-of-range context field drops only its segment.
#
# The 5h/7d rate-limit percentages arrive on stdin too (.rate_limits.*), so they
# likewise need no network call: Claude Code fills them from its own inference
# API responses — the one endpoint the sandbox is already allowed to reach. They
# appear only for Pro/Max sessions and only after the first API response of the
# session, and either window can be absent, so we render each only when present.
# agy sends no .rate_limits; it sends a .quota object in their place (NOTES.md,
# "agy 1.5.17's status line, before and after a turn"), from about 2 s after it
# starts ("agy 1.5.21's quota, from startup"), whose four measured buckets show
# when .rate_limits is absent or not an object: `3p 5h`, `3p wk`, `gem 5h` and
# `gem wk` ("agy 1.6.7's quota buckets"). Untouched `3p` buckets
# (remaining_fraction == 1) are omitted. A wrong-typed or out-of-range
# rate-limit field drops only its segment (or, for resets_at, only the countdown).
set -euo pipefail

input="$(cat)"
# Input jq cannot parse renders as a non-object payload does. Empty input parses, as
# no value at all.
printf '%s' "$input" | jq empty 2>/dev/null || input=null

# Run a jq filter under `try ... catch empty` so a wrong-typed object step (or a
# non-object top-level payload) yields nothing instead of failing the script.
# `try` catches neither a parse error of the input, which the check above rules out,
# nor a compile error of the filter.
field() { printf '%s' "$input" | jq -r "try ($1) catch empty"; }

# Guard each alternative so a non-object .workspace or a non-string or empty
# current_dir falls through to .cwd, and a non-string or empty cwd to the placeholder
# directory.
cwd="$(field '(.workspace | objects | .current_dir | strings | select(. != "")) // (.cwd | strings) // ""')"
# Only the characters an agent id may hold (taskdb's pattern), so nothing else reaches
# the terminal.
session="${DOCKADE_SESSION_ID:-}"
[ -n "$session" ] || session="$(field '.session_id | strings')"
session="${session//[^0-9A-Za-z_-]/}"

# Only a whole dotted-quad IPv4 address counts, so an IPv6 first entry, fragment,
# or control character drops the suffix rather than misattributing an octet.
addr=""
if [ "${DOCKADE_SANDBOX_ADDR+set}" = set ]; then
    addr="$DOCKADE_SANDBOX_ADDR"
elif out="$(hostname -I 2>/dev/null)"; then
    read -r addr _ <<< "$out"
fi
[[ "$addr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || addr=""

dir="workspace"
[ -n "$cwd" ] && dir="$(basename -- "$cwd")"
# A directory name can carry escape sequences (a terminal title, the clipboard), and
# whoever made the directory chose it: no control character reaches the terminal.
dir="${dir//[[:cntrl:]]/}"

# Claude's rate-limit windows: percentage of each rolling limit consumed (0-100,
# may be a float) plus the epoch-seconds instant the window resets. Either may be
# absent (see header) — a missing, non-number, or out-of-range field yields "" so
# the segment (or, for resets_at, the countdown) is skipped. Each value is floored
# before bounding so fractions such as 1e-7 or 0.5 become 0 and values stay plain
# integers rather than exponent form (jq 1.7 prints 1e16 and up in exponent form):
# used_percentage in [0, 1e6], resets_at in (0, 1e11].
lim5h="$(field '.rate_limits.five_hour.used_percentage | numbers | floor | select(. >= 0 and . <= 1e6)')"
lim5h_reset="$(field '.rate_limits.five_hour.resets_at | numbers | floor | select(. > 0 and . <= 1e11)')"
lim7d="$(field '.rate_limits.seven_day.used_percentage | numbers | floor | select(. >= 0 and . <= 1e6)')"
lim7d_reset="$(field '.rate_limits.seven_day.resets_at | numbers | floor | select(. > 0 and . <= 1e11)')"

# agy's quota buckets, read only without a .rate_limits object so a Claude payload
# renders as it always has. Only the four measured keys, in this order, each under a
# label of the script's own, so no text agy chose reaches the terminal; untouched
# `3p-5h` and `3p-weekly` buckets (remaining_fraction == 1) are skipped. One
# tab-separated line per bucket: the label, the percent used, and the seconds to its
# reset or nothing.
# remaining_fraction must be a number in [0,1], or the bucket is skipped; the percent
# is rounded to six decimals before it is truncated, so 0.9 shows 10, not 9, and 79.5
# shows 79, as limseg truncates Claude's used_percentage. reset_in_seconds counts
# only above 0 and up to a year: a number jq would print in exponent form never
# reaches bash arithmetic. objects and numbers keep any other shape from failing jq.
# shellcheck disable=SC2016  # jq's variables, not the shell's
quota="$(field 'if (.rate_limits | type) != "object" then
    (.quota | objects) as $q
    | (["3p-5h", "3p 5h"], ["3p-weekly", "3p wk"],
       ["gemini-5h", "gem 5h"], ["gemini-weekly", "gem wk"])
    | . as [$key, $label]
    | $q[$key] | objects
    | (.remaining_fraction | numbers | select(. >= 0 and . <= 1)) as $left
    | select(($key != "3p-5h" and $key != "3p-weekly") or $left < 1)
    | [$label,
       ((100 * (1 - $left) * 1000000 | round) / 1000000 | floor),
       ((.reset_in_seconds | numbers | select(. > 0 and . <= 31536000) | floor) // "")]
    | @tsv
  else empty end')"

branch=""
if [ -n "$cwd" ] && git -C "$cwd" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    branch="$(git -C "$cwd" branch --show-current 2>/dev/null || true)"
fi

# Tokens in context (input + cache reads + cache writes) and the window's size.
# There is no current figure before the first API response (current_usage is
# null) or after /compact until the next one (Claude Code 2.1.283 sends a total
# of 0), so the segment is skipped in both, as it is for a current_usage that is
# not an object. agy before its first turn sends both figures as 0 and
# current_usage as null, so it is skipped there too; after one,
# total_input_tokens is agy's own context figure, the one its used_percentage is
# taken from. `numbers` keeps anything but a JSON number out of the arithmetic,
# `floor` runs before the bound so a fraction like 0.5 becomes 0 and drops the
# segment rather than reaching bash as a divisor of 0 (and floats never fail
# `$(( ))`), and the 1e15 cap keeps values in plain-integer form.
used="$(field '.context_window | select(.current_usage | type == "object") | .total_input_tokens | numbers | floor | select(. > 0 and . <= 1e15)')"
ctx_limit="$(field '.context_window.context_window_size | numbers | floor | select(. > 0 and . <= 1e15)')"

# ANSI colors — status lines render with color.
dim=$'\033[2m'; green=$'\033[32m'; yellow=$'\033[33m'; red=$'\033[31m'; cyan=$'\033[36m'; reset=$'\033[0m'

hum() { # 1000000 -> 1M, 142000 -> 142k, <1000 -> as-is
    if   [ "$1" -ge 1000000 ]; then printf '%dM' "$(( $1 / 1000000 ))"
    elif [ "$1" -ge 1000 ];    then printf '%dk' "$(( $1 / 1000 ))"
    else                            printf '%d'  "$1"; fi
}

pct_color() { # integer percent -> shared green/yellow/red threshold color
    if   [ "$1" -ge 80 ]; then printf '%s' "$red"
    elif [ "$1" -ge 50 ]; then printf '%s' "$yellow"
    else                       printf '%s' "$green"; fi
}

now="$(date +%s 2>/dev/null || echo 0)"

reset_fmt() { # epoch-seconds -> compact time-until ("2h7m"/"45m"); empty if past
    local at="${1//[^0-9]/}"
    [ -n "$at" ] && [ "$at" -gt "$now" ] || return 0
    local h=$(( (at - now) / 3600 )) m=$(( ((at - now) % 3600) / 60 ))
    if   [ "$h" -gt 0 ] && [ "$m" -gt 0 ]; then printf '%dh%dm' "$h" "$m"
    elif [ "$h" -gt 0 ];                   then printf '%dh' "$h"
    else                                        printf '%dm' "$m"; fi
}

# Render a "<label> <pct>% ⟳<reset>" segment for a rate-limit window or quota
# bucket, colored by usage. $1 = label, $2 = percent used (Claude's used_percentage,
# a float or int, or a quota bucket's integer; empty), $3 = the reset's epoch
# (Claude's resets_at, or now plus a bucket's reset_in_seconds; optional). No-op
# when the percentage is empty; the ⟳ part is dropped if the reset instant is
# missing or already past.
limseg() {
    [ -n "$2" ] || return 0
    local p="${2%%.*}"           # drop any fractional part for integer compare
    p="${p//[^0-9]/}"; [ -n "$p" ] || p=0
    printf ' %s·%s %s%s %s%%%s' "$dim" "$reset" "$(pct_color "$p")" "$1" "$p" "$reset"
    local r; r="$(reset_fmt "${3:-}")"
    [ -n "$r" ] && printf ' %s⟳%s%s' "$dim" "$r" "$reset"
    return 0   # never let a false trailing test abort the caller under set -e
}

line="${yellow}🔒 sandbox${reset} ${dim}·${reset} ${green}${dir}${reset}"
[ -n "$branch" ] && line="${line} ${dim}·${reset} ${cyan}⎇ ${branch}${reset}"
[ -n "$session" ] && line="${line} ${dim}· id ${session:0:8}${addr:+@.${addr##*.}}${reset}"

if [ -n "$used" ] && [ -n "$ctx_limit" ]; then
    pct=$(( used * 100 / ctx_limit ))
    line="${line} ${dim}·${reset} $(pct_color "$pct")ctx $(hum "$used")/$(hum "$ctx_limit") ${pct}%${reset}"
fi

line="${line}$(limseg 5h "$lim5h" "$lim5h_reset")$(limseg 7d "$lim7d" "$lim7d_reset")"

while IFS=$'\t' read -r label used_q secs; do
    at=""; [ -z "$secs" ] || at=$(( now + secs ))
    line="${line}$(limseg "$label" "$used_q" "$at")"
done <<< "$quota"

printf '%s' "$line"
