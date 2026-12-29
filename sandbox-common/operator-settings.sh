#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sourced by each tier's setup hook, in its sandbox-user phase, right after it
# installs the tier's baked settings file. Shared, so every tier merges the
# operator's settings by one rule.
#
# The launcher mounts the operator's settings file for this tier, when there is
# one, read-only at /operator/<name> (sandbox-lib.sh, sc_operator_config). It is
# MERGED over the baked file: the operator may add and override, but a list the
# tier names, such as Claude's permission rules, only grows, so the baked entries
# stay (DESIGN.md, "Operator customization"). Steering, never containment: the
# agent can rewrite the result, as it could the baked file.
#
# Run as the sandbox user, so root never opens a file from the host: the reason
# claude-sandbox/tier-setup.sh renders the launch settings as the user.

# shellcheck source=sandbox-common/credential-names.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/credential-names.sh"

# The jq merge_operator_settings runs, one entry point per call. Input is the array of
# the operator file's documents, except for merged, which reads the baked and operator
# document arrays on stdin (avoiding argv limits on large settings files).
# shellcheck disable=SC2016  # jq's variables, not the shell's
_OPERATOR_SETTINGS_JQ='
# Control characters as "?", so a key cannot write to the terminal it is shown on.
def clean: gsub("[\u0000-\u001f\u007f-\u009f]"; "?");
def shown: map(tostring) | join(".") | clean;

# {ok, v}: whether $p is present below ., every step an object holding the key.
def node($p):
  reduce $p[] as $k ({ok: true, v: .};
    if .ok and (.v | type) == "object" and (.v | has($k))
    then {ok: true, v: .v[$k]} else {ok: false, v: null} end);

# path<TAB>name for each name in every env or environment object, at any depth.
def env_names:
  .[] as $doc
  | $doc | paths(type == "object") as $p
  | select(($p[-1] == "env" or $p[-1] == "environment"))
  | ($doc | getpath($p) | keys_unsorted[]) as $k
  | ($p + [$k] | shown) + "\t" + ($k | clean);

# Each top-level key the file sets that is on the spec credential_keys, in every
# document that is an object.
def credential_keys($spec):
  .[] | objects | keys_unsorted[] | select(IN(($spec.credential_keys // [])[]));

# The first reason to refuse the file, or nothing.
def refusal($spec):
  if length != 1 or (.[0] | type) != "object" then "it is not exactly one JSON object"
    else .[0] as $doc
    | [ ((($spec.lists // [])[] | {p: ., map: false}),
         (($spec.list_maps // [])[] | {p: ., map: true}))
        | . as $e
        | ( (range(1; $e.p | length) as $i | $e.p[:$i] as $q
             | $doc | node($q) | select(.ok and (.v | type) != "object")
             | "\($q | shown) is not an object"),
            ($doc | node($e.p) | select(.ok) | .v as $v
             | if ($e.map | not) then
                 select(($v | type) != "array") | "\($e.p | shown) is not an array"
               elif ($v | type) != "object" then "\($e.p | shown) is not an object"
               else $v | to_entries[] | select((.value | type) != "array")
                 | "\($e.p + [.key] | shown) is not an array"
               end) ) ]
    | first(.[]) // empty
    end;

# key<TAB>route for each dropped key the file sets.
def dropped($spec):
  .[0] | keys_unsorted[] as $k
  | select($spec.dropped // {} | has($k))
  | ($k | clean) + "\t" + $spec.dropped[$k];

# The top-level keys the merge keeps, comma-separated, or nothing.
def kept($spec):
  [.[0] | keys_unsorted[] as $k | select($spec.dropped // {} | has($k) | not) | $k | clean]
  | join(", ");

def is_list($spec; $p):
  ($spec.lists // [] | index([$p]) != null)
  or ($spec.list_maps // [] | index([$p[:-1]]) != null);

# The baked entries first, then each of the operator entries not there yet.
def grown($b; $o): reduce $o[] as $x ($b; if index([$x]) != null then . else . + [$x] end);

def merge($spec; $b; $o; $p):
  if is_list($spec; $p) then grown($b // []; $o)
  elif ($o | type) == "object" and (($b | type) == "object" or $b == null) then
    reduce ($o | keys_unsorted[]) as $k ($b // {}; .[$k] = merge($spec; .[$k]; $o[$k]; $p + [$k]))
  else $o end;

def merged($spec; $b; $o):
  merge($spec; $b; $o | with_entries(select(.key as $k | $spec.dropped // {} | has($k) | not)); []);
'

# merge_operator_settings <operator_file> <dest> <spec>
#
# <spec> is a JSON object, the tier's own, so nothing here names a tier:
#   "lists": paths (arrays of keys) whose arrays concatenate: the baked entries
#     first, then the operator's, each entry once.
#   "list_maps": paths of objects whose every value is such a list (Claude's
#     hooks, one list per event).
#   "dropped": top-level key -> the route to use instead. Such a key is left out,
#     with a warning naming the route.
#   "credential_keys": top-level keys whose value is a command that supplies a
#     credential. Such a key is merged, with a warning. Absent means none.
# Every other object merges key by key, and anything else the operator sets wins,
# an array outside the lists included.
#
# Absent: <dest> is left byte for byte as it is, and nothing is said. Merged: the
# result is written beside <dest> with its mode and renamed over it, so a sibling
# reading the shared volume reads a whole file, and one line names the operator's
# top-level keys that were kept.
#
# Refused with a warning, <dest> as it was and status 0, so under a hook's
# set -euo pipefail it costs the merge and never the boot: an operator file that is
# not a regular file, cannot be read, or is not exactly one plain JSON object; one
# that would replace a list, or the object holding one, with something else, which
# would drop the baked entries; a <dest> that is not exactly one JSON object, as a
# sibling's install caught half way leaves it; and a write that fails.
#
# Every env or environment object in a file that parses, refused or not, has its
# names checked against credential-names.sh, and its top-level keys against the
# spec's credential_keys, since the file is in the sandbox either way.
merge_operator_settings() {
    local src="$1" dest="$2" spec="$3" docs baked merged problem kept tmp path name key route
    [[ -e "$src" || -L "$src" ]] || return 0
    if [[ ! -f "$src" ]]; then
        echo "WARNING: $src is not a regular file — the operator's settings were not merged." >&2
        return 0
    fi
    if ! ( : < "$src" ) 2>/dev/null; then
        echo "WARNING: $src could not be read — the operator's settings were not merged." >&2
        return 0
    fi
    # Every document in the file, as one array, so two objects are told from one.
    if ! docs="$(jq -cs . -- "$src" 2>/dev/null)"; then
        echo "WARNING: $src is not plain JSON (no comments, no trailing commas) — the operator's settings were not merged." >&2
        return 0
    fi

    while IFS=$'\t' read -r path name; do
        credential_shaped_name "$name" || continue
        echo "WARNING: $src sets $path, a name that looks like a credential. Every session in this sandbox can read it, and a write-capable credential must never be in the sandbox." >&2
    done < <(jq -r "$_OPERATOR_SETTINGS_JQ"' env_names' <<<"$docs")
    # Quiet: rules that cannot be read are the refusal below's to report.
    while IFS= read -r key; do
        echo "WARNING: $src sets $key, a command that supplies a credential. This tier's vendor credential comes from the CLI's session login, never an injected API key, and a write-capable credential must never be in the sandbox." >&2
    done < <(jq -r --argjson spec "$spec" "$_OPERATOR_SETTINGS_JQ"' credential_keys($spec)' <<<"$docs" 2>/dev/null)

    problem="$(jq -r --argjson spec "$spec" "$_OPERATOR_SETTINGS_JQ"' refusal($spec)' <<<"$docs" 2>/dev/null)" \
        || problem="the merge rules could not be read"
    if [[ -n "$problem" ]]; then
        echo "WARNING: $src: $problem — the operator's settings were not merged." >&2
        return 0
    fi

    while IFS=$'\t' read -r key route; do
        echo "WARNING: $src sets $key, which is not merged: use $route." >&2
    done < <(jq -r --argjson spec "$spec" "$_OPERATOR_SETTINGS_JQ"' dropped($spec)' <<<"$docs")

    if ! baked="$(jq -cs . -- "$dest" 2>/dev/null)" \
            || ! jq -e 'length == 1 and (.[0] | type) == "object"' >/dev/null 2>&1 <<<"$baked"; then
        echo "WARNING: $dest is not one JSON object — the operator's settings were not merged." >&2
        return 0
    fi
    if ! merged="$(printf '%s\n%s\n' "$baked" "$docs" | jq -s --argjson spec "$spec" \
            "$_OPERATOR_SETTINGS_JQ"' merged($spec; .[0][0]; .[1][0])' 2>/dev/null)" \
            || ! kept="$(jq -r --argjson spec "$spec" "$_OPERATOR_SETTINGS_JQ"' kept($spec)' <<<"$docs" 2>/dev/null)"; then
        echo "WARNING: $src could not be merged into $dest — the operator's settings were not merged." >&2
        return 0
    fi

    tmp=""
    if ! { tmp="$(mktemp -- "$dest.XXXXXX")" && chmod --reference="$dest" -- "$tmp" \
            && printf '%s\n' "$merged" > "$tmp" && mv -f -- "$tmp" "$dest"; } 2>/dev/null; then
        rm -f -- ${tmp:+"$tmp"}
        echo "WARNING: $dest could not be written — the operator's settings were not merged." >&2
        return 0
    fi
    echo "  Operator settings -> merged: ${kept:-(no keys)}"
}
