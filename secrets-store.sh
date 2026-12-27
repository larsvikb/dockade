#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Per-secret age store under $(DOCKADE_CONFIG_HOME)/secrets-store/ (0700),
# unlocked on demand to $XDG_RUNTIME_DIR/dockade/secrets (tmpfs, 0700).
# Optional non-secret <server>.expiry files sit beside the secrets in plaintext.
set -euo pipefail

CONFIG_HOME="${DOCKADE_CONFIG_HOME:-${XDG_CONFIG_HOME:-$HOME/.config}/dockade}"
STORE="$CONFIG_HOME/secrets-store"
PLAIN="$CONFIG_HOME/secrets"
EPOCH_FILE=".dockade-epoch"
EPOCH_LABEL="dockade.secrets-epoch"

require_age() {
    if ! command -v age >/dev/null 2>&1; then
        echo "ERROR: 'age' is not installed — install the age package." >&2
        exit 1
    fi
}

require_age_keygen() {
    if ! command -v age-keygen >/dev/null 2>&1; then
        echo "ERROR: 'age-keygen' is not installed — install the age package." >&2
        exit 1
    fi
}

# Matches control-plane/policy.py _SERVER_RE: 1-63 lowercase alnum or '-',
# never starting or ending with '-'.
valid_server_name() {
    local name="$1"
    (( ${#name} >= 1 && ${#name} <= 63 )) || return 1
    [[ "$name" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]]
}

is_tmpfs() {
    local dir="$1" fs
    [[ -d "$dir" ]] || return 1
    fs="$(stat -f -c %T "$dir" 2>/dev/null || true)"
    [[ "$fs" == "tmpfs" ]]
}

require_runtime_tmpfs() {
    if [[ -z "${XDG_RUNTIME_DIR:-}" ]]; then
        echo "ERROR: XDG_RUNTIME_DIR is unset — cannot unlock secrets without a tmpfs runtime directory." >&2
        echo "  Enable systemd in /etc/wsl.conf, or run from a session that sets a tmpfs XDG_RUNTIME_DIR." >&2
        exit 1
    fi
    if ! is_tmpfs "$XDG_RUNTIME_DIR"; then
        echo "ERROR: XDG_RUNTIME_DIR ($XDG_RUNTIME_DIR) is not a tmpfs — refusing to write plaintext secrets there." >&2
        echo "  Enable systemd in /etc/wsl.conf, or run from a session that sets a tmpfs XDG_RUNTIME_DIR." >&2
        exit 1
    fi
}

# Pre-check the age v1 header before invoking `age -d`: a planted passphrase
# (scrypt) stanza would make age 1.0.x prompt instead of failing closed.
check_x25519_header() {
    local file="$1" line first=1 has_x25519=0 ended=0
    while IFS= read -r line; do
        line="${line%$'\r'}"
        if (( first )); then
            first=0
            if [[ "$line" != "age-encryption.org/v1" ]]; then
                echo "ERROR: $file is not an age v1 file." >&2
                return 1
            fi
            continue
        fi
        if [[ "$line" == "--- "* || "$line" == "---" ]]; then
            ended=1
            break
        fi
        if [[ "$line" == "-> "* ]]; then
            if [[ "$line" != "-> X25519 "* ]]; then
                echo "ERROR: $file uses a non-X25519 stanza (${line#-> }); refusing to prompt." >&2
                return 1
            fi
            has_x25519=1
        fi
    done < "$file"
    if (( ! ended || ! has_x25519 )); then
        echo "ERROR: $file has an invalid or missing X25519 age header." >&2
        return 1
    fi
}

cmd_init() {
    local tmp keygen_out recipient f base
    if [[ -e "$STORE" || -L "$STORE" ]]; then
        echo "ERROR: secrets store already exists at $STORE." >&2
        exit 1
    fi
    require_age
    require_age_keygen
    umask 077
    mkdir -p "$CONFIG_HOME"
    tmp="$(mktemp -d "$CONFIG_HOME/.secrets-store.XXXXXX")"
    chmod 0700 "$tmp"
    _INIT_TMP="$tmp"
    trap 'rm -rf "${_INIT_TMP:-}"' EXIT

    # Never pass -o to age-keygen: the unencrypted identity stays in memory only.
    keygen_out="$(age-keygen 2>/dev/null)"
    recipient="$(printf '%s\n' "$keygen_out" | sed -n 's/^# public key: //p')"
    if [[ -z "$recipient" ]]; then
        echo "ERROR: age-keygen produced no public key." >&2
        exit 1
    fi
    printf '%s\n' "$recipient" > "$tmp/recipient"
    chmod 0600 "$tmp/recipient"

    printf '%s\n' "$keygen_out" | age -p -o "$tmp/identity.age"
    keygen_out=""
    if [[ ! -s "$tmp/identity.age" ]]; then
        echo "ERROR: failed to write passphrase-encrypted identity." >&2
        exit 1
    fi
    chmod 0600 "$tmp/identity.age"

    if [[ -d "$PLAIN" ]]; then
        for f in "$PLAIN"/*.json; do
            [[ -e "$f" ]] || continue
            base="$(basename "$f" .json)"
            if ! valid_server_name "$base"; then
                echo "ERROR: $f: '$base' is not a valid server name." >&2
                exit 1
            fi
            age -r "$recipient" -o "$tmp/${base}.json.age" < "$f"
            chmod 0600 "$tmp/${base}.json.age"
            echo "imported $base -> $STORE/${base}.json.age"
        done
        for f in "$PLAIN"/*.expiry; do
            [[ -e "$f" ]] || continue
            base="$(basename "$f" .expiry)"
            if ! valid_server_name "$base"; then
                echo "ERROR: $f: '$base' is not a valid server name." >&2
                exit 1
            fi
            cp "$f" "$tmp/${base}.expiry"
            chmod 0600 "$tmp/${base}.expiry"
            echo "imported $base expiry -> $STORE/${base}.expiry"
        done
    fi

    mv "$tmp" "$STORE"
    _INIT_TMP=""
    trap - EXIT
    echo "Initialized secrets store at $STORE. Delete plaintext files under $PLAIN once verified."
}

# Parse EXPIRES (ISO 8601 stamp, naive read in host local time, or epoch seconds)
# or IN (duration such as 55m, 1h, 1h30m, 90s, 2d). Outputs "<RFC3339 UTC>\t<left>"
# or exits non-zero with an error message on stderr.
parse_expiry() {
    python3 - "${EXPIRES:-}" "${IN:-}" <<'PY'
import datetime
import math
import re
import sys
import time

expires_raw, in_raw = sys.argv[1], sys.argv[2]
if expires_raw and in_raw:
    sys.exit("ERROR: give only one of EXPIRES or IN.")
if not expires_raw and not in_raw:
    sys.exit("ERROR: give EXPIRES or IN.")

now = time.time()
if in_raw:
    m = re.fullmatch(
        r"(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?",
        in_raw.strip().replace(" ", ""),
    )
    if not m or not any(m.groups()):
        sys.exit(f"ERROR: invalid IN duration {in_raw!r} (expected e.g. 55m, 1h, 1h30m, 90s, 2d).")
    days, hours, minutes, seconds = (int(g or 0) for g in m.groups())
    total = days * 86400 + hours * 3600 + minutes * 60 + seconds
    if total <= 0:
        sys.exit(f"ERROR: IN duration {in_raw!r} must be positive.")
    epoch = math.floor(now) + total
else:
    raw = expires_raw.strip()
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", raw):
        try:
            epoch = float(raw)
        except ValueError:
            sys.exit(f"ERROR: invalid EXPIRES epoch {raw!r}.")
        if not math.isfinite(epoch):
            sys.exit(f"ERROR: invalid EXPIRES epoch {raw!r}.")
    else:
        iso = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            dt = datetime.datetime.fromisoformat(iso)
        except ValueError as exc:
            sys.exit(f"ERROR: invalid EXPIRES timestamp {raw!r}: {exc}")
        if dt.tzinfo is None:
            # Calling astimezone() on a naive datetime uses the local zone's offset
            # for THAT date (honouring DST), rather than today's fixed offset.
            dt = dt.astimezone(datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)
        epoch = dt.timestamp()
        if not math.isfinite(epoch):
            sys.exit(f"ERROR: invalid EXPIRES timestamp {raw!r}.")

try:
    stamp = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
except (OverflowError, OSError, ValueError):
    sys.exit(f"ERROR: EXPIRES timestamp {expires_raw or in_raw!r} is out of range.")
if math.floor(epoch) <= math.floor(now):
    sys.exit(f"ERROR: expiry {stamp} is in the past.")
rem = max(0, int(epoch - now))
days, rem = divmod(rem, 86400)
hours, rem = divmod(rem, 3600)
minutes, secs = divmod(rem, 60)
parts = []
if days:
    parts.append(f"{days}d")
if hours:
    parts.append(f"{hours}h")
if minutes:
    parts.append(f"{minutes}m")
if secs and not parts:
    parts.append(f"{secs}s")
left = " ".join(parts) or "<1s"
print(f"{stamp}\t{left}")
PY
}

write_expiry_file() {
    local dir="$1" server="$2" stamp="$3" tmp
    umask 077
    tmp="$(mktemp "$dir/.${server}.expiry.XXXXXX")"
    if ! printf '{"expires_at":"%s"}\n' "$stamp" > "$tmp"; then
        rm -f "$tmp"
        exit 1
    fi
    chmod 0600 "$tmp"
    mv "$tmp" "$dir/${server}.expiry"
}

is_unlocked_tmpfs() {
    local dir="$1"
    [[ -n "$dir" && ! -L "$dir" ]] && is_tmpfs "$dir" && [[ -s "$dir/$EPOCH_FILE" ]]
}

cmd_expiry() {
    local server="${1:-}" parsed stamp left unlocked target_dir removed=0
    local n=0
    if ! valid_server_name "$server"; then
        echo "ERROR: '$server' is not a valid server name (lowercase letters, digits and '-', 1-63 chars)." >&2
        exit 1
    fi
    [[ -n "${EXPIRES:-}" ]] && (( n += 1 ))
    [[ -n "${IN:-}" ]] && (( n += 1 ))
    [[ -n "${CLEAR:-}" ]] && (( n += 1 ))
    if (( n == 0 )); then
        echo "ERROR: give one of EXPIRES, IN, or CLEAR=1." >&2
        exit 1
    fi
    if (( n > 1 )); then
        echo "ERROR: give only one of EXPIRES, IN, or CLEAR=1." >&2
        exit 1
    fi
    if [[ -n "${CLEAR:-}" ]]; then
        if [[ "$CLEAR" != "1" ]]; then
            echo "ERROR: CLEAR must be 1." >&2
            exit 1
        fi
        if [[ -d "$STORE" ]]; then
            if [[ -e "$STORE/${server}.expiry" || -L "$STORE/${server}.expiry" ]]; then
                rm -f "$STORE/${server}.expiry"
                echo "removed $STORE/${server}.expiry"
                removed=1
            fi
            unlocked="${MCP_SECRETS:-${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/dockade/secrets}}"
            if is_unlocked_tmpfs "$unlocked"; then
                if [[ -e "$unlocked/${server}.expiry" || -L "$unlocked/${server}.expiry" ]]; then
                    rm -f "$unlocked/${server}.expiry"
                    echo "removed $unlocked/${server}.expiry"
                    removed=1
                fi
            fi
            if [[ -e "$PLAIN/${server}.expiry" || -L "$PLAIN/${server}.expiry" ]]; then
                rm -f "$PLAIN/${server}.expiry"
                echo "removed $PLAIN/${server}.expiry"
                removed=1
            fi
        else
            target_dir="${MCP_SECRETS:-$PLAIN}"
            if [[ -e "$target_dir/${server}.expiry" || -L "$target_dir/${server}.expiry" ]]; then
                rm -f "$target_dir/${server}.expiry"
                echo "removed $target_dir/${server}.expiry"
                removed=1
            fi
        fi
        if (( ! removed )); then
            echo "no expiry record for '$server' to clear"
        fi
        return 0
    fi

    parsed="$(parse_expiry)"
    stamp="${parsed%%$'\t'*}"
    left="${parsed#*$'\t'}"
    if [[ -d "$STORE" ]]; then
        write_expiry_file "$STORE" "$server" "$stamp"
        unlocked="${MCP_SECRETS:-${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/dockade/secrets}}"
        if is_unlocked_tmpfs "$unlocked"; then
            write_expiry_file "$unlocked" "$server" "$stamp"
        fi
    else
        target_dir="${MCP_SECRETS:-$PLAIN}"
        if [[ ! -d "$target_dir" ]]; then
            echo "ERROR: secrets directory $target_dir does not exist — run 'make secrets-dir' first." >&2
            exit 1
        fi
        write_expiry_file "$target_dir" "$server" "$stamp"
    fi
    echo "recorded $server expiry: $stamp (in $left)"
}

cmd_set() {
    local server="${1:-}" payload recipient unlocked tmp_age="" tmp_plain=""
    local expiry_parsed="" expiry_stamp="" expiry_left=""
    if ! valid_server_name "$server"; then
        echo "ERROR: '$server' is not a valid server name (lowercase letters, digits and '-', 1-63 chars)." >&2
        exit 1
    fi
    if [[ ! -d "$STORE" || ! -r "$STORE/recipient" ]]; then
        echo "ERROR: no secrets store at $STORE — run 'make secrets-init' first." >&2
        exit 1
    fi
    if [[ -n "${EXPIRES:-}" || -n "${IN:-}" ]]; then
        expiry_parsed="$(parse_expiry)"
        expiry_stamp="${expiry_parsed%%$'\t'*}"
        expiry_left="${expiry_parsed#*$'\t'}"
    fi
    require_age
    payload="$(cat)"
    if ! python3 -c 'import json, sys; obj = json.loads(sys.stdin.read()); sys.exit(0 if isinstance(obj, dict) else 1)' <<< "$payload" 2>/dev/null; then
        echo "ERROR: secret for '$server' must be a JSON object." >&2
        exit 1
    fi
    recipient="$(tr -d '\r\n' < "$STORE/recipient")"
    if [[ -z "$recipient" ]]; then
        echo "ERROR: $STORE/recipient is empty." >&2
        exit 1
    fi

    umask 077
    _SET_TMP_AGE=""
    _SET_TMP_PLAIN=""
    trap 'rm -f "${_SET_TMP_AGE:-}" "${_SET_TMP_PLAIN:-}"' EXIT
    tmp_age="$(mktemp "$STORE/.${server}.json.age.XXXXXX")"
    _SET_TMP_AGE="$tmp_age"
    printf '%s\n' "$payload" | age -r "$recipient" -o "$tmp_age"
    chmod 0600 "$tmp_age"
    mv "$tmp_age" "$STORE/${server}.json.age"
    _SET_TMP_AGE=""

    unlocked="${MCP_SECRETS:-${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/dockade/secrets}}"
    if is_unlocked_tmpfs "$unlocked"; then
        tmp_plain="$(mktemp "$unlocked/.${server}.json.XXXXXX")"
        _SET_TMP_PLAIN="$tmp_plain"
        printf '%s\n' "$payload" > "$tmp_plain"
        chmod 0600 "$tmp_plain"
        mv "$tmp_plain" "$unlocked/${server}.json"
        _SET_TMP_PLAIN=""
    fi
    payload=""
    trap - EXIT
    if [[ -n "$expiry_stamp" ]]; then
        write_expiry_file "$STORE" "$server" "$expiry_stamp"
        if is_unlocked_tmpfs "$unlocked"; then
            write_expiry_file "$unlocked" "$server" "$expiry_stamp"
        fi
        echo "recorded $server expiry: $expiry_stamp (in $expiry_left)"
    fi
}

cmd_unlock() {
    local unlocked f identity epoch tmp_ep name tmp_out base
    local decrypt_failed=0 docker_failed=0 svc info status label
    local -a compose_cmd

    if [[ ! -d "$STORE" || ! -r "$STORE/identity.age" ]]; then
        echo "ERROR: no secrets store at $STORE — run 'make secrets-init' first." >&2
        exit 1
    fi
    require_age
    require_runtime_tmpfs

    for f in "$STORE"/*.json.age; do
        [[ -e "$f" ]] || continue
        check_x25519_header "$f"
    done

    if ! identity="$(age -d "$STORE/identity.age")" || [[ -z "$identity" ]]; then
        echo "ERROR: failed to decrypt $STORE/identity.age." >&2
        exit 1
    fi

    umask 077
    unlocked="$XDG_RUNTIME_DIR/dockade/secrets"
    if [[ -e "$unlocked" || -L "$unlocked" ]]; then
        if [[ -L "$unlocked" || ! -d "$unlocked" ]] || ! is_tmpfs "$unlocked"; then
            echo "ERROR: $unlocked is not a tmpfs directory." >&2
            exit 1
        fi
        chmod 0700 "$unlocked"
    else
        mkdir -p "$XDG_RUNTIME_DIR/dockade"
        chmod 0700 "$XDG_RUNTIME_DIR/dockade"
        mkdir -m 700 "$unlocked"
        if ! is_tmpfs "$unlocked"; then
            echo "ERROR: $unlocked is not on tmpfs." >&2
            exit 1
        fi
    fi

    epoch=""
    if [[ -s "$unlocked/$EPOCH_FILE" ]]; then
        epoch="$(tr -d '\r\n' < "$unlocked/$EPOCH_FILE")"
    fi
    if [[ -z "$epoch" ]]; then
        epoch="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
        tmp_ep="$(mktemp "$unlocked/.${EPOCH_FILE}.XXXXXX")"
        printf '%s\n' "$epoch" > "$tmp_ep"
        chmod 0600 "$tmp_ep"
        mv "$tmp_ep" "$unlocked/$EPOCH_FILE"
    fi

    for f in "$STORE"/*.json.age; do
        [[ -e "$f" ]] || continue
        name="$(basename "$f" .age)"
        tmp_out="$(mktemp "$unlocked/.${name}.XXXXXX")"
        if printf '%s\n' "$identity" | age -d -i - -o "$tmp_out" "$f"; then
            chmod 0600 "$tmp_out"
            mv "$tmp_out" "$unlocked/$name"
        else
            rm -f "$tmp_out" "$unlocked/$name"
            echo "ERROR: failed to decrypt $f — left $unlocked/$name absent." >&2
            decrypt_failed=1
        fi
    done
    identity=""

    for f in "$STORE"/*.expiry; do
        [[ -e "$f" ]] || continue
        name="$(basename "$f")"
        tmp_out="$(mktemp "$unlocked/.${name}.XXXXXX")"
        if cp "$f" "$tmp_out"; then
            chmod 0600 "$tmp_out"
            mv "$tmp_out" "$unlocked/$name"
        else
            rm -f "$tmp_out"
            echo "ERROR: failed to copy $f to $unlocked/$name." >&2
            decrypt_failed=1
        fi
    done

    for f in "$unlocked"/*.json; do
        [[ -e "$f" ]] || continue
        base="$(basename "$f")"
        if [[ ! -e "$STORE/${base}.age" ]]; then
            echo "WARNING: $f has no matching ${base}.age in $STORE (kept in tmpfs; use 'make secrets-set' to store it)." >&2
        fi
    done

    export MCP_SECRETS="$unlocked"
    export DOCKADE_SECRETS_EPOCH="$epoch"
    read -r -a compose_cmd <<< "${DOCKADE_COMPOSE:-docker compose -f docker-compose.yml -f mcp-servers.yml}"
    if ! docker info >/dev/null 2>&1; then
        echo "ERROR: secrets written to $unlocked, but Docker is unreachable — container check did not run." >&2
        docker_failed=1
    else
        # Re-unlock leaves running containers with the current epoch alone so
        # in-flight tool calls are not interrupted; stopped, missing-label, or
        # stale-epoch containers are recreated with the current bind mount.
        for svc in tool-gateway tasks; do
            info="$(docker inspect -f '{{.State.Status}}|{{index .Config.Labels "'"$EPOCH_LABEL"'"}}' "$svc" 2>/dev/null || true)"
            [[ -n "$info" ]] || continue
            status="${info%%|*}"
            label="${info#*|}"
            if [[ "$status" == "running" && "$label" == "$epoch" ]]; then
                continue
            fi
            if [[ "$svc" == "tool-gateway" ]]; then
                "${compose_cmd[@]}" up -d --no-deps --force-recreate tool-gateway || docker_failed=1
            else
                "${compose_cmd[@]}" --profile tasks up -d --no-deps --force-recreate tasks tasks-ui || docker_failed=1
            fi
        done
    fi

    if (( decrypt_failed || docker_failed )); then
        exit 1
    fi
}

cmd_check_unlocked() {
    local dir="${MCP_SECRETS:-}"
    if [[ -z "$dir" || -L "$dir" || ! -d "$dir" ]] || ! is_tmpfs "$dir" || [[ ! -s "$dir/$EPOCH_FILE" ]]; then
        echo "ERROR: secrets store ($STORE) is locked or $dir is not an unlocked tmpfs — run 'make secrets-unlock'." >&2
        exit 1
    fi
}

# As warn_mode in the Makefile's secrets-perm-check, which says why it is spelled so.
warn_mode() {
    local found
    if ! found="$(find -H "$1" -maxdepth 0 \( -perm -040 -o -perm -020 -o -perm -010 \
        -o -perm -004 -o -perm -002 -o -perm -001 \))"; then
        echo "WARNING: the mode of $1 was not checked — find failed on it."
    elif [[ -n "$found" ]]; then
        echo "WARNING: $1 is group/world-readable — chmod 600 (700 for the dir)."
    fi
}

cmd_perm_check() {
    local f base
    if [[ -d "$STORE" ]]; then
        for f in "$STORE" "$STORE/recipient" "$STORE/identity.age" "$STORE"/*.json.age; do
            [[ -e "$f" ]] || continue
            warn_mode "$f"
        done
        if [[ -d "$PLAIN" ]]; then
            for f in "$PLAIN"/*.json; do
                [[ -e "$f" ]] || continue
                echo "WARNING: plaintext secret $f sits beside $STORE — remove it once verified."
            done
        fi
        if [[ -n "${MCP_SECRETS:-}" && -d "$MCP_SECRETS" ]]; then
            for f in "$MCP_SECRETS"/*.json; do
                [[ -e "$f" ]] || continue
                base="$(basename "$f")"
                if [[ ! -e "$STORE/${base}.age" ]]; then
                    echo "WARNING: $f in unlocked secrets has no ${base}.age in $STORE."
                fi
            done
        fi
    fi
}

case "${1:-}" in
    init) shift; cmd_init "$@" ;;
    set) shift; cmd_set "$@" ;;
    expiry) shift; cmd_expiry "$@" ;;
    unlock) shift; cmd_unlock "$@" ;;
    check-unlocked) shift; cmd_check_unlocked "$@" ;;
    perm-check) shift; cmd_perm_check "$@" ;;
    *)
        echo "usage: secrets-store.sh {init|set <server>|expiry <server>|unlock|check-unlocked|perm-check}" >&2
        exit 2
        ;;
esac
