#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Sourced, never run: the one list of names that look like a credential, and the
# test against it. Pure bash, no jq and safe under set -u, so the host can source
# it as well as a sandbox. Its users: sandbox-common/operator-settings.sh, at boot,
# on the env names in the operator's settings; and sandbox-lib.sh, on the host, on
# the ENV and ARG names in the operator's image layer (registry task 427).
#
# A match WARNS and never refuses: a name is not a reliable enough sign to stop a
# launch (DESIGN.md, "Operator customization").

# The stems. A name matches when one of its words is, or ends in, a stem.
CREDENTIAL_NAME_STEMS=(TOKEN SECRET KEY PASSWORD PASSWD CREDENTIAL CREDENTIALS)

# credential_shaped_name <name>
# True when any word of <name>, split on "_" and "-", in any case, is or ends in a
# stem: GITHUB_TOKEN, db-password and OPENAI_APIKEY match. Words, not substrings, so
# Claude Code's own MAX_THINKING_TOKENS does not warn on every boot; the price is
# that plurals and compounds a stem starts (AWS_KEYS, SSL_KEYFILE) are missed, and a
# word that merely ends in one (HOTKEY) matches, as does a name about a credential
# rather than holding one: Claude Code's own CLAUDE_CODE_API_KEY_HELPER_TTL_MS warns,
# for its word KEY.
credential_shaped_name() {
    local rest="${1-}" word stem
    rest="${rest^^}"
    rest="${rest//-/_}_"
    while [[ -n "$rest" ]]; do
        word="${rest%%_*}"
        rest="${rest#*_}"
        for stem in "${CREDENTIAL_NAME_STEMS[@]}"; do
            [[ "$word" == *"$stem" ]] && return 0
        done
    done
    return 1
}
