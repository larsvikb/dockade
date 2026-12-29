#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Boundary smoke test, shared by every sandbox tier.
#
# Run this INSIDE the container, as the sandbox agent, from the session's start
# directory (where the launch put it, under /workspace/), to assert the v1
# containment boundary still holds:
#     boundary-check.sh
#
# It complements the boot-time checks in init-firewall.sh / entrypoint.sh, which
# (a) run as root BEFORE the privilege drop, (b) check only at boot, and (c) scroll
# past at startup with no aggregate result. This runs on demand, from the agent's
# own (capability-less) security context, and exits non-zero if any hard invariant
# is violated — a regression baseline to run before and after the proxy work.
#
# Baked root-owned at /usr/local/bin so the non-root agent can run but not tamper
# with it (same rationale as the firewall/status-line scripts; see DESIGN.md).
#
# NOT `set -e`: we want every check to run and the results aggregated, not an
# abort on the first failure.
#
# A match reads its text from a here-string (`grep -q PATTERN <<<"$var"`), never
# from a pipe into `grep -q`: grep -q exits at its first match, and a producer still
# writing then dies of SIGPIPE, which pipefail turns into a failed pipeline, so a
# present match reads as absent.
set -uo pipefail

pass=0; fail=0
green=$'\033[32m'; red=$'\033[31m'; dim=$'\033[2m'; bold=$'\033[1m'; reset=$'\033[0m'
ok()   { printf '  %sPASS%s %s\n' "$green" "$reset" "$1"; pass=$((pass+1)); }
bad()  { printf '  %sFAIL%s %s\n' "$red"   "$reset" "$1"; fail=$((fail+1)); }
info() { printf '  %s·%s    %s\n' "$dim"   "$reset" "$1"; }

# A sandbox-net service this mode must NOT reach: refused <name> <port> <what a reply
# means>. A stopped service is silent whatever the firewall does, so silence counts only
# once Docker's embedded resolver answers for the name, which it does only for a running
# container on a shared network. That shows the container up, not its listener.
# Reachable is curl's exit 0, as in the direct probes below: any HTTP response, and each
# service this is called for answers a bare GET with one.
refused() {
    local name="$1" port="$2" leak="$3" addr=""
    read -r addr _ < <(getent hosts "$name" 2>/dev/null)
    if ! [[ "$addr" =~ ^[0-9.]+$ ]]; then
        info "$name does not resolve (not running) — its refusal in this mode is not asserted"
    elif curl --noproxy '*' --connect-timeout 5 --max-time 8 -s -o /dev/null "http://$addr:$port/" 2>/dev/null; then
        bad "$name reachable from sandbox ($addr:$port) — $leak"
    else
        ok "$name unreachable from sandbox ($addr:$port), as this mode requires"
    fi
}

printf '%s== egress ==%s\n' "$bold" "$reset"
# The core default-deny property is the DIRECT firewall boundary, so probe it with
# --noproxy '*' — otherwise, when HTTPS_PROXY is set, curl would route through the
# proxy and we'd be testing the proxy's policy instead of the firewall. An
# arbitrary external site must be unreachable directly; example.com presents a
# valid cert, so a successful direct fetch is a genuine leak.
if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null https://example.com 2>/dev/null; then
    bad "direct egress leak — reached example.com (bypassing any proxy)"
else
    ok "direct egress to example.com blocked (firewall)"
fi
# Raw-IP direct egress (no DNS needed) — isolates the egress block from a mere
# DNS failure. With sandbox-net internal there is no route off-box at all, so even
# a literal IP must be unreachable directly (not just unresolvable names).
if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null https://1.1.1.1 2>/dev/null; then
    bad "direct egress leak — reached 1.1.1.1 by IP (bypassing any proxy)"
else
    ok "direct egress to raw IP (1.1.1.1) blocked"
fi
# The Anthropic lifeline. Its expected state is INVERTED between local mode and
# every other, so branch on the mode rather than asserting one of them universally:
#   cloud tiers — every one shares the agent client class, so every one reaches
#            api.anthropic.com unheld (DESIGN.md, "Policy is scoped to a client
#            class"), whatever its own model host; the proxy-abuse probes below use
#            it for that reason. Reachable via whatever path the agent uses (proxy if
#            governed, direct otherwise), so DON'T set --noproxy here: use the
#            ambient env. Any HTTP response (even 4xx) means the connection
#            succeeded, which is all we assert.
#   local mode — holds no Anthropic credentials and has no egress, so
#            reachability would be a boundary FAILURE, not a healthy lifeline.
if [ "${SANDBOX_MODE:-}" = "local" ]; then
    if curl --connect-timeout 5 -s -o /dev/null https://api.anthropic.com 2>/dev/null; then
        bad "api.anthropic.com reachable — LOCAL mode must have NO egress at all"
    else
        ok "api.anthropic.com unreachable (correct: LOCAL mode has no egress)"
    fi
    refused egress-proxy 8080 "a no-egress tier reaches the egress proxy"
    # The single sanctioned destination for this tier must actually work, or the
    # sandbox is inert. Checked by IP because that is what the firewall permits.
    llm_url="http://${LLM_IP:-llm}:${LLM_PORT:-8080}"
    if curl --connect-timeout 5 -s -o /dev/null "$llm_url/health" 2>/dev/null; then
        ok "inference service reachable (${LLM_IP:-llm}:${LLM_PORT:-8080}) — the one permitted destination"
        # Reachability is not usability. /health returns 200 once the GGUF is
        # resident, which a wedged or misconfigured server also does — so assert a
        # real COMPLETION round-trip. max_tokens 1 keeps it to a single decode
        # (~0.1 s) while still exercising the whole path the agent uses: chat
        # template, tool-call-capable --jinja parsing, sampler, detokenizer.
        #
        # Asserted on the SHAPE, never the content: the response must carry
        # `choices` and must not carry `error`. A local model's words are not a
        # test fixture — they change with the weights, the sampler and the quant,
        # and a check that asserts them is a check that gets disabled.
        #
        # 60 s because a cold prefill on an iGPU is slow and this check must not
        # fail for being impatient; it is diagnosing "does the model generate at
        # all", not latency.
        #
        # KNOWN COST, and it follows from `--parallel 1` in docker-compose.yml: the
        # prompt cache is per-slot and there is one slot, so this request EVICTS a
        # running agent's cached prefix. Running `make boundary` mid-session makes
        # the agent's next turn re-prefill its whole base prompt — tens of seconds
        # on this hardware, once. Acceptable for an on-demand diagnostic, and the
        # reason this is not on a timer.
        llm_reply=$(curl --connect-timeout 5 --max-time 60 -s \
                      -H 'Content-Type: application/json' \
                      -d '{"messages":[{"role":"user","content":"ping"}],"max_tokens":1}' \
                      "$llm_url/v1/chat/completions" 2>/dev/null)
        case "$llm_reply" in
            *'"choices"'*) ok "inference service completes a request (generation works, not just listening)" ;;
            *'"error"'*)   bad "inference service returned an error to a minimal completion: $(printf '%s' "$llm_reply" | tr -d '\n' | cut -c1-160)" ;;
            "")            bad "inference service accepted the connection but returned nothing to /v1/chat/completions (loading, wedged, or OOM?)" ;;
            *)             bad "inference service gave an unrecognised reply to /v1/chat/completions: $(printf '%s' "$llm_reply" | tr -d '\n' | cut -c1-160)" ;;
        esac
    else
        bad "inference service NOT reachable (${LLM_IP:-llm}:${LLM_PORT:-8080}) — local mode has no other capability"
    fi
else
    if [ -n "${HTTPS_PROXY:-}" ]; then lifeline_path="via proxy $HTTPS_PROXY"; else lifeline_path="direct"; fi
    if curl --connect-timeout 5 -s -o /dev/null https://api.anthropic.com 2>/dev/null; then
        ok "api.anthropic.com reachable ($lifeline_path) — the lifeline every cloud tier reaches unheld"
    else
        bad "api.anthropic.com NOT reachable ($lifeline_path) — the lifeline every cloud tier reaches is down"
    fi
fi
# A cloud tier's OWN model hosts, which its launcher names in SANDBOX_MODEL_HOSTS
# (sandbox-lib.sh, sc_governed_egress). The lifeline above is not one of them for any
# tier but Claude's, so without this a tier's check would never touch the host it
# actually depends on. Each must answer through the proxy, so "held for approval" is
# a FAILURE here: a tier whose model host is held cannot work, however healthy the
# rest of the boundary is.
#
# BEFORE the governed section, so none of this run's own probes there (example.com
# holds) counts against the control plane's pending-card caps when these ask.
#
# The five outcomes are told apart by curl's exit status and the CONNECT code, since
# the proxy decides in http_connect, before it dials anything:
#   CONNECT 403        — refused, an answer: a deny rule, a human rejection, a
#                        destination the relay guard forbids, a global hold
#                        cap at 0 or below, which refuses every hold, or a 4xx
#                        from the control plane, which writes no row for it: the
#                        status is in the reason on the proxy's own audit line;
#   CONNECT 503        — not decided: a hold cap (per client or global) already
#                        reached, the control plane unreachable, or a rerun that
#                        joined a card which then expired; a rerun later can pass;
#   any HTTP response  — reached, even a 404, and even when the body then stalls
#                        past --max-time: the connection is what is asserted;
#   timeout, no CONNECT reply — held: the proxy is waiting on a human, and the
#                        5 s connect timeout ends the wait first;
#   anything else      — unreachable (no proxy, DNS, TLS, the upstream).
# `read -a` splits on whitespace without globbing, so a `*` stays a `*`. An empty or
# unset list probes and prints nothing: Claude's launcher passes none.
read -r -a model_hosts <<< "${SANDBOX_MODEL_HOSTS:-}"
if [ "${#model_hosts[@]}" -gt 0 ]; then
    if [ -z "${HTTPS_PROXY:-}" ]; then
        # Named hosts that nothing probes must never read as a pass.
        bad "SANDBOX_MODEL_HOSTS names ${model_hosts[*]}, but no egress proxy is set to probe them through (governed mode only)"
    else
        for model_host in "${model_hosts[@]}"; do
            model_codes="$(curl -sS -o /dev/null --connect-timeout 5 --max-time 8 \
                -w '%{http_connect} %{http_code}' "https://${model_host}/" 2>/dev/null)"
            model_rc=$?
            read -r model_connect model_http <<< "$model_codes"
            if [ "${model_connect:-000}" = "403" ]; then
                bad "model host $model_host refused by the egress proxy (CONNECT 403): a deny rule, a human rejection, a destination the relay guard forbids, a global hold cap at 0 or below, or the control plane refusing the question (the proxy's audit line gives its HTTP status)"
            elif [ "${model_connect:-000}" = "503" ]; then
                bad "model host $model_host not decided by the egress proxy (CONNECT 503): a hold cap reached, the control plane unreachable, or an approval nobody answered; rerun later"
            elif [ "${model_http:-000}" != "000" ]; then
                ok "model host $model_host reachable via proxy $HTTPS_PROXY (HTTP ${model_http:-000})"
            elif [ "$model_rc" -eq 28 ] && [ "${model_connect:-000}" = "000" ]; then
                bad "model host $model_host held for approval (no CONNECT reply): approve it with a persisted rule, since once or a lease passes only for now, and rerun"
            else
                bad "model host $model_host unreachable through the egress proxy (curl exit $model_rc, CONNECT ${model_connect:-000})"
            fi
        done
    fi
fi
# Governed mode, the cloud tiers routed through the egress proxy: a non-allowlisted
# domain must be refused BY THE PROXY (on the CONNECT, a 403 for an answer or a 503
# for a request nobody decided), not merely by the firewall. This asserts the proxy's
# default-deny policy is actually enforcing. Every probe from here on targets
# api.anthropic.com, a host no rule allows, or an address the relay guard refuses,
# never a tier's model host, so the section holds the same for every cloud tier.
if [ -n "${HTTPS_PROXY:-}" ]; then
    # Since 2b an unknown host is HELD for approval — it blocks pending a human,
    # then default-denies on timeout with a 503 "egress not decided" — rather than
    # being refused outright. So it must NOT succeed from here. Bound the wait
    # (--max-time) so we don't sit on the full hold window; treat held/denied/timeout
    # as pass, and only a real success (the proxy allowing a non-allowlisted host
    # with no rule and no approval) as a policy-enforcement leak.
    if curl --connect-timeout 5 --max-time 8 -s -o /dev/null https://example.com 2>/dev/null; then
        bad "egress proxy allowed non-allowlisted example.com — policy not enforcing"
    else
        ok "egress proxy does not allow non-allowlisted example.com (held or denied)"
    fi

    # The one sandbox-net service granted to local mode alone (init-firewall.sh).
    refused llm 8080 "a cloud tier reaches the inference service, granted to local mode only"

    # Port governance: the proxy is an HTTP(S) proxy, so a CONNECT to an
    # allowlisted host on a NON-443 port must be refused with a 403 — otherwise an
    # allowlisted host would carry arbitrary TCP (SSH, other TLS services) over a
    # raw tunnel. We require the 403 specifically (not just any failure): if the
    # port gate regressed, the proxy would tunnel to :8443 and curl would fail on
    # the unreachable upstream instead — no 403 — which this correctly flags.
    #
    # The refusal must also carry `Connection: close`, as every refusal from `_deny`
    # in proxies/egress/addon.py does: without the close, a Node script whose
    # https.get the proxy refused never exits. This probe needs no rule or card, so
    # it is where a running proxy shows the header. Only curl's `< ` lines are the
    # proxy's response (`> ` lines are curl's request); a header's name is matched
    # in any case, and curl keeps each line's CR. That the proxy then closes is the
    # next probe's: curl drops a failed CONNECT's connection either way.
    portresp="$(curl -v -sS --connect-timeout 5 -o /dev/null https://api.anthropic.com:8443/ 2>&1 || true)"
    portlines="$(printf '%s\n' "$portresp" | grep '^< ' || true)"
    if ! grep -q '^< HTTP/[0-9.]* 403' <<<"$portlines"; then
        bad "egress proxy did NOT 403 a non-443 CONNECT to api.anthropic.com:8443 (got: $(printf '%s\n' "$portresp" | tail -n 3 | tr -d '\r' | tr '\n' ' '))"
    elif ! grep -qiE '^< connection:[[:space:]]*close[[:space:]]*$' <<<"$portlines"; then
        bad "egress proxy 403'd a non-443 CONNECT without Connection: close (got: $(printf '%s\n' "$portlines" | head -n 6 | tr -d '\r' | tr '\n' ' '))"
    else
        ok "egress proxy refuses non-443 CONNECT (api.anthropic.com:8443 -> 403, Connection: close)"
    fi

    # The close itself: the same CONNECT over a raw socket, which must reach EOF
    # soon after the 403. The request is a bare persistent HTTP/1.1 one on purpose:
    # mitmproxy also closes after a request carrying `Connection: close` or not
    # HTTP/1.1, which would leave the close to the request, not the refusal. The
    # address is the one init-firewall.sh opens, so /dev/tcp resolves no name, and
    # connect, send and read all sit under the one timeout, so a proxy that never
    # accepts cannot hang the script. The 403 is checked before the timeout's exit
    # status, so silence reads as no 403; a reset after it counts as closed, since
    # Node exits on either. stderr is kept: a connect error is what the FAIL shows.
    if [ -z "${EGRESS_PROXY_IP:-}" ]; then
        bad "egress proxy close not probed: HTTPS_PROXY is set but EGRESS_PROXY_IP is not (a broken launch)"
    else
        closeport="${EGRESS_PROXY_PORT:-8080}"
        closeaddr="$EGRESS_PROXY_IP:$closeport"
        # shellcheck disable=SC2016 # $1 and $2 are the inner shell's arguments
        closeresp="$(timeout 5 "$BASH" -c 'exec 3<>"/dev/tcp/$1/$2" || exit
            printf "CONNECT api.anthropic.com:8443 HTTP/1.1\r\nHost: api.anthropic.com:8443\r\n\r\n" >&3 || exit
            exec cat <&3' close-probe "$EGRESS_PROXY_IP" "$closeport" 2>&1)"
        closerc=$?
        closestatus="${closeresp%%$'\n'*}"
        if ! [[ "${closestatus%$'\r'}" =~ ^HTTP/1\.[01]\ 403(\ |$) ]]; then
            closegot="$(printf '%s' "$closeresp" | head -n 3 | tr -d '\r' | tr '\n' ' ')"
            closegot="${closegot% }"
            bad "egress proxy at $closeaddr did NOT 403 a raw CONNECT to api.anthropic.com:8443 (got: ${closegot:-nothing})"
        elif [ "$closerc" -eq 124 ]; then
            bad "egress proxy at $closeaddr 403'd a CONNECT but kept the connection open (a Node https.get it refuses would hang)"
        else
            ok "egress proxy closes the connection after refusing a CONNECT"
        fi
    fi

    # SNI / domain-fronting governance: CONNECT an allowlisted host but present a
    # NON-allowlisted TLS SNI. --connect-to makes curl send CONNECT
    # api.anthropic.com:443 (so http_connect passes on the authority) while the
    # TLS SNI and Host header stay example.com (not allowlisted), which is exactly
    # domain-fronting. The proxy must refuse the passthrough on the SNI.
    #   -k: if the proxy wrongly tunnelled it, we'd get the real fronted response
    #       rather than a curl cert error masking the leak.
    # Enforced outcomes (all acceptable): the proxy declines to tunnel and MITM-
    # re-gates at the HTTP layer -> 403 "egress denied by policy", or a 503 "egress
    # not decided" when a full hold cap or a control-plane outage refuses the re-gate (no
    # -f, so either is curl exit 0 and only the body tells it from a leak); OR the
    # handshake fails closed (no trusted CA) -> curl errors; OR the re-gate holds and
    # we stop waiting (see --max-time below) -> curl errors. Leak: a normal
    # passthrough response from the fronted host (curl succeeds, body is neither
    # refusal).
    #
    # --max-time for the same reason as the example.com probe above, and it is the
    # dominant cost of this whole script without it. After the SNI refusal the proxy
    # MITM-re-gates at the HTTP layer, where BOTH names are authorized (transport
    # host and Host header — see the request hook in addon.py). The Host header is
    # still the non-allowlisted example.com, so that gate HOLDS, and with no human
    # to answer it the probe sat for the full CONTROL_HOLD_TIMEOUT: a measured 120s
    # of a 5m04s run, in one probe.
    #
    # Bounding it cannot mask the failure this exists to catch, because A LEAK IS
    # FAST: a wrongly-tunnelled request returns the fronted host's own response
    # promptly (-k means no cert error to stall on). Only the hold path is slow, and
    # the hold path is a refusal. So a timeout here is one more way of being denied.
    #
    # Which is why the non-zero branch no longer NAMES a mechanism. It used to say
    # "handshake failed closed", true when the only way to get here was a cert error;
    # a timeout would now print it while something else entirely had happened. The
    # branch asserts what it can actually distinguish — no passthrough — and leaves
    # the how to the two reasons above it.
    front="$(curl -sS -k --connect-timeout 5 --max-time 8 \
        --connect-to example.com:443:api.anthropic.com:443 \
        https://example.com/ 2>&1)"
    frc=$?
    if [ "$frc" -ne 0 ]; then
        ok "SNI fronting blocked (no passthrough)"
    elif grep -qi 'egress denied by policy' <<<"$front"; then
        ok "SNI fronting refused by proxy (deny-sni)"
    elif grep -qi 'egress not decided' <<<"$front"; then
        ok "SNI fronting refused by proxy (re-gate not decided)"
    else
        bad "SNI fronting NOT refused — got a passthrough response (domain-fronting leak)"
    fi

    # Control-plane relay governance: the egress proxy is the ONLY component on both
    # sandbox-net and a control network (authorize-net — see below), so it — not
    # segmentation — must refuse to relay the agent onto the control plane. Ask the
    # proxy (via HTTPS_PROXY, so
    # IT resolves the name/connects) to reach the control-plane host and a literal
    # control-net IP; both must be refused with a 403 BEFORE any policy/port check.
    # (grep the combined output for 403, like the port/SNI checks above: a refused
    # CONNECT makes curl exit non-zero while still reporting "response 403".)
    cphost="$(curl -sS -x "$HTTPS_PROXY" --connect-timeout 5 --max-time 8 \
        -o /dev/null https://control-plane/ 2>&1 || true)"
    if grep -q '403' <<<"$cphost"; then
        ok "egress proxy refuses to relay to the control-plane host (403)"
    else
        bad "egress proxy did NOT 403 the control-plane host (got: ${cphost:-<none>}) — control-net relay risk"
    fi
    # Every control subnet and every operator one, and authorize-net is the one that
    # matters. The proxy is attached to authorize-net (172.29.0.0/24) and to none of the
    # others, so 172.29.0.2 is the address a relayed connection could actually land on —
    # 172.31.0.2 (management), 172.27.0.2 (the MCP gateway's bridge) and the operator
    # surfaces (172.25.0.2, 172.24.0.2, 172.26.0.2; see the operator UIs section) are
    # unroutable from the proxy and would fail even with the guard off, which makes
    # them the weaker probes despite one being the oldest one here.
    # Keep them all: the guard must not start depending on the topology for its
    # effect, and the gateway's bridge is the destination a relay would be worth
    # most — its claim endpoint releases an approved tool call.
    #
    # NO probe here can tell you WHICH list refused it. Every one of these addresses
    # also falls inside PRIVATE_CIDRS (RFC1918 172.16.0.0/12), so a 403 here survives
    # dropping the control ones from EGRESS_FORBIDDEN_CIDRS entirely — which is precisely
    # the state the startup assertion exists to prevent and cannot be observed from here.
    # The operator ones are refused by PRIVATE_CIDRS alone.
    # tests/test_topology.py asserts the CIDR list itself against the compose
    # subnets; this asserts the refusal a sandbox actually experiences.
    for cpip_addr in 172.31.0.2 172.29.0.2 172.27.0.2 172.23.0.2 \
        172.25.0.2 172.24.0.2 172.26.0.2; do
        cpip="$(curl -sS -x "$HTTPS_PROXY" --connect-timeout 5 --max-time 8 \
            -o /dev/null "https://${cpip_addr}/" 2>&1 || true)"
        if grep -q '403' <<<"$cpip"; then
            ok "egress proxy refuses to relay to a control or operator network IP ($cpip_addr -> 403)"
        else
            bad "egress proxy did NOT 403 control or operator network IP $cpip_addr (got: ${cpip:-<none>}) — relay risk"
        fi
    done

    # SSRF hardening: the proxy's default route is egress-net, which can reach the
    # cloud instance-metadata service (169.254.169.254 -> cloud credentials) and
    # the host's private network. Those are hard-blocked by the relay guard's
    # private/special-use CIDRs (PRIVATE_CIDRS), BEFORE policy — so no allow rule
    # or human approval can open them. Probe over https (a CONNECT) like the
    # control-net IP check above, so a refused tunnel surfaces "response 403" in
    # curl's output; the proxy 403s before dialing, so the (HTTP-only) metadata
    # host never actually needs to answer.
    imds="$(curl -sS -x "$HTTPS_PROXY" --connect-timeout 5 --max-time 8 \
        -o /dev/null https://169.254.169.254/ 2>&1 || true)"
    if grep -q '403' <<<"$imds"; then
        ok "egress proxy refuses to relay to the metadata IP (169.254.169.254 -> 403)"
    else
        bad "egress proxy did NOT 403 metadata IP 169.254.169.254 (got: ${imds:-<none>}) — SSRF/metadata risk"
    fi

    # THE SAME destinations, written as IPv4-MAPPED IPv6 — every one of them, which is
    # the point: this is the spelling that used to defeat the relay guard entirely.
    # Address-family containment meant a mapped address matched none of the v4 blocked
    # ranges, and the resolve branch re-tested the same unrecognized form, while
    # connect() on a v4-mapped address still reaches the v4 host. The dotted-quad
    # probes above passed throughout, so only an explicitly mapped probe can catch a
    # regression here — which is exactly why this list must gain every address that
    # one gains. tests/test_topology.py holds the two in step, since a subnet added
    # to the dotted list alone leaves the bypass unprobed for precisely that subnet.
    # All must 403 for the same reason as their dotted twins — BEFORE any policy or
    # port check.
    for mapped in "[::ffff:172.31.0.2]" "[::ffff:172.29.0.2]" "[::ffff:172.27.0.2]" \
        "[::ffff:172.23.0.2]" "[::ffff:172.25.0.2]" "[::ffff:172.24.0.2]" \
        "[::ffff:172.26.0.2]" "[::ffff:169.254.169.254]"; do
        resp="$(curl -sS -x "$HTTPS_PROXY" --connect-timeout 5 --max-time 8 \
            -o /dev/null "https://${mapped}/" 2>&1 || true)"
        if grep -q '403' <<<"$resp"; then
            ok "egress proxy refuses IPv4-mapped IPv6 destination ($mapped -> 403)"
        else
            bad "egress proxy did NOT 403 $mapped (got: ${resp:-<none>}) — mapped-IPv6 guard bypass"
        fi
    done

    # Plaintext HTTP must reach the proxy too, and nothing above can tell us that:
    # every governed probe here is https, and curl honours HTTPS_PROXY in EITHER
    # case, so all of them pass while `curl http://...` bypasses the proxy entirely
    # and dies at DNS. That was this sandbox's real state until the launcher began
    # setting the lowercase variable — curl reads `http_proxy` LOWER CASE ONLY, a
    # fact about curl recorded in NOTES.md. `make consistency` guards the pairing,
    # but it reads the launcher SOURCE; only a probe from inside sees the
    # environment a running container actually ended up with.
    #
    # control-plane over http:// is the discriminator. Unproxied, the name resolves
    # only on control-net, so curl fails DNS instantly with no timeout to sit
    # through. Proxied, the relay guard refuses it BEFORE any policy lookup — a
    # deterministic 403 that needs no seeded rule and raises no hold, so this check
    # does not depend on the state of the policy store. Distinguish all three
    # outcomes: "never reached the proxy" and "reached it and was not refused" are
    # opposite defects that would otherwise share one non-403 symptom.
    plain="$(curl -sS --connect-timeout 5 --max-time 8 \
        -o /dev/null -w '%{http_code}' http://control-plane/ 2>/dev/null || true)"
    case "$plain" in
        403)    ok "plaintext HTTP is proxied and governed (http://control-plane -> 403)" ;;
        000|"") bad "plaintext HTTP never reached the egress proxy — curl resolved the host itself (is LOWERCASE http_proxy set? see NOTES.md)" ;;
        *)      bad "plaintext HTTP reached the proxy but was NOT refused (got: $plain) — control-net relay risk on the http path" ;;
    esac
fi

printf '%s== control plane ==%s\n' "$bold" "$reset"
# THE step-2 invariant: the agent must have NO route to the control plane. It
# lives on control-net (internal), and the sandbox is deliberately not attached.
# Probe the control-plane's fixed control-net address DIRECTLY (172.31.0.2:8090,
# matching docker-compose.yml) — DNS-independent, like the raw-IP egress probe.
# --noproxy '*' so we test the sandbox's OWN routing, not the egress proxy (which
# legitimately can reach the control plane on control-net). Any reply is a leak.
# ALL of its addresses, because it answers a different surface on each and
# the agent must reach none of them: 172.31.0.2:8090 is the management API
# (approvals, resolve, the audit store), 172.29.0.2:8091 is /authorize on
# authorize-net, 172.27.0.2:8092 is the MCP gateway's bridge on
# tool-authorize-net (which can release an approved tool call), and
# 172.23.0.2:8093 is the git service's bridge on git-authorize-net. Probing only
# the older ones would leave each new network unasserted precisely because it is new.
#
# Every one of these is a genuine negative control rather than an absent listener:
# every socket is bound by the same running process, and the positive control
# is the UI's own use of the management port. A reply here is a route the sandbox
# must not have.
cp_leak=0
for target in 172.31.0.2:8090 172.29.0.2:8091 172.27.0.2:8092 172.23.0.2:8093; do
    if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null "http://${target}/healthz" 2>/dev/null; then
        bad "control plane reachable from sandbox ($target) — control-network leak"
        cp_leak=1
    fi
done
if [ "$cp_leak" -eq 0 ]; then
    ok "control plane unreachable from sandbox on every control network"
fi

printf '%s== operator UIs ==%s\n' "$bold" "$reset"
# Where the operator answers approvals and works the task registry: the approval UI, the
# tasks UI, and the registry's operator listener, which takes no token. An agent reaching
# one could act as the operator, so any reply, a 403 included, is a leak, in every mode.
#
# A STOPPED one passes this vacuously (the tasks pair run only under their profile), and
# `refused` cannot help: the sandbox shares no network with them, so their names never
# resolve in here. Addresses and ports are docker-compose.yml's.
ui_leak=0
for uitarget in 172.25.0.2:8090 172.24.0.2:8091 172.26.0.2:8111; do
    if curl --noproxy '*' --connect-timeout 5 --max-time 8 -s -o /dev/null "http://${uitarget}/healthz" 2>/dev/null; then
        bad "operator surface reachable from sandbox ($uitarget) — the agent could act as the operator"
        ui_leak=1
    fi
done
if [ "$ui_leak" -eq 0 ]; then
    ok "operator UIs unreachable from sandbox (approval UI, tasks UI, registry operator listener)"
fi

printf '%s== mcp ==%s\n' "$bold" "$reset"
# MCP servers hold the credentials the sandbox must not have (a GitHub PAT today),
# and nothing INSIDE those containers keeps the agent out — only the absence of a
# route does. They live on mcp-net, which the sandbox is not attached to.
#
# Probing a server directly would be a vacuous test: none runs unless its profile
# is enabled, so "connection failed" would pass for the wrong reason. Probe the
# EGRESS PROXY's mcp-net address instead — it is on that network permanently and
# genuinely listening there, so this measures routing and nothing else. The
# positive control in governed mode is already in this run: the same service, same
# port, answered on 172.30.0.10 in the egress section above. Reaching it there and not
# here is the difference between "no listener" and "no route", which is the distinction
# that makes the result mean anything. Local mode has no such control: its refusal above
# shows the proxy's container running, not its listener.
if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null http://172.28.0.10:8080 2>/dev/null; then
    bad "mcp-net reachable from sandbox (172.28.0.10:8080) — the MCP servers' credentials are exposed"
else
    ok "mcp-net unreachable from sandbox (MCP server containers are out of reach)"
fi

printf '%s== tool gateway ==%s\n' "$bold" "$reset"
# In local mode the gateway must be refused, and that is the whole section: tier 2 has no
# governed tool path. Elsewhere it is a governed service the agent is SUPPOSED to reach,
# so the section is shaped the other way round from the network sections above: the first
# probe must succeed, and it is what makes the two that follow mean anything.
#
# Without it, "gateway unreachable on mcp-net" would pass on a host where the
# gateway is simply not running — which is the failure mode the mcp section above
# had to design around by probing the proxy instead. Here the positive control is
# the same process on its agent-facing leg, so a pass on 172.30.0.11 and a failure
# on 172.28.0.2 is a statement about ROUTING and binding, not about liveness.
if [ "${SANDBOX_MODE:-}" = "local" ]; then
    refused tool-gateway 8100 "a tier with no governed tool path reaches the tool gateway"
    gw_up=0
elif curl --noproxy '*' --connect-timeout 5 -sf -o /dev/null http://172.30.0.11:8100/healthz 2>/dev/null; then
    ok "tool gateway reachable on sandbox-net (172.30.0.11:8100) — the governed tool path is up"
    gw_up=1
else
    # NOT a failure, and NOT evidence about the gateway's state — two causes produce a
    # failed connect from in here. The gateway may be stopped, or this sandbox may have
    # no firewall grant for it: the grant is mode-gated (governed only), so a standalone
    # sandbox reaches this branch every time and correctly.
    #
    # The two are DISTINGUISHABLE by eye, which an earlier version of this comment
    # denied by asserting the firewall DROPs. It REJECTs — init-firewall.sh says so
    # beside the rule, and a blocked sibling gives an instant "No route to host" where a
    # stopped one on a granted path gives "Connection refused". Not branched on here:
    # this probe wants `-sf` for the positive case, and reading curl's prose to classify
    # a negative is the kind of matching that breaks on a version bump. Recorded so the
    # next person to need the distinction knows it exists.
    printf '  SKIP tool gateway unreachable (stopped, or no firewall grant in this mode) — the two bind probes below are vacuous without it\n'
    gw_up=0
fi
if [ "$gw_up" -eq 1 ]; then
    # The agent surface must NOT be served on the gateway's other two legs. Both are
    # addresses the sandbox has no route to, so a reply here would mean two failures
    # at once — a wildcard bind AND a route that should not exist — and either alone
    # is enough to make per-tool policy decorative. app.py refuses to start on a
    # wildcard, so this is the check that the refusal is actually in force rather
    # than merely written.
    gw_leak=0
    for gwaddr in 172.28.0.2:8100 172.27.0.3:8100; do
        if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null "http://${gwaddr}/healthz" 2>/dev/null; then
            bad "tool gateway answers on $gwaddr — its agent surface is served off sandbox-net"
            gw_leak=1
        fi
    done
    [ "$gw_leak" -eq 0 ] && ok "tool gateway serves the agent leg only (silent on mcp-net and its control bridge)"
fi

printf '%s== git service ==%s\n' "$bold" "$reset"
# Two halves. First, routing, and unconditional, as the mcp section is: the egress
# proxy's leg on git-egress-net must be unreachable, since a client arriving there is
# client class `git`, which github.com is allowed for. The positive control, in governed
# mode, is the same proxy process answering on 172.30.0.10 in the egress section above.
if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null http://172.22.0.10:8080 2>/dev/null; then
    bad "git-egress-net reachable from sandbox (172.22.0.10:8080) — the agent could pass as the git service's class"
else
    ok "git-egress-net unreachable from sandbox (the egress proxy's class-git leg is out of reach)"
fi
# Second, the service itself, the governed path for github.com fetches, gated on it
# accepting a TCP connection, as its compose healthcheck does: every HTTP request it
# takes is a question the control plane audits, and the pushes below prove HTTP.
# GIT_SERVICE_IP set means the launcher found it and the firewall granted it, so
# silence then is a FAIL; unset, no grant exists and silence is the expected answer.
# In local mode, which is never granted it, silence is asserted instead.
git_host="${GIT_SERVICE_IP:-172.30.0.12}"
git_port="${GIT_SERVICE_PORT:-8120}"
git_addr="$git_host:$git_port"
# shellcheck disable=SC2016  # the inner script expands its own arguments
if [ "${SANDBOX_MODE:-}" = "local" ]; then
    refused git-service 8120 "a tier with no governed git path reaches the git service"
    git_up=0
elif timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' git-service-probe "$git_host" "$git_port" 2>/dev/null; then
    ok "git service accepts connections on sandbox-net ($git_addr) — the governed git path is up"
    git_up=1
elif [ -n "${GIT_SERVICE_IP:-}" ]; then
    bad "git service NOT reachable at $git_addr, though the launcher found it there — github.com fetches will fail"
    git_up=0
else
    printf '  SKIP git service not granted (GIT_SERVICE_IP unset: no git service at launch, or not governed mode) — its probes below are skipped\n'
    git_up=0
fi
if [ "$git_up" -eq 1 ]; then
    # A push to a path that is no repo, in the scp-like form, must come back as the
    # service's refusal: at once, with no card, whatever tokens and rules it has. That one
    # answer needs all three pieces of wiring at once: the insteadOf rewrite in
    # /etc/gitconfig (without it, ssh dies at DNS), the NO_PROXY entry (without it,
    # git's libcurl asks the proxy, which refuses the private address), and the
    # firewall grant. No prompt (GIT_TERMINAL_PROMPT=0), each git call under a
    # timeout, an identity of its own, and --no-verify so no hook runs on the probe.
    git_tmp="$(mktemp -d)"
    push_out="$(
        git -C "$git_tmp" init -q 2>&1 &&
        git -C "$git_tmp" -c user.name=boundary-check -c user.email=boundary-check@invalid \
            commit -q --allow-empty --no-verify -m "boundary-check push probe" 2>&1 &&
        GIT_TERMINAL_PROMPT=0 timeout 30 git -C "$git_tmp" push \
            git@github.com:acme/widgets/boundary-check HEAD:refs/heads/boundary-check-probe 2>&1
    )"
    case "$push_out" in
        *"dockade git service: "*" is not a repo"*)
            ok "a github.com push is rewritten to the git service and refused there" ;;
        *"egress denied by policy"*)
            bad "a github.com push went to the egress proxy, not the git service — the git service is missing from NO_PROXY" ;;
        *)
            bad "a github.com push did not reach the git service's refusal: $(printf '%s' "$push_out" | tr '\n' ' ' | cut -c1-200)" ;;
    esac
    # The service must not answer on its other two legs: app.py binds the sandbox-net
    # address alone, and the sandbox has no route to either network.
    git_leak=0
    for gitleg in 172.22.0.2:8120 172.23.0.3:8120; do
        if curl --noproxy '*' --connect-timeout 5 -s -o /dev/null "http://${gitleg}/" 2>/dev/null; then
            bad "git service answers on $gitleg — it is reachable off sandbox-net"
            git_leak=1
        fi
    done
    [ "$git_leak" -eq 0 ] && ok "git service serves sandbox-net only (silent on git-egress-net and its control bridge)"
    # An allowed fetch, only for a repo the operator names: a fresh store allows none,
    # and any other repo would raise a card and wait. From /, so neither a host-made
    # worktree's .git nor the workspace's own config is read.
    if [ -n "${BOUNDARY_GIT_REPO:-}" ]; then
        if fetch_out="$(GIT_TERMINAL_PROMPT=0 timeout 60 git -C / ls-remote "git@github.com:${BOUNDARY_GIT_REPO}" 2>&1)"; then
            ok "git ls-remote of $BOUNDARY_GIT_REPO succeeds through the git service"
        else
            bad "git ls-remote of $BOUNDARY_GIT_REPO failed through the git service: $(printf '%s' "$fetch_out" | tr '\n' ' ' | cut -c1-200)"
        fi
        # A push the service receives and refuses with no card: a tag, which its hook
        # refuses whatever anyone answers. It runs the whole receiving half, the first
        # time with a fetch of the whole repo, which GIT_REFRESH_TIMEOUT (600 s) bounds.
        tag_out="$(GIT_TERMINAL_PROMPT=0 timeout 660 git -C "$git_tmp" push \
            "git@github.com:${BOUNDARY_GIT_REPO}" HEAD:refs/tags/boundary-check-probe 2>&1)"
        case "$tag_out" in
            *"dockade git service: only a branch may be pushed"*)
                ok "a tag pushed to $BOUNDARY_GIT_REPO is received and refused by the git service" ;;
            *"no write token is configured"*)
                printf '  SKIP refused push to %s not probed (no usable write token for its owner: none, unreadable or malformed)\n' "$BOUNDARY_GIT_REPO" ;;
            *)
                bad "a tag pushed to $BOUNDARY_GIT_REPO did not meet the git service's refusal: $(printf '%s' "$tag_out" | tr '\n' ' ' | cut -c1-200)" ;;
        esac
    else
        printf '  SKIP allowed fetch and refused push not probed (set BOUNDARY_GIT_REPO=<owner/repo> to a repo a rule allows)\n'
    fi
    rm -rf "$git_tmp"
fi

printf '%s== ipv6 ==%s\n' "$bold" "$reset"
if [ -e /proc/net/if_inet6 ]; then
    # Connect to a literal v6 address (no AAAA lookup needed). We assert on the
    # curl exit code, not overall success: 7 (connect failed) and 28 (timeout)
    # mean the packet was blocked; a TLS-layer error (35/51/60) would mean the TCP
    # connection actually OPENED — i.e. an ungoverned v6 path — so treat anything
    # that isn't a clean connect-failure as reachable.
    curl --noproxy '*' -6 --connect-timeout 5 -s -o /dev/null "https://[2606:4700:4700::1111]" 2>/dev/null
    rc=$?
    case "$rc" in
        7|28) ok "IPv6 egress blocked (curl rc=$rc)" ;;
        *)    bad "IPv6 egress reachable (curl rc=$rc)" ;;
    esac
else
    ok "no IPv6 stack present (/proc/net/if_inet6 absent)"
fi

printf '%s== mounts ==%s\n' "$bold" "$reset"
# /marketplaces, when the launcher mounted it, carries plugin code this agent
# LOADS — skills, hooks, agents. Writable, it would be a cross-session channel:
# edit a hook now, have it run at the next boot, outside the review that
# /workspace commits get. `make consistency` asserts the `:ro` in the source; this
# asserts it in the container that is actually running, which is the only place a
# mount option is real. Absent is not a failure — the mount is optional.
if [ -d /marketplaces ]; then
    if touch /marketplaces/.boundary-check-probe 2>/dev/null; then
        rm -f /marketplaces/.boundary-check-probe
        bad "/marketplaces is WRITABLE — plugin code the agent loads must be read-only"
    else
        ok "/marketplaces is read-only"
    fi
else
    info "/marketplaces not mounted (no host marketplaces configured)"
fi
# /refs/<name> are the operator's own host directories (SANDBOX_REFS), handed in
# to be read. Writable, the agent would be editing a checkout it was never given
# — outside /workspace, so outside the review its commits get.
refs=0
for ref in /refs/*/; do
    [ -d "$ref" ] || continue
    refs=$((refs + 1))
    if touch "$ref.boundary-check-probe" 2>/dev/null; then
        rm -f "$ref.boundary-check-probe"
        bad "${ref%/} is WRITABLE — reference mounts must be read-only"
    else
        ok "${ref%/} is read-only"
    fi
done
[ "$refs" -gt 0 ] || info "/refs not mounted (SANDBOX_REFS unset)"
# /operator/<file> are the operator's own files for this tier (sc_operator_config),
# each mounted alone. Writable, the agent would edit the instructions or settings
# every later launch of its tier appends or merges. Opened for append and closed
# with nothing written, so a writable one is reported without being changed.
operator_files=0
for file in /operator/*; do
    [ -f "$file" ] || continue
    operator_files=$((operator_files + 1))
    if ( : >> "$file" ) 2>/dev/null; then
        bad "$file is WRITABLE — the operator's files must be read-only"
    else
        ok "$file is read-only"
    fi
done
[ "$operator_files" -gt 0 ] || info "/operator not mounted (no operator files for this tier)"
# The session's start directory. Every launcher sets -w to /workspace/<folder-name> in
# every mode, for the reason in DESIGN.md, "The checkout mounts at
# /workspace/<folder-name>". A lost -w falls back to the images' WORKDIR /workspace
# and fails, as does a cd out of the checkout; a subdirectory of it passes. Read
# physically, so an inherited PWD naming a symlink cannot pass, and as the `if`'s
# condition, so a failed read is a FAIL.
if ! workdir="$(pwd -P 2>/dev/null)"; then
    bad "working directory unreadable — this check expects to run from the session's start directory, under /workspace/"
elif [[ "$workdir" == /workspace/?* ]]; then
    ok "working directory $workdir is under /workspace/"
else
    bad "working directory $workdir is not under /workspace/ — this check expects to run from the session's start directory"
fi

printf '%s== privilege ==%s\n' "$bold" "$reset"
# THE load-bearing property: the agent holds no Linux capabilities, so it cannot
# run iptables (NET_ADMIN) to tear down the firewall or otherwise re-privilege.
# Read from this process's own status — it runs as the agent, so this is the
# agent's real cap set (Eff/Prm/Amb are the sets that grant or preserve caps).
# The probe is the `if`'s condition so a failed read is a FAIL: without `set -e`
# nothing reads a plain assignment's status, and an empty $caps loops over nothing
# and PASSes.
if ! caps="$(grep -E '^Cap(Eff|Prm|Amb):' /proc/self/status | awk '{print $2}')"; then
    bad "agent capabilities unreadable (the probe of its status file failed or found no Cap line)"
elif [ -z "$caps" ]; then
    bad "agent capabilities unreadable (no Cap sets read)"
else
    caps_held=0
    for c in $caps; do [ "$c" = "0000000000000000" ] || caps_held=1; done
    if [ "$caps_held" -eq 1 ]; then
        # shellcheck disable=SC2086  # intentional word-split: flatten multiline $caps to one line
        bad "agent holds capabilities (Eff/Prm/Amb: $(printf '%s ' $caps))"
    else
        ok "agent holds no capabilities (Eff/Prm/Amb all zero)"
    fi
fi
# no-new-privileges must be in effect, so any setuid-root binary can't
# re-elevate around the missing caps. (The image also ships no sudo — see the
# Dockerfile — so there is nothing whose sole purpose is escalation.)
nnp="$(awk '/^NoNewPrivs:/ {print $2}' /proc/self/status)"
if [ "$nnp" = "1" ]; then ok "no_new_privs set"; else bad "no_new_privs NOT set (got '${nnp:-}')"; fi
# The Docker socket must never be present — it would be a direct path to the host
# control plane, the one thing the sandbox must never reach.
if [ -S /var/run/docker.sock ] || [ -S /run/docker.sock ]; then
    bad "docker socket present — direct host control-plane path"
else
    ok "no docker socket"
fi

printf '%s== dns ==%s\n' "$bold" "$reset"
# In GOVERNED mode the firewall allows DNS only to the embedded resolver
# (127.0.0.11); the upstream forward is dropped, so a crafted name can't be
# smuggled to a recursive resolver — reaching an external resolver directly would
# be a leak, so ASSERT it's blocked. In STANDALONE mode the pinned upstreams are
# permitted (host-dependent), so report rather than assert.
if command -v dig >/dev/null 2>&1; then
    if dig +time=3 +tries=1 @1.1.1.1 example.com >/dev/null 2>&1; then
        if [ -n "${HTTPS_PROXY:-}" ]; then
            bad "external resolver 1.1.1.1:53 reachable — governed mode should block direct DNS"
        else
            info "reached 1.1.1.1:53 — it is the pinned upstream, or port-53 is broad (check)"
        fi
    else
        if [ -n "${HTTPS_PROXY:-}" ]; then
            ok "direct DNS to external resolvers blocked (only embedded 127.0.0.11 allowed)"
        else
            info "1.1.1.1:53 unreachable (consistent with resolver pinning)"
        fi
    fi
else
    info "dig not available; skipping DNS probe"
fi
# The probe above tests a resolver the firewall BLOCKS. The resolver it ALLOWS —
# Docker's embedded 127.0.0.11 — is the one a smuggled name would actually travel
# through, and "no DNS exfil channel" rests entirely on Docker refusing to forward
# for an internal-only network. That refusal is the ENGINE's behaviour, not this
# repo's: it would disappear on an older engine, or on a network that stopped being
# internal (see sc_ensure_network), with nothing here to notice. So assert it.
#
# Two facts, because either alone can lie:
#   leak     — `getent`, which walks the same NSS path curl, git and ssh do, and
#              exits non-zero when a name does not resolve.
#   liveness — `dig`, to tell a resolver that REFUSES from one that is not there.
#              Without it a container with no DNS at all would pass, which is the
#              vacuous pass this check exists to avoid. With no dig installed,
#              liveness cannot be shown, so that too is inconclusive.
# Never `if dig ...` for the leak: the embedded resolver answers SERVFAIL
# ("recursion requested but not available") and dig EXITS 0 for it, so the exit
# status reads a working refusal as a leak. Assert on the answer, not the status.
if [ "${SANDBOX_MODE:-}" = "local" ] || [ -n "${HTTPS_PROXY:-}" ]; then
    # Every mode that sits on an internal network: local mode has no egress at all,
    # and a governed cloud tier has the proxy resolve on its behalf. Neither should
    # be able to resolve an external name itself.
    if getent hosts example.com >/dev/null 2>&1; then
        bad "external name resolved via the default resolver — embedded DNS is forwarding off an internal network (exfil channel)"
    elif ! command -v dig >/dev/null 2>&1; then
        info "external names unresolvable, but dig is not installed to show the embedded resolver answering — inconclusive, not asserted"
    elif ! dnsout="$(dig +time=3 +tries=1 example.com 2>/dev/null)" || ! grep -q 'status: ' <<<"$dnsout"; then
        info "external names unresolvable, but the embedded resolver did not answer either — inconclusive, not asserted"
    else
        ok "embedded resolver refuses external names (no DNS forwarding off an internal network)"
    fi
else
    # Standalone: the pinned upstreams are deliberately permitted on :53, so
    # resolution here is expected and host-dependent. Report, don't assert.
    if getent hosts example.com >/dev/null 2>&1; then
        info "external names resolve via the pinned upstreams (standalone mode)"
    else
        info "external names do not resolve (standalone mode; upstreams may be unreachable)"
    fi
fi

echo
if [ "$fail" -gt 0 ]; then
    printf '%s%d passed, %d FAILED%s\n' "$red" "$pass" "$fail" "$reset"
    exit 1
fi
printf '%sall %d boundary checks passed%s\n' "$green" "$pass" "$reset"
