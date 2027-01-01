# SPDX-License-Identifier: Apache-2.0
# Digest-pinned: the egress proxy is the security choke point, so its base is not
# left on :latest or even a bare tag (a rebuild could otherwise pull a mitmproxy
# whose addon API / TLS handling differs from what addon.py is written against —
# risking a fail-open, and a tag can be repointed at a new image under the same
# name). The tag is kept for human readability; the @sha256 is what's enforced.
# Upgrades are deliberate: bump the tag, the digest AND MITMPROXY_PYTHON below
# together, rebuild, re-run boundary-check.sh, and check `docker logs egress-proxy`
# shows mitmdump's startup line at once (the PYTHONUNBUFFERED below works only while
# mitmdump is a plain Python console script).
#   - The digest, on the host:
#       docker pull mitmproxy/mitmproxy:<tag>
#       docker image inspect mitmproxy/mitmproxy:<tag> --format '{{index .RepoDigests 0}}'
#     Without Docker, it is the `digest` field of Docker Hub's tag API,
#     https://hub.docker.com/v2/repositories/mitmproxy/mitmproxy/tags/<tag>, to be
#     confirmed on the host.
#   - The image's Python is `ENV PYTHON_VERSION` in the layer history that API gives
#     under <tag>/images. If its minor changes, run `make test-egress-addon` with a
#     `python3` of the new one before committing.
#   - Re-measure what NOTES.md records of mitmproxy's behaviour, in
#     NOTES.md, "mitmproxy decodes IDNA on the authority it parses",
#     NOTES.md, "mitmproxy decodes a raw path byte to a lone surrogate",
#     NOTES.md, "mitmproxy binds an IP-literal listener before any script loads",
#     NOTES.md, "mitmproxy picks a tunnel's next layer from its first bytes" and
#     NOTES.md, "Node's fetch reads the proxy variables only with `NODE_USE_ENV_PROXY`"
#     (its bullet on the close, run against the addon itself).
FROM mitmproxy/mitmproxy:12.3.2@sha256:1287b9c8624fb66542863408db36775f990404ad3963df85557ad430057e7687

# The Python minor mitmproxy's image runs addon.py on. CI reads it from this line to run
# the addon's tests on that minor (check.yml, the `egress-addon` job), and the RUN fails
# the build when it is wrong, so a bump cannot leave it behind.
# tests/test_egress_python_pin.py holds the form of both lines.
ARG MITMPROXY_PYTHON=3.15
RUN python3 -c 'import sys, mitmproxy; \
    have = "%d.%d" % sys.version_info[:2]; \
    want = sys.argv[1]; \
    sys.exit(None if have == want else f"mitmproxy runs on Python {have}, not MITMPROXY_PYTHON {want}: the ARG moves with the tag and digest")' \
    "$MITMPROXY_PYTHON"

# Policy + audit addon. Policy is no longer a baked file: the addon asks the
# control plane per connection (EGRESS_CONTROL_PLANE_URL). The canonical seed
# lives at policies/egress-allowlist.txt and is loaded by the control plane.
COPY addon.py /opt/egress/addon.py

# Durable audit sink directory, owned by the runtime user so a mounted named
# volume inherits writable ownership. The control plane ingests this file, which
# is how the decisions the proxy makes itself reach the central store; stdout
# (`docker compose logs egress-proxy`) carries the same lines live.
USER root
RUN mkdir -p /var/log/egress \
    && chown -R mitmproxy:mitmproxy /var/log/egress /opt/egress
USER mitmproxy

# mitmdump's termlog prints each record, the addon's audit lines among them,
# without flushing, and a container's stdout is a pipe, so Python block-buffers it:
# without this, `docker logs egress-proxy` (and `make logs-ep`) holds them until
# about 8 KB has built up or a flow mitmdump prints (a refused CONNECT, a plain-HTTP
# request) flushes the stream; an allowed HTTPS tunnel is not printed and flushes
# nothing. Held lines are lost if the process is killed outright (SIGKILL, the OOM
# killer); on SIGTERM mitmdump flushes them as it exits.
ENV PYTHONUNBUFFERED=1

# Regular (forward) proxy on 8080.
#   connection_strategy=lazy — don't dial upstream until after we've decided, so a
#     CONNECT refused at the connect stage never opens an outbound connection. In a
#     tunnel, addon.py's `next_layer` closes what it refuses before anything is
#     dialled, but only this flag covers the time before it: under `eager` mitmproxy
#     would dial as it answers the CONNECT, and for a refused SNI would finish the
#     upstream's handshake, carrying any SNI the client sent, before the client's
#     (`establish_server_tls_first`, set in `tls_clienthello` in
#     mitmproxy/addons/tlsconfig.py).
#   flow_detail=1 — keep mitmdump's own output terse; our addon emits the
#     structured JSON audit lines.
# tests/_egress_tunnel.py starts mitmdump with the same flags: change them together.
ENTRYPOINT ["mitmdump", \
    "--mode", "regular", \
    "--listen-host", "0.0.0.0", \
    "--listen-port", "8080", \
    "-s", "/opt/egress/addon.py", \
    "--set", "connection_strategy=lazy", \
    "--set", "flow_detail=1"]
