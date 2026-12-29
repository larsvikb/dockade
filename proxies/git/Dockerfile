# SPDX-License-Identifier: Apache-2.0
# The git service — git over smart HTTP for github.com, on sandbox-net
# (proxies/git/DESIGN.md). No Python package beyond the standard library, so there is no
# requirements file and nothing to pip install. Pinned by tag rather than digest, the bar the other Python services
# keep (tool-gateway/Dockerfile says why); upgrades stay deliberate (bump, rebuild).
FROM python:3.14-slim

# Non-root. 10006, its own: two infra images sharing a uid is harmless until they
# share a mount. A FALLBACK, as the gateway's is: compose runs this service as the
# invoking user so it can read the host-owned, mode-0600 token files.
RUN useradd --system --no-create-home --uid 10006 git-service

# Stock git receives a push, checks its objects and sends it on. ca-certificates is
# what git's own TLS to github.com verifies against.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# The two volumes' directories, made in the IMAGE so that a fresh named volume mounted
# there takes this mode. 1777 rather than a chown, for tool-gateway/Dockerfile's reason:
# compose runs this service as the invoking user, whose uid no build knows.
RUN mkdir -p /var/log/git-service /var/lib/git-service \
    && chmod 1777 /var/log/git-service /var/lib/git-service

WORKDIR /opt/git-service
COPY app.py ./app.py
COPY push.py ./push.py
COPY shared.py ./shared.py

USER git-service
# Documentation only: the bind that matters is GIT_BIND, one sandbox-net address.
EXPOSE 8120
# `python app.py`, so the bind guard runs before the listener opens.
ENTRYPOINT ["python", "app.py"]
