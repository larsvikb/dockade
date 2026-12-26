# SPDX-License-Identifier: Apache-2.0
# The git service — a fetch-only smart-HTTP pass-through on sandbox-net
# (proxies/git/DESIGN.md). Stdlib only, so there is no requirements file and nothing
# to pip install. Pinned by tag rather than digest, the bar the other Python services
# keep (tool-gateway/Dockerfile says why); upgrades stay deliberate (bump, rebuild).
FROM python:3.14-slim

# Non-root. 10006, its own: two infra images sharing a uid is harmless until they
# share a mount. A FALLBACK, as the gateway's is: compose runs this service as the
# invoking user so it can read the host-owned, mode-0600 token files.
RUN useradd --system --no-create-home --uid 10006 git-service

WORKDIR /opt/git-service
COPY app.py ./app.py

USER git-service
# Documentation only: the bind that matters is GIT_BIND, one sandbox-net address.
EXPOSE 8120
# `python app.py`, so the bind guard runs before the listener opens.
ENTRYPOINT ["python", "app.py"]
