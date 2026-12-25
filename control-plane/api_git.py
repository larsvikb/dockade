# SPDX-License-Identifier: Apache-2.0
"""The git service's bridge — ``POST /git/authorize``, served on ``git_app`` alone.

A thin shell over ``holds._authorize_repo``, which enforces the fetch-only rule
(refusing every service other than ``git-upload-pack``), normalises the repo path,
refuses lone surrogates, and audits every answer itself. This listener carries no
audit write and no ``ingest._expect_line`` call; an audit stream of the git service's
own belongs to the git service.

``git_authorize`` is sync so a held advertisement blocks a threadpool worker under
the shared hold caps, exactly as ``api_authorize.authorize`` does, rather than the
event loop shared by every listener.
"""
from __future__ import annotations

import holds
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class GitAuthorizeRequest(BaseModel):
    client: str | None = None
    repo: str
    service: str
    stage: str


class GitAuthorizeResponse(BaseModel):
    decision: str                  # allow | deny  (hold is resolved internally)
    reason: str
    # Same refusal contract as api_authorize.AuthorizeResponse: ``policy`` is an
    # answer, ``unanswered`` a hold that timed out, ``busy`` a cap refusal, and
    # None on an allow.
    refusal: str | None


@router.post("/git/authorize", response_model=GitAuthorizeResponse)
def git_authorize(req: GitAuthorizeRequest) -> GitAuthorizeResponse:
    answer = holds._authorize_repo(req.client, req.repo, req.service, req.stage)
    return GitAuthorizeResponse(
        decision=answer.decision, reason=answer.reason, refusal=answer.refusal)
