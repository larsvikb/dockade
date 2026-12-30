# SPDX-License-Identifier: Apache-2.0
"""The git service's bridge — ``POST /git/authorize`` for a fetch and ``POST
/git/push`` for a push, served on ``git_app`` alone.

A thin shell over ``holds._authorize_repo``, which refuses every service other than
``git-upload-pack``, and ``holds._authorize_push``, which reads no fetch grant. Each
normalises the repo path, refuses lone surrogates, and audits every answer itself, so
this module carries no audit write. What a push did upstream only the git service
sees: it writes that to an audit stream of its own (``ingest.GIT_PUSH_STREAM``), and an
allowed push owes it one line. A fetch owes none.

Both handlers are sync so a held request blocks a threadpool worker under the shared
hold caps, exactly as ``api_authorize.authorize`` does, rather than the event loop
shared by every listener.
"""
from __future__ import annotations

import holds
import ingest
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
    # answer (a global hold cap at 0 or below included), ``unanswered`` a hold that
    # timed out, ``busy`` a full cap's refusal, and None on an allow.
    refusal: str | None


@router.post("/git/authorize", response_model=GitAuthorizeResponse)
def git_authorize(req: GitAuthorizeRequest) -> GitAuthorizeResponse:
    answer = holds._authorize_repo(req.client, req.repo, req.service, req.stage)
    return GitAuthorizeResponse(
        decision=answer.decision, reason=answer.reason, refusal=answer.refusal)


class GitPushRequest(BaseModel):
    """One push, as the git service read it from the objects it received. Every field is
    typed ``object``: a missing or wrongly typed one is an audited deny
    (``holds._authorize_push``), where a stricter model would answer a 422 that leaves no
    row. The lists are cut, and the counts are not (``holds.PUSH_SUBJECTS_MAX`` and the
    caps beside it)."""
    client: object = None
    repo: object = None
    updates: object = None         # [{"ref", "old", "new"}], exactly one
    default_branch: object = None  # its short name, `trunk` and not `refs/heads/trunk`
    force: object = None           # true when the update is not a fast-forward
    commits: object = None         # how many commits the update adds
    subjects: object = None        # the first of their subjects
    diffstat: object = None        # {"files", "insertions", "deletions", "paths"}, paths
    #                                the first of [{"path", "insertions", "deletions"}],
    #                                the last two null for a binary file


class GitPushResponse(BaseModel):
    decision: str                  # allow | deny
    reason: str                    # what git shows the agent, as `remote:` lines
    refusal: str | None            # as GitAuthorizeResponse's
    # The push's own row, a card or an allow a push rule gave, or the pending card a
    # duplicate met.
    id: str | None
    # On an allow alone: what the push's one result line must carry, so that ingest can
    # credit it to the push. It names a push and grants nothing.
    result_token: str | None


@router.post("/git/push", response_model=GitPushResponse)
def git_push(req: GitPushRequest) -> GitPushResponse:
    answer = holds._authorize_push(
        req.client, req.repo, req.updates, req.default_branch, req.force, req.commits,
        req.subjects, req.diffstat)
    if answer.decision == "allow":
        ingest._expect_line(ingest.GIT_PUSH_STREAM.name)
    return GitPushResponse(
        decision=answer.decision, reason=answer.reason, refusal=answer.refusal,
        id=answer.approval_id, result_token=answer.result_token)
