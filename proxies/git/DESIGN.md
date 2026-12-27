# The git service — design

A fetch-only smart-HTTP pass-through on `sandbox-net`. Why it exists beside the egress
proxy, its two bridges and its client class are reasoning across components, in the
root `DESIGN.md` → "Git service — the governed git path". This file is what is the
service's own: what it serves, how it refuses, which refusals reach the audit, and the
copy of the repo normaliser. `app.py`'s module docstring has the routes.

## Asked, always: one auditor

Every request the handler reads is one `POST /git/authorize`, whatever it is. A
request the service serves (`info/refs?service=git-upload-pack` or a `git-upload-pack`
POST, for a repo on github.com) is asked as `git-upload-pack`, and only an allow goes
upstream. Every other request is refused here whatever the answer, and still asked,
with a service word that is never `git-upload-pack`: `git-receive-pack` for a push in
either form, `git-lfs` for a path under `info/lfs/`, and `none` for the rest (dumb
HTTP, another host, extra path segments, a percent-escape, a repo the normaliser
refuses, a wrong method or query, a malformed or oversized body). The control plane
denies any word but `git-upload-pack` and audits it with the repo, and raises no card
for it. So the control plane is the one auditor of decisions, and the service keeps no
audit stream of its own: its stdout lines are a log, not a record.

Not asked, and why:

- **Past the concurrency cap** (`GIT_CONCURRENCY_MAX`). Asking takes a thread and a
  round trip to the control plane, which is what the cap is there to bound.
- **A bridge that is down, slow past `GIT_CONTROL_TIMEOUT`, or answers malformed.**
  That request *was* the ask; asking again about its failure would ask the same
  broken bridge. While the bridge is down nothing is served at all.
- **What GitHub or the proxy answers after an allow**: an upstream 401 or 407, a
  redirect, another status, a refused CONNECT. The decision was audited; this is an
  outcome. The proxy audits its own CONNECT decisions.

- **What `http.server` refuses before the handler runs**: a request line over 64 KiB
  (414), a request line it cannot parse (400), too many or too long headers (431), a
  request line that never arrives. There is no repo to ask about, and no word to ask
  with; `Handler.log_error` logs each.

Each of these is a stdout line naming the client and why, and the path where one was
read.

**A redirect is not followed**, and that is an outcome rather than a refusal of the
service's own: the repo the control plane allowed is the one named in the request, and
the redirect target is another repo nobody was asked about. Following it would fetch
the unasked one; refusing it, with the new location named, is the allow's own limit.

## Refusal shapes: what git prints

Measured with git 2.47.3 (`NOTES.md`, "How git reads the git service's refusals"):

- **An advertisement** (`GET …/info/refs?service=<svc>`, for either service word) is
  refused with a 200 in `<svc>`'s advertisement content type holding one `ERR` pkt-line.
  git prints `fatal: remote error: <text>`, in protocol v0 and v2. A push is refused
  here, before it sends anything.
- **An upload-pack POST** is refused with a 200 `application/x-git-upload-pack-result`
  holding one `ERR` pkt-line, which git prints the same way. A 403 body on a POST is
  not printed at all (git says only `RPC failed; HTTP 403`), so this shape is the
  operator's decision of 2026-12-20: a lease that lapsed between a fetch's
  requests, an upstream 401 or redirect, or a refused CONNECT reads as the reason.
- **Everything else**, LFS included, is a 403 `text/plain` body. git prints the body of
  a 403 on `info/refs` as `remote: <text>`, but git-lfs shows only its generic
  "Authorization error" for a plain-text body; that is accepted, since no sandbox image
  ships git-lfs.

**Never a 401.** git answers a 401 by asking for credentials: a helper, or a prompt
that fails without a terminal. So an upstream 401 or 407 becomes a refusal saying the
repo does not exist, or is private and no token is configured for its owner.

## Upstream

- Through the egress proxy alone, at its `git-egress-net` pin, by address: on its
  `sandbox-net` address the proxy refuses this service whatever policy says
  (`proxies/egress/DESIGN.md` → "Clients refused whatever policy says"). CONNECT to
  github.com, then TLS with the system's CA bundle. The origin is a constant
  (`UPSTREAM_HOST`), not a setting.
- The path is built from the normal form alone, `/<owner>/<name>.git/…`, never from
  the client's path. Only git's request headers pass (`PASS_REQUEST`), never the
  client's `Authorization` or `Cookie`; the token for the repo's owner, where there is
  one, goes as GitHub's `x-access-token` basic credential.
- A request body is held whole, up to `GIT_BODY_MAX`: git chunks a body past its
  `http.postBuffer`, and the service decodes the chunking and sends a Content-Length.
  A gzipped body passes byte for byte with its `Content-Encoding`. The answer streams
  back as it arrives, never buffered whole, since a clone's pack can be far larger
  than the container's memory cap.

## The copy of the normaliser

The control plane authorises the repo it normalises (`policy._normalize_repo`), so
the repo fetched must be the same normal form or the two diverge: `Acme/Widgets.git`
must not be authorised as one repo and fetched as another. The service carries a copy
rather than importing it, because its image ships one stdlib file and the original
sits in a module that imports the control plane's store. `NormaliserParityTests` in
`tests/test_git_service.py` holds the two equal, case by case.

The ask carries the path as the client named it, not the normal form, and the control
plane normalises it itself: normalising is not idempotent (`x.git.git` is `x.git`
once and `x` twice), so sending the normal form would authorise one repo and fetch
another.
