# The git service — design

Git over smart HTTP for github.com, on `sandbox-net`: a fetch passes through, and a push
is received here, decided, and pushed on. Why it exists beside the egress
proxy, its two bridges and its client class are reasoning across components, in the
root `DESIGN.md` → "Git service — the governed git path". This file is what is the
service's own: what it serves, how it refuses, which refusals reach the audit, the push
half, and the copy of the repo normaliser. `app.py`'s module docstring has the routes.

## Asked, always: one auditor

Every request the handler reads is one `POST /git/authorize`, whatever it is. A
request the service serves (`info/refs` for either git service, or a POST to it, for a
repo on github.com) is asked as `git-upload-pack`, and only an allow goes further. A
push's two requests are asked so because each needs what a fetch needs: the
advertisement shows the repo's refs, and the pack may be a delta against them. That is
no grant to push. The push itself is a second question, on `POST /git/push`, asked by
the hook with every object in hand.

Every other request is refused here whatever the answer, and still asked,
with a service word that is never `git-upload-pack`: `git-receive-pack` for a push in
any form, `git-lfs` for a path under `info/lfs/`, and `none` for the rest (dumb
HTTP, another host, extra path segments, a percent-escape, a repo the normaliser
refuses, a wrong method or query, a malformed or oversized body). The control plane
denies any word but `git-upload-pack` and audits it with the repo, and raises no card
for it. A push the service refuses before `POST /git/push` could hear of it (no write
token, a body over the cap, an object that fails its check, a branch that has moved,
more changed paths than it can list) is asked the same way, as `git-receive-pack`. So
the control plane is the one auditor of decisions. The service's stdout lines are a log,
not a record, and its one audit stream carries outcomes: how each allowed push ended.

Not asked, and why:

- **Past a concurrency cap** (`GIT_CONCURRENCY_MAX`, and `GIT_PUSH_CONCURRENCY_MAX` for
  pushes). Asking takes a thread and a
  round trip to the control plane, which is what the cap is there to bound.
- **A bridge that is down, slow past `GIT_CONTROL_TIMEOUT`, or answers malformed.**
  That request *was* the ask; asking again about its failure would ask the same
  broken bridge. While the bridge is down nothing is served at all.
- **What GitHub or the proxy answers after an allow**: an upstream 401 or 407, a
  redirect, another status, a refused CONNECT, and the same to a push's refresh or
  lookup. The decision was audited; this is an outcome. The proxy audits its own CONNECT decisions.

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
  git prints `fatal: remote error: <text>`, in protocol v0 and v2.
- **An upload-pack POST** is refused with a 200 `application/x-git-upload-pack-result`
  holding one `ERR` pkt-line, which git prints the same way. A 403 body on a POST is
  not printed at all (git says only `RPC failed; HTTP 403`), so this shape is the
  operator's decision of 2026-12-20: a lease that lapsed between a fetch's
  requests, an upstream 401 or redirect, or a refused CONNECT reads as the reason.
- **A receive-pack POST** is refused with a 200 `application/x-git-receive-pack-result`
  holding one side-band packet on band 3, which git prints as `remote: <text>`; an `ERR`
  there is not printed. What git is still sending is then taken in for a while
  (`LINGER`), since closing on it would reset the connection and lose the message. A
  refusal from the hook, and git's own from its object checks, are ordinary
  receive-pack answers and print as `remote:` lines too.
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
- A fetch's path is built from the normal form alone, `/<owner>/<name>.git/…`, never from
  the client's path. Only git's request headers pass (`PASS_REQUEST`), never the
  client's `Authorization` or `Cookie`; the token for the repo's owner, where there is
  one, goes as GitHub's `x-access-token` basic credential.
- A request body is held whole, up to `GIT_BODY_MAX`: git chunks a body past its
  `http.postBuffer`, and the service decodes the chunking and sends a Content-Length.
  A gzipped body passes byte for byte with its `Content-Encoding`. The answer streams
  back as it arrives, never buffered whole, since a clone's pack can be far larger
  than the container's memory cap.

## The push half

`push.py`'s docstring has the steps. Why they are shaped so:

- **Stock git, not a parser of ours.** The pack is the agent's own bytes, parsed in the
  container that holds the write token. git's parser is better tested than one written
  here, and what bounds a bug in it is the object checks (`transfer.fsckObjects`), the size cap,
  the dropped capabilities and the token's own choice of repos.
- **A throwaway clone per push, over a mirror.** The clone borrows the mirror's objects,
  so a refused push leaves nothing behind and no refresh collides with a held push. The
  mirror's own git maintenance is off, since it could remove what a clone borrows. It
  holds SHA-1 objects, so a push to a SHA-256 repo is not supported: the refresh refuses
  it, before any question on `POST /git/push`. Fetches pass through and are not affected.
- **The hook asks GitHub, not the mirror,** for the branch's value and the default
  branch, just before it asks the control plane; the lease on the old SHA covers the
  wait after that. So a stale mirror can fail a push and never widen one. That is also what
  "new" rests on for a push rule, which allows a new task branch with no card
  (`control-plane/DESIGN.md`, "The push surface"): the hook refuses a branch GitHub
  already has before it asks, and a lease on all zeros lets GitHub create the ref only
  while it is absent. Of two creations at once one lands. The lease does
  not cover the default branch's name, which is not read again: a push already waiting
  when a repo admin makes its branch the default lands there if allowed. That is accepted.
- **The refusals are the hook's own too.** `main`, the default branch, anything but a
  branch, a deletion and several refs are refused after the control plane has heard,
  whatever it answered. It refuses the same (`holds._push_error`), and neither relies on
  the other, but for the default branch: its name is this service's word there.
- **A shallow clone's push is judged on the whole history,** which the mirror has. The
  hook drops the client's shallow boundary, so the card is the one a full clone's push
  would get. If the history cannot be completed, the push is refused before the
  question.
- **The changed paths are listed under a memory limit first,** and a push past it is
  refused before the question. The size cap on the body does not bound them, since a few
  trees that share subtrees can name millions of paths, and git holds every path before
  it prints one, so a limit on what the hook reads would come too late. The limit is on
  that listing (`_Hook.check_listable`) and not on the diffstat's own command, which
  reads file contents too.
- **A token is in one process's environment.** The read token goes to the refresh and
  the lookup, the write token to the push alone. git takes each as an extra header from
  configuration in its environment, never as an argument, and no redirect is followed,
  so neither can be sent to another host. Should GitHub repeat the token, or the
  credential made from it, both are replaced in what git prints before anything reads it
  (`push._git`), and in the redirect a fetch's refusal quotes (`shared.hide`). A fetch's
  200 answer is relayed unsearched, an `ERR` packet in it included: replacing text in a
  packet changes its length, so hiding it there would take a packet parser on every
  fetch. Branch names are shown as GitHub has them, there and in a push's advertisement.
- **The whole push has one time limit,** `PUSH_TIMEOUT`, and is killed with its children
  at it. `GIT_UPSTREAM_TIMEOUT` would not bound it, and the control plane calls a later
  result stalled.
- **An allow writes one result line,** whatever the push came to, on a stream the
  control plane drains (`append`). Its reason is fixed text: GitHub's words, which the
  repo's own hooks can choose, go to the agent and the log. The service does not start
  if it cannot create that file. There is no line when the service is stopped or killed
  between the allow and the push's end, or the file cannot be written then. The record
  keeps an allow with no result, whether or not the push landed, and the control plane
  reports the file stalled unless a later line arrives first
  (`control-plane/ingest.py`, `_check_growth`).
- **The client may be gone.** The service reads receive-pack to its end whether or not
  the agent's git is there, so an allow still pushes (root
  `DESIGN.md`, "Git service — the governed git path").

## The copy of the normaliser

The control plane authorises the repo it normalises (`policy._normalize_repo`), so
the repo fetched must be the same normal form or the two diverge: `Acme/Widgets.git`
must not be authorised as one repo and fetched as another. The service carries a copy
rather than importing it, because the original is in another image, in a module that
imports the control plane's store. `NormaliserParityTests` in
`tests/test_git_service.py` holds the two equal, case by case.

The ask carries the path as the client named it, not the normal form, and the control
plane normalises it itself: normalising is not idempotent (`x.git.git` is `x.git`
once and `x` twice), so sending the normal form would authorise one repo and fetch
another.
