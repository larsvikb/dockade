<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing

Contributions are welcome — fixes, features, documentation, and disagreement with
decisions already made. Fork, branch, run `make check`, open a pull request.

Two things to read first, because they will save you the most time:

- **[`SECURITY.md`](SECURITY.md) if you found a way across the boundary.** That is a
  private report, not a pull request. It also lists the weaknesses that are already
  known — accepted or still open — which is worth a look before you spend time on one.
- **[`AGENTS.md`](AGENTS.md) → *Invariants — never violate*.** This is a security
  boundary, so a handful of properties are not up for trade against convenience. A
  change that crosses one gets declined however good the rest of it is, and the list
  is short enough to read in a minute.

Everything else here is mechanics.

## Setting up

Every launch needs **Docker** (the oldest supported engine is in README.md,
"Quickstart") and `bash`: the launchers (`./run-claude-sandbox.sh` and
its siblings) are bash scripts and need no make. Running the project through make
(`make up`, `make check`) also needs **GNU make 3.82 or later**: the Makefile sets
`.ONESHELL` and `.SHELLFLAGS`, which make 3.81, still macOS's stock make, ignores without
a word, so the Makefile refuses up front every target except `claude`, `opencode` and
`agy`. Without make 3.82, bring up the shared stack using the by-hand `mkdir` and
`docker compose` commands in README.md, "Quickstart" step 1 (which do not replace
`make secrets-unlock up` for an encrypted store), or run a tier-1 sandbox standalone. A
launch with an operator image layer (`~/.config/dockade/<tier>/Dockerfile`; README.md,
"Your own tools in the image") also needs `bash` 4 or later and the GNU userland the gate
paragraph below names: the layer's manifest is built with GNU `find`'s `-printf`, which
BSD `find` lacks, and refuses to build without `sha256sum`.

For the full gate you also want `shellcheck`, `hadolint`, `ruff`, `yamllint`, `node`,
`git`, `python3`, `jq`, `gitleaks` and `age` (which provides `age-keygen` too). You do not have to
install them: every linter stage and test that needs one **skips** when its tool is
absent, so a partial toolchain still runs the checks it can. CI provides all of them and
refuses to skip (see below). The gate also assumes `bash` 4 or later and a GNU userland
(`grep`, `sed`, `awk`, `find`, `tar`, `sha256sum` and the like); parts of it call these
without a lookup, so a missing or older one can fail the gate even outside strict mode,
while the tests that look one up skip like the tools above.

```bash
# These need GNU make 3.82 or later except `make claude` (see above).
make help          # every target, with a one-line description
make check         # the gate: linters + consistency guards + unit tests + image builds and refusals
make up            # bring up the shared infra (every compose service without a profile)
make claude        # launch a tier-1 sandbox in the current directory
```

## The gate

**`make check` is the whole verdict.** CI runs the same targets rather than
reimplementing them, so a red run reproduces locally — with two differences that
matter. The first is strictness:

```bash
make check-strict   # the same targets CI runs, with a MISSING TOOL a failure not a skip
```

Use `check-strict` before opening a pull request if you have the full toolchain. The
strictness exists because a runner without `hadolint` would print `SKIP hadolint` and
pass green, verifying less than the badge claims with nothing saying so.

The second is the interpreter. CI runs the tests on the Python minor the service images
are built on (the `checks` job's `PYTHON_VERSION`), so a test that depends on the minor
can fail there and pass on a local `python3` of another one. A job of its own,
`egress-addon`, runs the egress addon's tests again on the Python the proxy's image
ships, which may be another minor (`MITMPROXY_PYTHON` in `proxies/egress/Dockerfile`). To
reproduce its failure, run `make test-egress-addon` with a `python3` of that minor first
on `PATH`.

Two stages are worth knowing about in advance, because they fail for reasons that are
not about your code being wrong:

- **`consistency`** — repo-spanning guards that have no other home: the firewall
  allowlist must be a subset of the control-plane policy seed, the inference server's
  context window must exceed the client's by a measured margin, the launchers must be
  executable *in the git index* (not just on disk — a bind mount with
  `core.fileMode=false` hides that, and it has shipped a broken clone before), and the
  sandbox must have no path to the control plane.
- **`verify-build`** — builds every image, then starts each service image on every bad
  setting in `tests/_refusal_cases.py` and expects it to exit with its guard's message
  (`make check-refusals` does that alone). Last, it runs `tests/_egress_tunnel.py` in the
  egress proxy's image (`make check-egress-tunnel` alone): real clients against the real
  mitmproxy, which the unit tests stub. Skipped automatically when Docker is
  unavailable, so a green local run does not always mean CI will agree. A new setting
  read through a checked reader fails `tests/test_refusal_cases.py` until it has a case.
  The test asks for one case per setting: a setting's further refusals, and any raised
  outside those readers, need their cases added by hand.

## Tests

`tests/` is **dependency-free on purpose**: plain `unittest`, no pip installs, no
fixtures library, no test runner. `fastapi` and `pydantic` are stubbed
(`tests/_loader.py`) so the control plane imports without them. Please keep it that
way — the suite runs anywhere `python3` does, including inside the sandbox image,
and that property is worth more than the convenience of any given library.

**A new test should fail if you break the thing it names.** Obvious, and easy to get
wrong: the habit here is to check it rather than assume it — break the behaviour
deliberately, watch the suite go red, restore. Several tests exist *because* that
found a gap, including a payload that changed shape while the whole suite stayed green
and a dismiss button that could silently send the wrong number.

Breaking the whole behaviour is the coarse check. The finer one changes a single thing
the change adds — a constant, an early exit, an entry in a list — and catches tests that
only bound the output: a substring, a length ceiling, or a case that never reaches
the line. Where the output is fixed, assert all of it.

Three things learned the hard way if you script it. Restore from a **copy of the working
tree**, never `git checkout --` — that reverts to `HEAD` and eats uncommitted work.
Confirm each mutation actually applied; one that silently fails to match its
pattern reports a reassuring "caught" while testing nothing. And **delete every
`__pycache__` before each mutant and once more after restoring the source, and run
each mutant with `PYTHONDONTWRITEBYTECODE=1`** (unlike `-B`, it reaches every child
that inherits the environment, but not one started with `-I` or `-E`, and the suite
starts one that writes a cache mid-run), since a cached `.pyc` can run in place of the
mutant: NOTES.md, "A cached `.pyc` can stand in for a mutant, and `-B` alone does not
stop it". Delete with a command no `rm` alias can skip, run from the root of the
checkout or clone (`find` runs `rm` itself, so no alias applies, and the prune keeps
other sessions' worktrees out):

```sh
find . -path ./.claude/worktrees -prune -o -name __pycache__ -prune -exec rm -rf {} +
```

and confirm that this prints nothing:

```sh
find . -path ./.claude/worktrees -prune -o -name __pycache__ -prune -print
```

A mutant can also remove the checks that keep a test contained, so give each test
process a mutant runs — and the unmutated baseline first — its own temporary directory,
a file-size limit and a timeout, in the same command as `PYTHONDONTWRITEBYTECODE=1`
(the `__pycache__` deletes stay). Create the directory explicitly with
`mktemp -d -p /tmp` (or `mktemp -d` before any `TMPDIR` is exported) so it lands beside
any clone in `/tmp` rather than inside a checkout or clone — a reviewer's
clone is `D/repo`, inside a `mktemp -d` parent `D`, and `.claude/agents/implementer.md`
creates no temporary directory — and pass it as `TMPDIR`; it must exist, since Python's
`tempfile` silently falls back to `/tmp` for a missing directory, and it must be
outside the clone, since
`tests/test_suite_layout.py`'s `test_a_directory_git_cannot_read_fails` fails when git
finds the clone around the temp directory. Delete it afterwards with `command rm -rf`
(so no `rm` alias can skip it) in a step that runs whatever the bounded command's exit
status, so a failing or timed-out run is cleaned up too. Run the covering tests — not
the whole suite — under `timeout -k 10 120` with stdin from `/dev/null` and
`prlimit --fsize=104857600 --` (100 MiB; `prlimit` is Linux `util-linux`, with
`ulimit -f` in a subshell as the fallback elsewhere): a single runaway file fails with
`OSError` [Errno 27] (a non-Python child gets `SIGXFSZ`) instead of growing until the
disk fills, though the limit is per file and does not cap total bytes across many files,
which the timeout bounds by time. The unmutated covering tests must pass under the same
bounds first, or every mutant counts as caught.

Behaviour that touches the DOM — `start()` in `control-plane-ui/app.js`, and the DOM
half of a surface's own module, which `start()` mounts — runs only in a browser, so it
is not in `make test`. The approval page's cards, approvals stream, favicon lamp, title,
tab badges, saturation banner, stale vs failed list views, overtaken reads, desktop
notification and the decisions' outage line and rows, and the tasks page's layout and
navigation, have expected-value tests in a browser, `make ui-test`
(`tests/ui-harness/approval.test.js`, `tests/ui-harness/failing-state.test.js`,
`tests/ui-harness/tasks.test.js`). Those answer the page from a fake;
`tests/ui-harness/real-backend.test.js`, in the same target, runs the approval page's
approve, deny and pin on the real control plane and UI server.
Elsewhere, where a mistake would be silent, the convention is a **source-level
guard** — a test that reads that module and asserts the call site looks right. There
are several to copy from.

## Commits

Subject line in the imperative, describing what the change does to the system:
`Collapse duplicate holds onto one card`, not `fixed grouping`.

The body is where this repo differs from most. **It carries the reasoning** — why the
change is right, what was considered and rejected, and, for a bug fix, how the bug was
found. Commit messages here are frequently long, and that is deliberate: a commit is
dated and immutable, so it is the one place a narrative cannot rot. `git log` is the
best explanation of several decisions in this codebase.

There is no `Fixes #123` requirement and no commit-message linter. Read a few recent
commits and match the register.

**Where prose belongs** is a decision with four other answers besides the commit
message — code comment, `DESIGN.md`, `NOTES.md`, `AGENTS.md` — and picking wrong is
how documents rot. [`AGENTS.md`](AGENTS.md) → *Where writing goes* has the table and
the test to apply; it is not restated here, because a second copy would be the exact
failure it warns about.

## Pull requests

- **Squash-merged.** Your branch's history does not need to be clean; the merged
  commit message does. Write the pull-request description as though it were that
  commit message, because it becomes one.
- **`make check` green.** If a check is wrong rather than your change, say so in the
  description and fix the check in the same PR.
- **Touching the boundary?** Run `make check-boundary` before and after. It stands the
  infra up, launches a throwaway tier-1 sandbox and runs `boundary-check.sh` inside it,
  exiting non-zero on any violation — a regression baseline, not a demo. If
  `~/.config/dockade/claude/Dockerfile` exists on the machine, it builds and checks that
  overlay image instead (and may ask on a changed build context, or require
  `SANDBOX_OVERLAY_ALLOW` off a terminal). It keeps your
  volumes, but infra whose image changed is recreated, and the throwaway sandbox's boot
  rewrites the config volume running sessions share, as launching another session
  would. CI runs the same target, so a boundary regression fails the PR. Use
  `make boundary` instead when you already have a sandbox running, or to check tier 2
  (whose probes need the local model server up).
- **New source file?** Add an `SPDX-License-Identifier: Apache-2.0` header in the
  first three lines, so licence scanners never have to parse `LICENSE`.
  `make consistency` enforces this for the file types where it applies — scripts,
  Python, JS, HTML, Dockerfiles, both compose files and the example of a server
  outside the catalogue, the Makefile and the workflow. Not for JSON,
  which has no comment syntax, nor for markdown, linter configs or the baked
  dotfiles, which are settings and data rather than works.
- **Adding a recurring workflow?** Make it a skill or a `make` target rather than a
  README paragraph. The paved road is supposed to be paved.

## Licensing, and no CLA

Apache-2.0, and **there is no CLA and no DCO to sign.** Section 5 of the licence
already places anything you deliberately submit under the same terms, so a separate
agreement would add friction without protecting anyone. You keep your copyright.

## AI-assisted contributions

Welcome, and used heavily here — by convention, agent-written commits in this repo carry
a `Co-Authored-By` trailer for the model that helped write them. It would be strange for
a project *about* running coding agents to be squeamish about it.

Two expectations, neither of them onerous:

- **Say so**, with a `Co-Authored-By` trailer or a line in the pull request. Not for
  purity; a reviewer reads a generated diff differently, and being told is faster than
  guessing.
- **Understand what you are submitting.** You are the author of the pull request and
  the person who will be asked why a decision was made. "The model wrote it" is not an
  answer to a review comment, and on a security boundary it is a bad one.

## Maintenance reality

One maintainer, unfunded, working on this in free time. Reviews are best-effort and
may be slow; nothing is being ignored on purpose. A nudge on a quiet thread is fine.

There are **no releases, no tags and no published images** — fixes land on `main` and
everyone pulls. So there is nothing to backport and no version to target: branch from
`main`, and that is the only branch that means anything.
