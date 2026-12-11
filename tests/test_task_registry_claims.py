# SPDX-License-Identifier: Apache-2.0
"""The task registry's claims (``task-registry/claims.py`` and the claim moves in
``agent_moves.py`` and ``operator_moves.py``): which move takes which state, one holder,
the token, expiry and its sweep, the branch only the work has, the footprint and its
overlaps, the ready queue, which writes move a task's revision, and the claims that
lapsed or were broken with nothing after them. Each test gets a store of its own, and a clock it moves by hand."""
from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from _loader import load_task_registry
from test_task_registry_plans import DECISION, PLAN

reg = load_task_registry()
Refused = reg.taskdb.Refused
agent, op, reads, claims = reg.agent_moves, reg.operator_moves, reg.reads, reg.claims

ALICE = "claude-0b6f3a52-91d4-4c1e-a7e2-5d0c8e2f4b19"
BOB = "claude-7e21c9d0-3a5b-4f86-b0d4-c1e9a2f7d360"
START = 1_800_000_000.0


class _Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dockade-claims-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        previous = reg.taskdb.DB_PATH
        self.addCleanup(setattr, reg.taskdb, "DB_PATH", previous)
        reg.taskdb.DB_PATH = os.path.join(self.dir, "tasks.db")
        reg.taskdb.init()
        self.clock = START
        clock = mock.patch.object(claims, "now", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        op.add_repo("widgets")
        op.add_repo("gadgets")

    def open_task(self, title="A task", repo="widgets", **kw):
        return op.create(repo, title, "What to do.", "open", **kw)["task"]

    def work(self, task, who=ALICE, repo="widgets", branch="fix-widgets",
             footprint=(".",)):
        return agent.claim_work(who, repo, task, branch, list(footprint))

    def refine(self, task, who=ALICE, footprint=(".",)):
        return agent.claim_plan(who, "widgets", task, list(footprint))

    def proposal(self, title="A proposal"):
        return agent.propose(ALICE, "widgets", title, "What to do.")["task"]

    def history(self, task):
        return op.history(task)["history"]

    def revision(self, task):
        return reads.get_task(task)["revision"]

    def refused(self, fn, *args, **kw) -> Refused:
        with self.assertRaises(Refused) as caught:
            fn(*args, **kw)
        return caught.exception


class TakingTests(_Store):
    def test_a_claim_returns_its_token_once_and_shows_without_it(self):
        task = self.open_task()
        reply = self.work(task, footprint=["task-registry/"])
        self.assertEqual(reply["expires_at"], START + claims.CLAIM_SECONDS)
        got = reads.get_task(task)["claim"]
        self.assertEqual((got["holder"], got["branch"], got["footprint"], got["progress"]),
                         (ALICE, "fix-widgets", ["task-registry"], None))
        everything = repr(reads.get_task(task)) + repr(reads.list_tasks("widgets")) + \
            repr(op.history(task)["history"])
        self.assertNotIn(reply["token"], everything)
        self.assertNotIn(claims._hash(reply["token"]), everything)

    def test_a_deferred_or_closed_task_cannot_be_claimed(self):
        for state in ("deferred", "closed"):
            with self.subTest(state=state):
                task = op.create("widgets", "T", "B", state)["task"]
                self.assertEqual(self.refused(self.work, task).current, {"state": state})

    def test_one_holder_and_no_second_token_for_the_same_id(self):
        task = self.open_task()
        self.work(task)
        refusal = self.refused(self.work, task, who=BOB)
        self.assertEqual(refusal.current["holder"], ALICE)
        self.refused(self.work, task)

    def test_claiming_a_landing_task_reopens_it(self):
        task = self.open_task()
        token = self.work(task)["token"]
        agent.submit_work(ALICE, "widgets", task, token)
        self.assertEqual(reads.get_task(task)["state"], "landing")
        self.work(task, who=BOB)
        self.assertEqual(reads.get_task(task)["state"], "open")

    def test_no_claim_reopens_a_task_whose_decisions_are_unanswered(self):
        # Only the operator puts a refined task in landing; its plan's decisions still
        # wait on the operator's approve, which no claim makes.
        task = self.proposal()
        token = self.refine(task)["token"]
        agent.submit_plan(ALICE, "widgets", task, token, **PLAN, decisions=[DECISION])
        op.move(task, self.revision(task), "landing")
        refusal = self.refused(self.work, task, who=BOB)
        self.assertIn("approve", refusal.reason)
        self.assertIn("the operator moves it back to refined first", refusal.reason)
        got = reads.get_task(task)
        self.assertEqual((got["state"], got["claim"]), ("landing", None))

    def test_a_claim_to_do_the_work_names_a_branch_and_stays_in_its_repo(self):
        task = self.open_task()
        for bad in ("", "-x", "a..b", "a b", "a/", ".x", "x.lock", "a//b", None, 7):
            with self.subTest(branch=bad):
                self.refused(self.work, task, branch=bad)
        self.assertEqual(self.refused(self.work, task, repo="gadgets").current,
                         {"repo": "widgets"})
        self.refused(self.work, task, who="registry-4f2a91c0")
        self.assertIsNone(reads.get_task(task)["claim"])


class KindTests(_Store):
    """Each claim move takes its own states and refuses the other's, naming it."""

    def in_state(self, state):
        if state != "refined":
            return op.create("widgets", "T", "B", state)["task"]
        task = self.proposal()
        agent.submit_plan(ALICE, "widgets", task, self.refine(task)["token"],
                          "Approach.", ["src"], "Tests.", "None.", "Risks.", 1, "Passes.")
        return task

    def test_each_claim_move_takes_only_its_own_states(self):
        moves = {"claim_plan": lambda task: self.refine(task, who=BOB),
                 "claim_work": lambda task: self.work(task, who=BOB)}
        for move, take in moves.items():
            other = "claim_work" if move == "claim_plan" else "claim_plan"
            for state in reg.tasks.STATES:
                with self.subTest(move=move, state=state):
                    task = self.in_state(state)
                    into = claims.CLAIMED_INTO[move].get(state)
                    if into is not None:
                        take(task)
                        got = reads.get_task(task)
                        self.assertEqual((got["state"], got["claim"]["holder"]), (into, BOB))
                        self.assertEqual(self.history(task)[-1]["action"], move)
                        continue
                    refusal = self.refused(take, task)
                    self.assertEqual(refusal.current, {"state": state})
                    if state in claims.CLAIMED_INTO[other]:
                        self.assertIn(f"{other} one that is {state}", refusal.reason)
                    else:
                        self.assertIn("claim_plan takes", refusal.reason)
                        self.assertIn("claim_work takes", refusal.reason)
                    self.assertIsNone(reads.get_task(task)["claim"])

    def test_the_two_take_every_state_a_claim_can_be_in_and_nothing_twice(self):
        plan, work = (set(claims.CLAIMED_INTO[m]) for m in ("claim_plan", "claim_work"))
        self.assertEqual(plan & work, set())
        self.assertEqual(plan | work, {"proposed", "refined", "open", "landing"})


class RefineBranchTests(_Store):
    """A claim to refine a task lands nothing, so no reader is shown a branch for it."""

    def setUp(self):
        super().setUp()
        self.task = self.proposal()
        self.token = self.refine(self.task, footprint=["src"])["token"]

    def test_it_has_none_wherever_a_claim_is_read(self):
        self.assertIsNone(reads.get_task(self.task)["claim"]["branch"])
        [listed] = reads.list_tasks("widgets", state="proposed")["tasks"]
        self.assertIsNone(listed["claim"]["branch"])
        reply = self.work(self.open_task(), who=BOB, footprint=["src/keys.py"])
        self.assertEqual([(o["task"], o["branch"]) for o in reply["overlaps"]],
                         [(self.task, None)])

    def test_an_update_cannot_give_it_one(self):
        refusal = self.refused(agent.update, ALICE, "widgets", self.task, self.token,
                               progress="Drafting", branch="refine-it")
        self.assertIn("claim_work", refusal.reason)
        claim = reads.get_task(self.task)["claim"]
        self.assertEqual((claim["branch"], claim["progress"]), (None, None))
        agent.update(ALICE, "widgets", self.task, self.token, progress="Drafting")
        self.assertIsNone(reads.get_task(self.task)["claim"]["branch"])

    def test_no_history_row_of_it_has_a_branch_key(self):
        agent.update(ALICE, "widgets", self.task, self.token, progress="Drafting",
                     footprint=["src", "docs"])
        rows = self.history(self.task)[-2:]
        self.assertEqual([(h["action"], h["detail"]) for h in rows], [
            ("claim_plan", {"revision": 2, "before": "proposed", "footprint": ["src"]}),
            ("update", {"progress": "Drafting", "footprint": ["src", "docs"]})])

    def test_no_ending_of_it_records_a_branch(self):
        def hand_in(task, token):
            agent.submit_plan(ALICE, "widgets", task, token, "Approach.", ["src"],
                              "Tests.", "None.", "Risks.", 1, "Passes.")

        def lapse(task, token):
            self.clock += claims.CLAIM_SECONDS
            self.refine(task, who=BOB)

        endings = {
            "submit_plan": hand_in,
            "release": lambda task, token: agent.release(ALICE, "widgets", task, token),
            "lapse": lapse,
            "break_claim": lambda task, token: op.break_claim(task, self.revision(task)),
            "move": lambda task, token: op.move(task, self.revision(task), "deferred"),
        }
        for action, end in endings.items():
            with self.subTest(ending=action):
                task = self.proposal(action)
                end(task, self.refine(task)["token"])
                [row] = [h for h in self.history(task) if h["action"] == action]
                ended = row["detail"].get("ended_claim", row["detail"])
                self.assertEqual(ended["holder"], ALICE)
                self.assertNotIn("branch", ended)


class HolderTests(_Store):
    def setUp(self):
        super().setUp()
        self.task = self.open_task()
        self.token = self.work(self.task)["token"]

    def test_only_the_holder_with_the_token_writes_to_the_claim(self):
        self.refused(agent.update, ALICE, "widgets", self.task, "not-the-token")
        self.refused(agent.update, ALICE, "widgets", self.task, None)
        self.assertEqual(self.refused(agent.update, BOB, "widgets", self.task,
                                      self.token).current["holder"], ALICE)
        self.refused(agent.release, BOB, "widgets", self.task, self.token)
        self.refused(agent.update, ALICE, "gadgets", self.task, self.token)
        self.assertEqual(reads.get_task(self.task)["claim"]["holder"], ALICE)

    def test_an_update_renews_and_records_without_moving_the_revision(self):
        before = self.revision(self.task)
        self.clock += 3600
        reply = agent.update(ALICE, "widgets", self.task, self.token,
                             progress="Investigating", branch="widgets-fix")
        self.assertEqual(reply["expires_at"], self.clock + claims.CLAIM_SECONDS)
        self.assertEqual(reply["revision"], before)
        self.clock = START + claims.CLAIM_SECONDS + 1
        self.assertIsNotNone(reads.get_task(self.task)["claim"])
        claim = reads.get_task(self.task)["claim"]
        self.assertEqual((claim["progress"], claim["branch"]), ("Investigating", "widgets-fix"))
        agent.update(ALICE, "widgets", self.task, self.token)
        self.assertEqual(reads.get_task(self.task)["claim"]["progress"], "Investigating")
        self.assertEqual(self.revision(self.task), before)
        self.assertEqual([(h["action"], h["detail"]) for h in self.history(self.task)][-2:],
                         [("update", {"progress": "Investigating", "branch": "widgets-fix"}),
                          ("update", {})])

    def test_submit_work_send_back_and_release_end_the_claim(self):
        for move, state in ((agent.submit_work, "landing"), (agent.release, "open")):
            with self.subTest(move=move.__name__):
                task = self.open_task()
                token = self.work(task)["token"]
                move(ALICE, "widgets", task, token, note="Done here.")
                got = reads.get_task(task)
                self.assertEqual((got["state"], got["claim"]), (state, None))
                self.assertEqual(op.history(task)["history"][-1]["detail"]["note"], "Done here.")
                self.refused(agent.update, ALICE, "widgets", task, token)
        for empty in (None, "  "):
            with self.subTest(note=empty):
                self.refused(agent.send_back, ALICE, "widgets", self.task, self.token, empty)
        agent.send_back(ALICE, "widgets", self.task, self.token, "Which widgets?")
        self.assertEqual(reads.get_task(self.task)["state"], "proposed")

    def test_an_ending_records_the_branch_to_land(self):
        self.assertEqual(self.history(self.task)[-1]["detail"]["branch"], "fix-widgets")
        agent.update(ALICE, "widgets", self.task, self.token, branch="fix-widgets-2")
        agent.submit_work(ALICE, "widgets", self.task, self.token)
        last = self.history(self.task)[-1]["detail"]
        self.assertEqual((last["branch"], last["holder"]), ("fix-widgets-2", ALICE))

    def test_progress_and_notes_have_bounds(self):
        for bad in ("", "  ", "x" * (claims.PROGRESS_MAX + 1),
                    "x" + " " * claims.PROGRESS_MAX, 7):
            with self.subTest(progress=bad):
                self.refused(agent.update, ALICE, "widgets", self.task, self.token,
                             progress=bad)
        self.refused(agent.release, ALICE, "widgets", self.task, self.token,
                     note="x" * (reg.notes.NOTE_MAX + 1))
        self.assertIsNotNone(reads.get_task(self.task)["claim"])

    def test_taking_and_ending_a_claim_make_an_older_page_stale(self):
        task = self.open_task("Second")
        seen = self.revision(task)
        token = self.work(task)["token"]
        self.refused(op.move, task, seen, "deferred")
        seen = self.revision(task)
        agent.release(ALICE, "widgets", task, token)
        self.refused(op.move, task, seen, "deferred")


    def test_text_that_cannot_be_stored_is_refused(self):
        bad = "half " + "\ud800"
        self.refused(agent.update, ALICE, "widgets", self.task, self.token, progress=bad)
        self.refused(agent.update, ALICE, "widgets", self.task, self.token, footprint=[bad])
        self.refused(agent.update, ALICE, "widgets", self.task, bad)
        self.refused(agent.release, ALICE, "widgets", self.task, self.token, note=bad)
        self.refused(self.work, self.open_task(), footprint=[bad])
        self.assertIsNotNone(reads.get_task(self.task)["claim"])


class ExpiryTests(_Store):
    def test_a_lapsed_claim_is_not_held_and_its_holder_is_told(self):
        task = self.open_task()
        token = self.work(task)["token"]
        self.clock += claims.CLAIM_SECONDS
        got = reads.list_tasks("widgets")["tasks"][0]
        self.assertEqual((got["claim"], got["ready"]), (None, True))
        refusal = self.refused(agent.update, ALICE, "widgets", task, token)
        self.assertIn("lapsed", refusal.reason)
        self.assertEqual(refusal.current["holder"], None)

    def test_a_lapsed_claim_is_not_listed_as_held(self):
        task = self.open_task()
        self.work(task)
        self.assertEqual(reads.list_tasks("widgets", holder=ALICE)["total"], 1)
        self.clock += claims.CLAIM_SECONDS
        self.assertEqual(reads.list_tasks("widgets", holder=ALICE),
                         {"tasks": [], "total": 0})

    def test_a_holder_whose_task_left_open_is_told_its_state(self):
        task = self.open_task()
        token = self.work(task)["token"]
        op.move(task, self.revision(task), "deferred")
        refusal = self.refused(agent.update, ALICE, "widgets", task, token)
        self.assertIn("it is deferred", refusal.reason)
        self.assertNotIn("free", refusal.reason)

    def test_an_operator_move_records_a_lapse_it_finds(self):
        task = self.open_task()
        self.work(task)
        self.clock += claims.CLAIM_SECONDS + 1
        op.move(task, self.revision(task), "deferred")
        actions = [(h["author"], h["action"]) for h in op.history(task)["history"]]
        self.assertEqual(actions[-2:], [(reg.taskdb.REGISTRY, "lapse"),
                                        (reg.taskdb.OPERATOR, "move")])
        self.assertIsNone(op.history(task)["history"][-1]["detail"]["ended_claim"])

    def test_the_next_claim_sweeps_it_and_its_old_holder_learns_who_holds_now(self):
        task = self.open_task()
        token = self.work(task)["token"]
        before = self.revision(task)
        self.clock += claims.CLAIM_SECONDS + 1
        self.work(task, who=BOB)
        lapse = [h for h in op.history(task)["history"] if h["action"] == "lapse"]
        self.assertEqual([(h["author"], h["detail"]["holder"], h["detail"]["expired_at"])
                          for h in lapse],
                         [(reg.taskdb.REGISTRY, ALICE, START + claims.CLAIM_SECONDS)])
        self.assertEqual(self.revision(task), before + 2)
        refusal = self.refused(agent.update, ALICE, "widgets", task, token)
        self.assertEqual(refusal.current["holder"], BOB)

    def test_the_claim_length_must_be_a_positive_whole_number(self):
        self.assertEqual(claims._claim_seconds("60"), 60)
        self.assertEqual(claims._claim_seconds(str(claims._CLAIM_SECONDS_MAX)),
                         claims._CLAIM_SECONDS_MAX)
        for bad in ("0", "-5", "1.5", "", "four hours", str(claims._CLAIM_SECONDS_MAX + 1),
                    "9" * 401):
            with self.subTest(raw=bad), self.assertRaises(RuntimeError):
                claims._claim_seconds(bad)


class FootprintTests(_Store):
    def test_paths_are_normalized_and_kept_inside_the_repo(self):
        self.assertEqual(claims.footprint(["./a/b/", "a/b", "c/../d", "."]),
                         ["a/b", "d", "."])
        for bad in ([], (), ["/etc"], [".."], ["a/../../b"], [""], ["a\nb"], "a/b", [7],
                    ["x"] * (claims.FOOTPRINT_MAX + 1)):
            with self.subTest(paths=bad):
                self.refused(claims.footprint, bad)

    def test_an_overlap_is_reported_and_never_refused(self):
        first, second = self.open_task("First"), self.open_task("Second")
        third, elsewhere = self.open_task("Third"), self.open_task("Other", repo="gadgets")
        self.work(first, footprint=["control-plane", "README.md"])
        self.work(elsewhere, who=BOB, repo="gadgets", footprint=["control-plane"])
        reply = self.work(second, who=BOB, footprint=["control-plane/store.py", "docs"])
        self.assertEqual([(o["task"], o["holder"], o["paths"]) for o in reply["overlaps"]],
                         [(first, ALICE, ["control-plane"])])
        self.assertEqual(self.work(third, footprint=["Makefile"])["overlaps"], [])

    def test_an_update_reports_the_overlaps_of_the_new_footprint(self):
        first, second = self.open_task("First"), self.open_task("Second")
        self.work(first, footprint=["."])
        token = self.work(second, who=BOB, footprint=["a"])["token"]
        reply = agent.update(BOB, "widgets", second, token, footprint=["b"])
        self.assertEqual([o["task"] for o in reply["overlaps"]], [first])
        self.assertEqual(reads.get_task(second)["claim"]["footprint"], ["b"])

    def test_an_expired_claim_overlaps_nothing(self):
        first, second = self.open_task("First"), self.open_task("Second")
        self.work(first, footprint=["a"])
        self.clock += 60
        token = self.work(second, who=BOB, footprint=["b"])["token"]
        self.clock = START + claims.CLAIM_SECONDS
        reply = agent.update(BOB, "widgets", second, token, footprint=["a"])
        self.assertEqual(reply["overlaps"], [])

    def test_an_update_without_a_footprint_reports_the_held_ones_overlaps(self):
        first, second = self.open_task("First"), self.open_task("Second")
        token = self.work(first, footprint=["a"])["token"]
        self.work(second, who=BOB, footprint=["a/b"])
        reply = agent.update(ALICE, "widgets", first, token, progress="Still on it")
        self.assertEqual([o["task"] for o in reply["overlaps"]], [second])


class ReadyQueueTests(_Store):
    def test_ready_is_open_unclaimed_and_unblocked(self):
        blocker = self.open_task("Blocker")
        waiting = self.open_task("Waiting", blocked_by=[blocker])
        claimed = self.open_task("Claimed")
        self.work(claimed)
        free = self.open_task("Free")
        ready = {t["id"]: t["ready"] for t in reads.list_tasks("widgets")["tasks"]}
        self.assertEqual(ready, {blocker: True, waiting: False, claimed: False, free: True})

    def test_a_blocked_task_can_still_be_claimed_and_says_by_what(self):
        blocker = self.open_task("Blocker")
        waiting = self.open_task("Waiting", blocked_by=[blocker])
        reply = self.work(waiting)
        self.assertEqual([b["id"] for b in reply["open_blockers"]], [blocker])

    def test_an_agent_finds_its_own_claims(self):
        mine, theirs = self.open_task("Mine"), self.open_task("Theirs")
        self.open_task("Nobody's")
        self.work(mine)
        self.work(theirs, who=BOB)
        self.assertEqual([t["id"] for t in
                          reads.list_tasks("widgets", holder=ALICE)["tasks"]], [mine])


class OperatorTests(_Store):
    def test_the_operator_breaks_a_claim_as_of_what_the_page_showed(self):
        task = self.open_task()
        token = self.work(task)["token"]
        self.refused(op.break_claim, task, 1)
        op.break_claim(task, self.revision(task))
        self.assertIsNone(reads.get_task(task)["claim"])
        last = op.history(task)["history"][-1]
        self.assertEqual((last["author"], last["action"], last["detail"]["holder"]),
                         (reg.taskdb.OPERATOR, "break_claim", ALICE))
        self.refused(agent.update, ALICE, "widgets", task, token)
        self.refused(op.break_claim, task, self.revision(task))

    def test_a_stale_page_is_told_who_holds_the_task_now(self):
        task = self.open_task()
        self.work(task)
        seen = self.revision(task)
        self.clock += claims.CLAIM_SECONDS
        self.work(task, who=BOB)
        refusal = self.refused(op.break_claim, task, seen)
        self.assertEqual(refusal.current["claim"]["holder"], BOB)
        self.assertEqual(refusal.current, reads.get_task(task))

    def test_a_move_off_open_ends_the_claim(self):
        for state in ("landing", "deferred", "closed", "proposed"):
            with self.subTest(state=state):
                task = self.open_task()
                token = self.work(task)["token"]
                op.move(task, self.revision(task), state)
                self.assertIsNone(reads.get_task(task)["claim"])
                self.assertEqual(op.history(task)["history"][-1]["detail"]["ended_claim"],
                                 {"holder": ALICE, "branch": "fix-widgets",
                                  "footprint": ["."]})
                self.refused(agent.update, ALICE, "widgets", task, token)

    def test_a_move_to_open_keeps_the_claim(self):
        task = self.open_task()
        self.work(task)
        op.move(task, self.revision(task), "open")
        self.assertEqual(reads.get_task(task)["claim"]["holder"], ALICE)


class LapsedTests(_Store):
    """``claims.lapsed``, through ``reads.lapsed_claims``: the claims that lapsed or were
    broken with nothing after them, by real moves; and the operator's read of them with
    the live claims (``operator_moves.all_claims``)."""

    def setUp(self):
        super().setUp()
        # A history row's clock too: a break is dated by its row.
        self.enterContext(mock.patch.object(time, "time", lambda: self.clock))

    def ran_out(self, task=None, who=ALICE, repo="widgets"):
        """``task``, or a new open one, with a work claim that has just expired."""
        task = self.open_task(repo=repo) if task is None else task
        self.clock = self.work(task, who=who, repo=repo)["expires_at"]
        return task

    def sweep(self):
        with reg.taskdb.writing() as conn:
            claims.sweep(conn)

    def listed(self, repo=None):
        return {c["task"]: c for c in reads.lapsed_claims(repo)}

    def test_a_lapse_is_listed_from_its_expiry_for_one_window(self):
        task = self.open_task()
        expires = self.work(task)["expires_at"]
        self.clock = expires - 1
        self.assertEqual(self.listed(), {})
        self.clock = expires
        self.assertEqual(self.listed(), {task: {
            "task": task, "repo": "widgets", "title": "A task", "state": "open",
            "holder": ALICE, "phase": "work", "branch": "fix-widgets", "progress": None,
            "lapsed_at": expires, "ended": "lapsed"}})
        self.clock = expires + claims.LAPSED_SECONDS - 1
        self.assertEqual(list(self.listed()), [task])
        self.clock = expires + claims.LAPSED_SECONDS
        self.assertEqual(self.listed(), {})

    def test_a_lapse_swept_late_is_dated_by_its_expiry(self):
        task = self.ran_out()
        expires = self.clock
        self.clock += 24 * 3600
        self.sweep()
        self.assertEqual(self.history(task)[-1]["action"], "lapse")
        self.assertEqual(self.listed()[task]["lapsed_at"], expires)
        self.clock = expires + claims.LAPSED_SECONDS - 1
        self.assertEqual(list(self.listed()), [task])
        self.clock = expires + claims.LAPSED_SECONDS
        self.assertEqual(self.listed(), {})

    def test_a_lapse_swept_after_its_window_is_not_listed(self):
        task = self.ran_out()
        self.clock += claims.LAPSED_SECONDS
        self.sweep()
        self.assertEqual(self.history(task)[-1]["action"], "lapse")
        self.assertEqual(self.listed(), {})

    def test_whatever_follows_a_lapse_takes_it_off_the_list(self):
        def again(task):
            return self.work(task, who=BOB)["token"]

        def plan_again(task):
            agent.submit_plan(BOB, "widgets", task, self.refine(task, who=BOB)["token"],
                              **PLAN)

        def defer_and_reopen(task):
            for state in ("deferred", "open"):
                op.move(task, self.revision(task), state)

        follows = {
            "a new claim": again,
            "submit_work": lambda t: agent.submit_work(BOB, "widgets", t, again(t)),
            "release": lambda t: agent.release(BOB, "widgets", t, again(t)),
            "send_back": lambda t: agent.send_back(BOB, "widgets", t, again(t), "Unclear."),
            "close": lambda t: op.move(t, self.revision(t), "closed"),
            "defer and reopen": defer_and_reopen,
        }
        for name, follow in follows.items():
            for swept in (False, True):
                with self.subTest(follow=name, swept=swept):
                    task = self.ran_out()
                    if swept:
                        self.sweep()
                    self.assertEqual(self.listed()[task]["ended"], "lapsed")
                    follow(task)
                    self.assertNotIn(task, self.listed())
        with self.subTest(follow="submit_plan"):
            task = self.proposal()
            self.clock = self.refine(task)["expires_at"]
            self.assertIn(task, self.listed())
            plan_again(task)
            self.assertNotIn(task, self.listed())

    def test_a_claim_broken_after_a_lapse_is_listed_as_broken(self):
        task = self.ran_out()
        self.work(task, who=BOB)
        self.clock += 60
        op.break_claim(task, self.revision(task))
        got = self.listed()[task]
        self.assertEqual((got["holder"], got["ended"], got["lapsed_at"]),
                         (BOB, "broken", self.clock))

    def test_a_broken_claim_is_listed_for_one_window_from_the_break(self):
        task = self.open_task()
        self.work(task)
        broke = self.clock = self.clock + 60
        op.break_claim(task, self.revision(task))
        self.assertEqual(self.listed()[task]["ended"], "broken")
        self.clock = broke + claims.LAPSED_SECONDS - 1
        self.assertIn(task, self.listed())
        self.clock = broke + claims.LAPSED_SECONDS
        self.assertEqual(self.listed(), {})

    def test_a_write_that_ends_no_claim_and_keeps_the_state_leaves_it_listed(self):
        parent = self.open_task("Parent")
        writes = {
            "a move to the same state": lambda t: op.move(t, self.revision(t), "open"),
            "an edit": lambda t: op.edit(t, self.revision(t), title="Renamed"),
            "a note": lambda t: agent.add_note(BOB, "widgets", t, "Still on it?"),
            "a reparent": lambda t: op.reparent(t, self.revision(t), parent),
        }
        for name, write in writes.items():
            with self.subTest(write=name):
                task = self.ran_out()
                self.sweep()
                write(task)
                self.assertEqual(self.listed()[task]["ended"], "lapsed")

    def test_the_progress_is_the_lapsed_claims_own_last(self):
        task = self.open_task()
        token = self.work(task)["token"]
        agent.update(ALICE, "widgets", task, token, progress="Half done")
        agent.update(ALICE, "widgets", task, token)  # a renewal, which says nothing
        self.clock = reads.get_task(task)["claim"]["expires_at"]
        self.assertEqual(self.listed()[task]["progress"], "Half done")
        self.sweep()
        self.assertEqual(self.listed()[task]["progress"], "Half done")
        # The next claim's lapse is listed with its own progress, none, never this one.
        self.ran_out(task, who=BOB)
        self.sweep()
        self.assertEqual((self.listed()[task]["holder"], self.listed()[task]["progress"]),
                         (BOB, None))

    def test_a_claim_to_refine_is_listed_with_no_branch(self):
        task = self.proposal()
        self.clock = self.refine(task)["expires_at"]
        for swept in (False, True):
            if swept:
                self.sweep()
            with self.subTest(swept=swept):
                got = self.listed()[task]
                self.assertEqual((got["state"], got["phase"], got["branch"]),
                                 ("proposed", "refine", None))

    def test_one_repo_or_every_repo_newest_first(self):
        swept = {repo: self.ran_out(repo=repo) for repo in ("widgets", "gadgets")}
        self.sweep()
        unswept = {repo: self.ran_out(repo=repo) for repo in ("widgets", "gadgets")}
        self.assertEqual([c["task"] for c in reads.lapsed_claims()],
                         [unswept["gadgets"], unswept["widgets"], swept["gadgets"],
                          swept["widgets"]])
        for repo in ("widgets", "gadgets"):
            with self.subTest(repo=repo):
                self.assertEqual(list(self.listed(repo)), [unswept[repo], swept[repo]])
        self.assertIsInstance(self.refused(reads.lapsed_claims, "nowhere"),
                              reg.taskdb.Missing)

    def test_the_operators_read_lists_the_live_claims_newest_first_and_the_lapsed(self):
        ran_out = self.ran_out()
        refining = self.proposal()
        self.refine(refining, footprint=["docs"])
        self.clock += 60
        working = self.open_task("Elsewhere", repo="gadgets")
        token = self.work(working, who=BOB, repo="gadgets", footprint=["src"])["token"]
        agent.update(BOB, "gadgets", working, token, progress="Tests next")
        got = op.all_claims()
        self.assertEqual(got["live"], [
            {"task": working, "repo": "gadgets", "title": "Elsewhere", "state": "open",
             "holder": BOB, "phase": "work", "branch": "fix-widgets",
             "progress": "Tests next", "footprint": ["src"], "claimed_at": self.clock,
             "expires_at": self.clock + claims.CLAIM_SECONDS},
            {"task": refining, "repo": "widgets", "title": "A proposal",
             "state": "proposed", "holder": ALICE, "phase": "refine", "branch": None,
             "progress": None, "footprint": ["docs"], "claimed_at": self.clock - 60,
             "expires_at": self.clock - 60 + claims.CLAIM_SECONDS}])
        self.assertEqual(got["lapsed"], reads.lapsed_claims())
        self.assertEqual([c["task"] for c in got["lapsed"]], [ran_out])
        self.assertEqual(op.all_claims("gadgets"), {"live": got["live"][:1], "lapsed": []})
        self.assertIsInstance(self.refused(op.all_claims, "nowhere"), reg.taskdb.Missing)

    def test_an_expired_claim_nobody_swept_is_lapsed_not_live(self):
        task = self.ran_out()
        got = op.all_claims()
        self.assertEqual(([c["task"] for c in got["live"]],
                          [c["task"] for c in got["lapsed"]]), ([], [task]))


if __name__ == "__main__":
    unittest.main()
