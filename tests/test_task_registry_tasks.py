# SPDX-License-Identifier: Apache-2.0
"""The task registry's store: the repo list, tasks and their states, how tasks relate
(parent, blockers), and who may make which write (``task-registry/agent_moves.py``,
``operator_moves.py``). Each test gets a store of its own in a temp dir."""
from __future__ import annotations

import ast
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

from _loader import ROOT, load_task_registry

reg = load_task_registry()
Refused = reg.taskdb.Refused
agent, op, reads = reg.agent_moves, reg.operator_moves, reg.reads

ALICE = "claude-0b6f3a52-91d4-4c1e-a7e2-5d0c8e2f4b19"
BOB = "claude-7e21c9d0-3a5b-4f86-b0d4-c1e9a2f7d360"

#: `claims` as v1 and v2 made it, when every claim named a branch.
_V2_CLAIMS = """CREATE TABLE claims (
    task_id INTEGER PRIMARY KEY REFERENCES tasks(id), holder TEXT NOT NULL,
    branch TEXT NOT NULL, token_hash TEXT NOT NULL, footprint TEXT NOT NULL,
    progress TEXT, claimed_at REAL NOT NULL, expires_at REAL NOT NULL);"""


#: The tables v4 added, in an order they can be dropped in.
V4_TABLES = ("answer_options", "answers", "decision_options", "decisions")


def as_version(path: str, version: int) -> None:
    """Take the store at ``path`` back to ``version``, 3 or older: no decision tables;
    below 3 its claims in the table as it was then, a claim to refine with the branch
    its refiner had to invent; and below 2 no plan tables."""
    script = "".join(f"DROP TABLE {t};" for t in V4_TABLES)
    if version < 3:
        script += ("ALTER TABLE claims RENAME TO claims_v3;"  # noqa: S608 (fixed text)
                   + _V2_CLAIMS
                   + "INSERT INTO claims SELECT task_id, holder, "
                     "COALESCE(branch, 'invented'), token_hash, footprint, progress, "
                     "claimed_at, expires_at FROM claims_v3; DROP TABLE claims_v3;")
    if version < 2:
        script += "DROP TABLE plan_paths; DROP TABLE plans;"
    conn = sqlite3.connect(path)
    try:
        conn.executescript(script + f"PRAGMA user_version = {version};")
    finally:
        conn.close()


class _Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dockade-tasks-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        previous = reg.taskdb.DB_PATH
        self.addCleanup(setattr, reg.taskdb, "DB_PATH", previous)
        reg.taskdb.DB_PATH = os.path.join(self.dir, "tasks.db")
        reg.taskdb.init()
        op.add_repo("widgets", "github.com/acme/widgets")
        op.add_repo("gadgets")

    def propose(self, title="A task", repo="widgets", who=ALICE, **kw):
        return agent.propose(who, repo, title, "What to do.", **kw)["task"]

    def open_task(self, title="A task", repo="widgets", **kw):
        return op.create(repo, title, "What to do.", "open", **kw)["task"]

    def refine(self, task, repo="widgets", who=ALICE):
        token = agent.claim_plan(who, repo, task, ["."])["token"]
        return agent.submit_plan(
            who, repo, task, token, approach="A.", footprint=["src"], tests="T.",
            out_of_scope="None.", risks="R.", review_rounds=1,
            review_verdict="Passes.")["revision"]

    def revision(self, task):
        return reads.get_task(task)["revision"]

    def refused(self, fn, *args, **kw) -> Refused:
        with self.assertRaises(Refused) as caught:
            fn(*args, **kw)
        return caught.exception


class AgentIdTests(unittest.TestCase):
    def test_a_kind_and_a_session_id_is_an_agent(self):
        for good in (ALICE, "opencode-ses_4f2a91c0", "aider-4f2a91c0"):
            with self.subTest(agent=good):
                self.assertEqual(reg.taskdb.check_agent(good), good)

    def test_anything_else_is_refused(self):
        for bad in ("", "operator", "claude", "claude-", "claude-abc", "-4f2a91c0",
                    "Claude-4f2a91c0", "claude 4f2a91c0", "claude-4f2a91c0\n", None, 7,
                    [ALICE]):
            with self.subTest(agent=bad), self.assertRaises(Refused):
                reg.taskdb.check_agent(bad)

    def test_no_agent_can_pass_as_the_operator(self):
        with self.assertRaises(Refused):
            reg.taskdb.check_agent("operator-4f2a91c0")


class RepoListTests(_Store):
    def test_an_unknown_repo_is_refused_with_the_known_names(self):
        refusal = self.refused(self.propose, repo="gizmos")
        self.assertEqual(refusal.current, {"repos": ["gadgets", "widgets"]})

    def test_a_repo_name_is_added_once(self):
        self.refused(op.add_repo, "widgets")

    def test_a_repo_name_and_remote_have_a_shape(self):
        for bad in ("", "Widgets", "-widgets", "wid gets", "acme/widgets"):
            with self.subTest(name=bad):
                self.refused(op.add_repo, bad)
        for bad in ("widgets", "https://github.com/acme/widgets", "github.com/acme widgets"):
            with self.subTest(remote=bad):
                self.refused(op.set_remote, "gadgets", bad)
        for bad in ("github.com/acme", "github.com/../widgets", "../acme/widgets",
                    "github.com/acme/./widgets", "a/b/c/d/e/f"):
            with self.subTest(remote=bad):
                self.refused(op.set_remote, "gadgets", bad)
        op.set_remote("gadgets", "gitlab.com/acme/tools/gadgets")

    def test_a_rename_carries_the_tasks_and_retires_the_old_name(self):
        task = self.propose()
        op.rename_repo("widgets", "sprockets")
        self.assertEqual(reads.get_task(task)["repo"], "sprockets")
        self.refused(self.propose, repo="widgets")
        self.refused(op.rename_repo, "sprockets", "gadgets")

    def test_a_retired_repo_keeps_its_tasks_and_takes_no_new_one(self):
        task = self.propose()
        op.retire_repo("widgets")
        self.refused(self.propose)
        self.refused(op.create, "widgets", "T", "B", "open")
        self.assertEqual([t["id"] for t in reads.list_tasks("widgets", None)["tasks"]], [task])
        op.retire_repo("widgets", retired=False)
        self.propose()

    def test_retiring_takes_true_or_false_only(self):
        self.assertIn("retired is true or false",
                      self.refused(op.retire_repo, "widgets", retired="false").reason)
        self.propose()

    def test_the_repo_list_reads_back(self):
        op.retire_repo("gadgets")
        self.assertEqual(reads.repos(), [
            {"name": "gadgets", "remote": None, "retired": True},
            {"name": "widgets", "remote": "github.com/acme/widgets", "retired": False}])


class ProposeTests(_Store):
    def test_a_proposal_starts_proposed_at_revision_one_under_its_author(self):
        task = self.propose(severity="low", kind="finding")
        got = reads.get_task(task)
        self.assertEqual((got["state"], got["revision"], got["severity"], got["kind"]),
                         ("proposed", 1, "low", "finding"))
        [entry] = op.history(task)["history"]
        self.assertEqual((entry["author"], entry["action"]), (ALICE, "propose"))
        self.assertEqual(entry["detail"]["body"], "What to do.")

    def test_fields_outside_their_bounds_are_refused(self):
        for kw in ({"title": ""}, {"title": "   "}, {"title": "x" * 201},
                   {"severity": "urgent"}, {"kind": "bug"}):
            with self.subTest(**kw):
                self.refused(self.propose, **kw)
        self.refused(agent.propose, ALICE, "widgets", "T", "x" * 32_001)

    def test_a_proposal_needs_an_agent_id(self):
        self.refused(self.propose, who="operator")
        self.assertEqual(reads.list_tasks("widgets", None), {"tasks": [], "total": 0})

    def test_no_agent_write_is_recorded_as_the_operators(self):
        task = self.propose()
        for who in ("operator", "operator-4f2a91c0"):
            with self.subTest(agent=who):
                self.refused(agent.edit_proposal, who, "widgets", task, 1, body="X")
        self.assertEqual([h["author"] for h in op.history(task)["history"]], [ALICE])

    def test_propose_records_deduplicated_blocked_by_in_order(self):
        first = self.propose("First")
        second = self.propose("Second")
        empty = self.propose("Empty")
        self.assertEqual(op.history(empty)["history"][-1]["detail"]["blocked_by"], [])
        task = self.propose("Task", blocked_by=[second, first, second])
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"],
                         [second, first])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, second})

    def test_propose_parent_must_be_proposed_and_may_be_claimed(self):
        for state in ("refined", "open", "deferred", "closed"):
            with self.subTest(state=state):
                parent = self.propose(f"Parent {state}")
                if state == "refined":
                    self.refine(parent)
                else:
                    op.move(parent, 1, state)
                refusal = self.refused(self.propose, f"Child {state}", parent=parent)
                self.assertIn(str(parent), refusal.reason)
                self.assertIn(state, refusal.reason)
                self.assertIn("reparent", refusal.reason)
                self.assertEqual(reads.get_task(parent)["children"], [])
        self.assertEqual(reads.list_tasks("widgets", None)["total"], 4)
        for holder in (BOB, ALICE):
            with self.subTest(holder=holder):
                parent = self.propose(f"Claimed {holder}")
                agent.claim_plan(holder, "widgets", parent, ["."])
                child = self.propose(f"Split {holder}", parent=parent)
                self.assertEqual(reads.get_task(child)["parent"]["id"], parent)


class EditProposalTests(_Store):
    def test_an_edit_names_the_revision_it_read(self):
        task = self.propose()
        self.assertEqual(agent.edit_proposal(BOB, "widgets", task, 1, body="Sharper.")
                         ["revision"], 2)
        refusal = self.refused(agent.edit_proposal, ALICE, "widgets", task, 1, body="Mine.")
        self.assertEqual((refusal.current["revision"], refusal.current["body"]),
                         (2, "Sharper."))
        self.assertEqual(refusal.current, reads.get_task(task))
        self.assertEqual([h["author"] for h in op.history(task)["history"]], [ALICE, BOB])

    def test_an_agent_edits_a_spec_only_while_it_is_proposed(self):
        task = self.propose()
        op.move(task, 1, "open")
        refusal = self.refused(agent.edit_proposal, ALICE, "widgets", task, 2, body="Later.")
        self.assertEqual(refusal.current, {"state": "open"})
        self.assertEqual(reads.get_task(task)["body"], "What to do.")

    def test_an_agent_edits_only_its_own_repo(self):
        task = self.propose()
        refusal = self.refused(agent.edit_proposal, ALICE, "gadgets", task, 1, body="X")
        self.assertEqual(refusal.current, {"repo": "widgets"})

    def test_an_edit_that_changes_nothing_is_refused(self):
        task = self.propose()
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 1)
        self.assertEqual(self.revision(task), 1)

    def test_a_refused_edit_writes_nothing(self):
        first, task = self.propose("First"), self.propose("Second")
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 1, body="New",
                     blocked_by=[first, 999])
        got = reads.get_task(task)
        self.assertEqual((got["body"], got["blockers"], got["revision"]),
                         ("What to do.", [], 1))

    def test_edit_proposal_records_deduplicated_blocked_by_and_distinguishes_clear(self):
        first = self.propose("First")
        second = self.propose("Second")
        task = self.propose("Task")
        rev = agent.edit_proposal(ALICE, "widgets", task, 1,
                                  blocked_by=[second, first, second])["revision"]
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"],
                         [second, first])
        rev = agent.edit_proposal(ALICE, "widgets", task, rev, body="Edited.")["revision"]
        self.assertIsNone(op.history(task)["history"][-1]["detail"]["blocked_by"])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, second})
        agent.edit_proposal(ALICE, "widgets", task, rev, blocked_by=[])
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"], [])
        self.assertEqual(reads.get_task(task)["blockers"], [])

    def test_edit_proposal_sets_and_changes_parent_and_records_history(self):
        first = self.propose("First objective")
        second = self.propose("Second objective")
        task = self.propose("Child")
        # Setting where none was, parent-only (passes "nothing to change").
        rev = agent.edit_proposal(ALICE, "widgets", task, 1, parent=first)["revision"]
        self.assertEqual(rev, 2)
        self.assertEqual(reads.get_task(task)["parent"]["id"], first)
        detail = op.history(task)["history"][-1]["detail"]
        self.assertEqual((detail["parent"], detail["parent_before"]), (first, None))
        self.assertNotIn("parent_id", detail)
        # Omitting parent records neither key and keeps the parent.
        rev = agent.edit_proposal(ALICE, "widgets", task, rev, body="Edited.")["revision"]
        detail = op.history(task)["history"][-1]["detail"]
        self.assertNotIn("parent", detail)
        self.assertNotIn("parent_before", detail)
        self.assertEqual(reads.get_task(task)["parent"]["id"], first)
        # Changing from one proposed, unclaimed parent to another, parent-only.
        rev = agent.edit_proposal(ALICE, "widgets", task, rev, parent=second)["revision"]
        self.assertEqual(rev, 4)
        self.assertEqual(reads.get_task(task)["parent"]["id"], second)
        detail = op.history(task)["history"][-1]["detail"]
        self.assertEqual((detail["parent"], detail["parent_before"]), (second, first))
        self.assertNotIn("parent_id", detail)

    def test_edit_proposal_without_parent_leaves_open_or_claimed_parent(self):
        open_parent = self.open_task("Open objective")
        under_open = self.propose("Under open")
        op.reparent(under_open, 1, open_parent)
        rev = agent.edit_proposal(ALICE, "widgets", under_open, 2,
                                  body="Refined wording.")["revision"]
        self.assertEqual((reads.get_task(under_open)["parent"]["id"], rev),
                         (open_parent, 3))
        detail = op.history(under_open)["history"][-1]["detail"]
        self.assertNotIn("parent", detail)
        self.assertNotIn("parent_before", detail)

        claimed_parent = self.propose("Claimed objective")
        agent.claim_plan(BOB, "widgets", claimed_parent, ["."])
        under_claimed = self.propose("Under claimed", parent=claimed_parent)
        rev = agent.edit_proposal(ALICE, "widgets", under_claimed, 1,
                                  body="Refined wording.")["revision"]
        self.assertEqual((reads.get_task(under_claimed)["parent"]["id"], rev),
                         (claimed_parent, 2))
        detail = op.history(under_claimed)["history"][-1]["detail"]
        self.assertNotIn("parent", detail)
        self.assertNotIn("parent_before", detail)

    def test_edit_proposal_refuses_bad_parents_from_check_parent(self):
        elsewhere = self.propose("Elsewhere", repo="gadgets")
        task = self.propose("Task")
        child = self.propose("Child", parent=task)
        grandchild = self.propose("Grandchild", parent=child)
        # All targets are proposed and unclaimed so only check_parent can refuse them.
        for label, bad_parent in (("other repo", elsewhere), ("self", task),
                                  ("child", child), ("grandchild", grandchild)):
            with self.subTest(case=label):
                self.refused(agent.edit_proposal, ALICE, "widgets", task, 1,
                             parent=bad_parent)
                got = reads.get_task(task)
                self.assertEqual((got["parent"], got["revision"]), (None, 1))

    def test_edit_proposal_parent_obeys_claim_state_and_revision_guards(self):
        parent = self.propose("Objective")
        claimed = self.propose("Claimed")
        token = agent.claim_plan(ALICE, "widgets", claimed, ["."])["token"]
        self.refused(agent.edit_proposal, BOB, "widgets", claimed, 2, parent=parent,
                     token=token)
        self.refused(agent.edit_proposal, ALICE, "widgets", claimed, 2, parent=parent)
        got = reads.get_task(claimed)
        self.assertEqual((got["parent"], got["revision"]), (None, 2))
        # The holder with its token can set an unclaimed proposed parent.
        agent.edit_proposal(ALICE, "widgets", claimed, 2, parent=parent, token=token)
        self.assertEqual(reads.get_task(claimed)["parent"]["id"], parent)

        refined = self.propose("Refined")
        rev = self.refine(refined)
        self.refused(agent.edit_proposal, ALICE, "widgets", refined, rev, parent=parent)
        got = reads.get_task(refined)
        self.assertEqual((got["parent"], got["revision"]), (None, rev))

        stale = self.propose("Stale")
        agent.edit_proposal(ALICE, "widgets", stale, 1, body="Moved on.")
        self.refused(agent.edit_proposal, ALICE, "widgets", stale, 1, parent=parent)
        got = reads.get_task(stale)
        self.assertEqual((got["parent"], got["revision"]), (None, 2))

    def test_edit_proposal_refuses_new_or_current_parent_past_proposed_or_claimed(self):
        good = self.propose("Good objective")
        task = self.propose("Task")
        for state in ("refined", "open", "deferred", "closed"):
            with self.subTest(new_parent_state=state):
                target = self.propose(f"New {state}")
                if state == "refined":
                    self.refine(target)
                else:
                    op.move(target, 1, state)
                refusal = self.refused(agent.edit_proposal, ALICE, "widgets", task, 1,
                                       parent=target)
                self.assertIn(str(target), refusal.reason)
                self.assertIn(state, refusal.reason)
                self.assertIn("reparent", refusal.reason)
                got = reads.get_task(task)
                self.assertEqual((got["parent"], got["revision"]), (None, 1))
        # Claimed new parent, including the editing agent's own claim.
        for holder in (BOB, ALICE):
            with self.subTest(new_parent_holder=holder):
                target = self.propose(f"New claimed by {holder}")
                agent.claim_plan(holder, "widgets", target, ["."])
                refusal = self.refused(agent.edit_proposal, ALICE, "widgets", task, 1,
                                       parent=target)
                self.assertIn(str(target), refusal.reason)
                self.assertIn(holder, refusal.reason)
                self.assertIn("reparent", refusal.reason)
                got = reads.get_task(task)
                self.assertEqual((got["parent"], got["revision"]), (None, 1))

        # Moving away from a current parent past proposed.
        for state in ("refined", "open", "deferred", "closed"):
            with self.subTest(current_parent_state=state):
                current = self.propose(f"Current {state}")
                child = self.propose(f"Child of {state}", parent=current)
                if state == "refined":
                    self.refine(current)
                else:
                    op.move(current, 1, state)
                refusal = self.refused(agent.edit_proposal, ALICE, "widgets", child, 1,
                                       parent=good)
                self.assertIn(str(current), refusal.reason)
                self.assertIn(state, refusal.reason)
                self.assertIn("reparent", refusal.reason)
                got = reads.get_task(child)
                self.assertEqual((got["parent"]["id"], got["revision"]), (current, 1))
        # Moving away from a claimed current parent, including the editing agent's own.
        for holder in (BOB, ALICE):
            with self.subTest(current_parent_holder=holder):
                current = self.propose(f"Current claimed by {holder}")
                child = self.propose(f"Child of claimed {holder}", parent=current)
                agent.claim_plan(holder, "widgets", current, ["."])
                refusal = self.refused(agent.edit_proposal, ALICE, "widgets", child, 1,
                                       parent=good)
                self.assertIn(str(current), refusal.reason)
                self.assertIn(holder, refusal.reason)
                self.assertIn("reparent", refusal.reason)
                got = reads.get_task(child)
                self.assertEqual((got["parent"]["id"], got["revision"]), (current, 1))

    def test_a_bad_parent_with_body_and_blocked_by_rolls_back(self):
        """Guards that a refusal after ``set_blockers`` rolls back inside the
        transaction, complementing ``test_a_refused_edit_writes_nothing``."""
        first, task = self.propose("First"), self.propose("Second")
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 1, body="New",
                     blocked_by=[first], parent=task)
        got = reads.get_task(task)
        self.assertEqual((got["body"], got["blockers"], got["parent"], got["revision"]),
                         ("What to do.", [], None, 1))


class OperatorMoveTests(_Store):
    def test_any_state_to_any_state_under_the_operator(self):
        task = self.propose()
        for state in ("open", "landing", "deferred", "closed", "proposed", "open"):
            op.move(task, self.revision(task), state)
            self.assertEqual(reads.get_task(task)["state"], state)
        self.assertEqual({h["author"] for h in op.history(task)["history"][1:]},
                         {reg.taskdb.OPERATOR})
        self.refused(op.move, task, self.revision(task), "done")

    def test_triage_approves_the_spec_as_the_operator_read_it(self):
        task = self.propose()
        read = self.revision(task)
        agent.edit_proposal(ALICE, "widgets", task, read, body="Changed after the read.")
        self.refused(op.move, task, read, "open")
        self.assertEqual(reads.get_task(task)["state"], "proposed")

    def test_the_operator_edits_any_state_and_create_takes_any_state_but_refined(self):
        task = self.open_task()
        op.edit(task, 1, title="Renamed", severity="high")
        got = reads.get_task(task)
        self.assertEqual((got["title"], got["severity"], got["revision"]), ("Renamed", "high", 2))
        for state in reg.tasks.STATES:
            with self.subTest(state=state):
                if state == "refined":  # a plan makes a task refined, and a new one has none
                    self.refused(op.create, "gadgets", "T", "B", state)
                    continue
                created = op.create("gadgets", "T", "B", state)["task"]
                self.assertEqual(reads.get_task(created)["state"], state)
        self.refused(op.create, "gadgets", "T", "B", "done")

    def test_a_stale_edit_or_reparent_is_refused_and_changes_nothing(self):
        parent, task = self.open_task("Parent"), self.open_task("Task")
        op.edit(task, 1, title="Read by another page")
        self.refused(op.edit, task, 1, body="Stale.")
        self.refused(op.reparent, task, 1, parent)
        got = reads.get_task(task)
        self.assertEqual((got["body"], got["parent"], got["revision"]),
                         ("What to do.", None, 2))

    def test_create_keeps_parent_and_blockers_in_the_repo(self):
        elsewhere = self.open_task(repo="gadgets")
        self.refused(self.open_task, parent=elsewhere)
        self.refused(self.open_task, blocked_by=[elsewhere])
        self.assertEqual(reads.list_tasks("widgets", None), {"tasks": [], "total": 0})

    def test_create_and_edit_record_deduplicated_blocked_by_and_distinguish_clear(self):
        first = self.open_task("First")
        second = self.open_task("Second")
        third = self.open_task("Third")
        empty = self.open_task("Empty")
        self.assertEqual(op.history(empty)["history"][-1]["detail"]["blocked_by"], [])
        task = self.open_task("Task", blocked_by=[second, first, second])
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"],
                         [second, first])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, second})
        rev = op.edit(task, 1, blocked_by=[third, first, third])["revision"]
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"],
                         [third, first])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, third})
        rev = op.edit(task, rev, body="Edited.")["revision"]
        self.assertIsNone(op.history(task)["history"][-1]["detail"]["blocked_by"])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, third})
        op.edit(task, rev, blocked_by=[])
        self.assertEqual(op.history(task)["history"][-1]["detail"]["blocked_by"], [])
        self.assertEqual(reads.get_task(task)["blockers"], [])


class StructureTests(_Store):
    def test_a_parent_lists_its_children(self):
        objective = self.propose("Objective")
        first = self.propose("First", parent=objective)
        second = self.propose("Second", parent=objective)
        got = reads.get_task(objective)
        self.assertEqual([c["id"] for c in got["children"]], [first, second])
        self.assertEqual(reads.get_task(first)["parent"],
                         {"id": objective, "title": "Objective", "state": "proposed"})
        self.assertEqual([t["id"] for t in
                          reads.list_tasks("widgets", None, parent=objective)["tasks"]],
                         [second, first])

    def test_a_parent_and_a_blocker_are_in_the_same_repo(self):
        elsewhere = self.propose(repo="gadgets")
        self.refused(self.propose, parent=elsewhere)
        self.refused(self.propose, blocked_by=[elsewhere])
        self.refused(self.propose, parent=999)
        self.refused(self.propose, blocked_by=[999])

    def test_reparenting_cannot_make_a_loop(self):
        top = self.propose("Top")
        middle = self.propose("Middle", parent=top)
        bottom = self.propose("Bottom", parent=middle)
        self.refused(op.reparent, top, 1, bottom)
        self.refused(op.reparent, top, 1, top)
        op.reparent(bottom, 1, top)
        op.reparent(middle, 1, None)
        self.assertIsNone(reads.get_task(middle)["parent"])
        self.assertEqual([c["id"] for c in reads.get_task(top)["children"]], [bottom])

    def test_blockers_cannot_make_a_cycle(self):
        first = self.propose("First")
        second = self.propose("Second", blocked_by=[first])
        third = self.propose("Third", blocked_by=[second])
        self.refused(agent.edit_proposal, ALICE, "widgets", first, 1, blocked_by=[third])
        self.refused(op.edit, first, 1, blocked_by=[first])
        self.assertEqual(reads.get_task(first)["blockers"], [])

    def test_a_task_is_blocked_until_every_blocker_is_closed(self):
        first, second = self.open_task("First"), self.open_task("Second")
        third = self.open_task("Third", blocked_by=[first, second])

        def blocked():
            return {t["id"]: t["blocked"] for t in reads.list_tasks("widgets")["tasks"]}[third]

        self.assertTrue(blocked())
        op.move(first, 1, "closed")
        self.assertTrue(blocked())
        op.move(second, 1, "landing")
        self.assertTrue(blocked())
        op.move(second, 2, "closed")
        self.assertFalse(blocked())

    def test_blockers_freeze_for_agents_at_open_and_not_for_the_operator(self):
        first = self.propose("First")
        task = self.propose("Second")
        op.move(task, 1, "open")
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 2, blocked_by=[first])
        op.edit(task, 2, blocked_by=[first])
        self.assertEqual([b["id"] for b in reads.get_task(task)["blockers"]], [first])

    def test_add_blockers_keeps_existing_and_skips_duplicates(self):
        first = self.propose("First")
        second = self.propose("Second")
        task = self.propose("Task", blocked_by=[first])
        with reg.taskdb.writing() as conn:
            reg.tasks.add_blockers(conn, task, [])
            reg.tasks.add_blockers(conn, task, [first, second, second])
        self.assertEqual([b["id"] for b in reads.get_task(task)["blockers"]],
                         [first, second])

    def test_set_blockers_replaces_existing_and_returns_deduplicated_order(self):
        first = self.propose("First")
        second = self.propose("Second")
        third = self.propose("Third")
        task = self.propose("Task", blocked_by=[third])
        with reg.taskdb.writing() as conn:
            stored = reg.tasks.set_blockers(conn, task, [second, first, second])
        self.assertEqual(stored, [second, first])
        self.assertEqual({b["id"] for b in reads.get_task(task)["blockers"]},
                         {first, second})

    def test_an_id_that_is_not_an_int_is_refused_everywhere(self):
        first, task = self.propose("First"), self.propose("Second")
        for bad in (str(task), True, 0, -1, 1.0):
            with self.subTest(task=bad):
                self.refused(agent.edit_proposal, ALICE, "widgets", bad, 1, body="X")
                self.refused(op.reparent, bad, 1, first)
                self.refused(reads.get_task, bad)
        for bad in (str(task), str(first), True):
            with self.subTest(related=bad):
                self.refused(agent.edit_proposal, ALICE, "widgets", task, 1,
                             blocked_by=[bad])
                self.refused(self.propose, parent=bad)
                self.refused(op.reparent, first, 1, bad)
                self.refused(reads.list_tasks, "widgets", None, parent=bad)
        for bad in ("1", True):
            with self.subTest(revision=bad):
                self.refused(agent.edit_proposal, ALICE, "widgets", task, bad, body="X")
        self.assertEqual(self.revision(task), 1)

    def test_a_parent_loop_already_in_the_store_is_refused_not_walked(self):
        top, under = self.propose("Top"), self.propose("Under")
        with reg.taskdb.writing() as conn:
            conn.execute("UPDATE tasks SET parent_id = ? WHERE id = ?", (under, top))
            conn.execute("UPDATE tasks SET parent_id = ? WHERE id = ?", (top, under))
        self.refused(self.propose, parent=under)


class ReadTests(_Store):
    def test_a_list_is_one_repo_in_one_state_open_by_default(self):
        proposed, opened = self.propose("Proposed"), self.open_task("Open")
        self.open_task("Elsewhere", repo="gadgets")
        self.assertEqual([t["id"] for t in reads.list_tasks("widgets")["tasks"]], [opened])
        self.assertEqual([t["id"] for t in reads.list_tasks("widgets", "proposed")["tasks"]],
                         [proposed])
        self.assertEqual([t["id"] for t in reads.list_tasks("widgets", None)["tasks"]],
                         [opened, proposed])
        self.refused(reads.list_tasks, "widgets", "done")

    def test_a_list_comes_a_page_at_a_time_newest_first(self):
        made = [self.open_task(f"Task {i}") for i in range(reads.LIST_MAX + 3)]
        self.propose("Not open")
        first = reads.list_tasks("widgets")
        self.assertEqual(([t["id"] for t in first["tasks"]], first["total"]),
                         (made[3:][::-1], reads.LIST_MAX + 3))
        rest = reads.list_tasks("widgets", before=first["tasks"][-1]["id"])
        self.assertEqual(([t["id"] for t in rest["tasks"]], rest["total"]),
                         (made[:3][::-1], reads.LIST_MAX + 3))
        for bad in ("1", 0, True):
            with self.subTest(before=bad):
                self.refused(reads.list_tasks, "widgets", before=bad)
        self.refused(reads.list_tasks, "widgets", holder="operator")

    def test_an_unknown_task_is_refused(self):
        self.refused(reads.get_task, 999)
        self.refused(op.history, 999)
        self.refused(op.move, 999, 1, "open")

    def test_reads_cross_repos(self):
        task = self.propose(repo="gadgets")
        self.assertEqual(reads.get_task(task)["repo"], "gadgets")


class UnstorableTextTests(_Store):
    """A lone surrogate, which JSON can carry as ``\\ud800``, has no UTF-8 form: it is
    refused like any bad value, not raised as an encoding error."""

    def test_every_text_field_refuses_it(self):
        bad = "half " + "\ud800"
        task = self.propose()
        self.refused(self.propose, title=bad)
        self.refused(agent.propose, ALICE, "widgets", "T", bad)
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 1, body=bad)
        self.refused(op.create, "widgets", bad, "B", "open")
        self.refused(op.edit, task, 1, title=bad)
        self.refused(self.propose, repo="widgets" + "\ud800")
        self.refused(reads.list_tasks, "widgets" + "\ud800")
        self.assertEqual(self.revision(task), 1)


class BoundsTests(_Store):
    def test_an_id_beyond_what_sqlite_holds_is_refused(self):
        for read in (reads.get_task, op.history):
            with self.subTest(read=read.__name__):
                self.refused(read, 2**64)
                self.assertIn("no task", self.refused(read, reg.tasks.ID_MAX).reason)

    def test_a_value_of_the_wrong_type_is_refused_not_raised(self):
        self.refused(self.propose, repo=7)
        self.refused(self.propose, title=7)
        self.refused(agent.propose, ALICE, "widgets", "T", 7)
        self.refused(agent.propose, 7, "widgets", "T", "B")
        self.refused(op.create, "widgets", ["T"], "B", "open")
        self.refused(reads.list_tasks, 7)
        self.refused(reads.search_tasks, "x", repo=7)
        self.refused(self.propose, blocked_by=7)
        task = self.propose()
        self.refused(agent.edit_proposal, ALICE, "widgets", task, 1, blocked_by=7)
        self.assertEqual(reads.list_tasks("widgets", None)["total"], 1)

    def test_padding_counts_toward_a_title(self):
        self.refused(self.propose, title="x" + " " * reg.tasks.TITLE_MAX)
        self.propose(title="x" + " " * (reg.tasks.TITLE_MAX - 1))


class SchemaTests(_Store):
    def test_init_is_idempotent(self):
        task = self.propose()
        reg.taskdb.init()
        self.assertEqual(reads.get_task(task)["title"], "A task")

    def test_a_write_that_raises_leaves_nothing(self):
        with self.assertRaises(Refused), reg.taskdb.writing() as conn:
            reg.taskdb.record(conn, ALICE, "propose", None)
            raise Refused("after the write")
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM history "
                                          "WHERE author = ?", (ALICE,)).fetchone()[0], 0)

    def test_a_v1_store_is_taken_forward_by_adding_the_plan_tables(self):
        task = op.create("widgets", "A task", "B", "proposed")["task"]
        as_version(reg.taskdb.DB_PATH, 1)
        reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM plans").fetchone()[0], 0)
        self.assertEqual(reads.get_task(task)["plan"], None)

    def old_store(self, version: int) -> tuple[int, int, int]:
        """A store of its own at ``version``, holding a live claim to refine, an
        expired one, and a claim to do the work: their tasks, in that order."""
        reg.taskdb.DB_PATH = os.path.join(self.dir, f"v{version}.db")
        reg.taskdb.init()
        op.add_repo("widgets")
        live, expired = self.propose("Live"), self.propose("Expired")
        work = self.open_task("Work")
        agent.claim_plan(ALICE, "widgets", live, ["a"])
        agent.claim_plan(BOB, "widgets", expired, ["b"])
        agent.claim_work(ALICE, "widgets", work, "fix-it", ["c"])
        with reg.taskdb.writing() as conn:
            conn.execute("UPDATE claims SET expires_at = 0 WHERE task_id = ?", (expired,))
        as_version(reg.taskdb.DB_PATH, version)
        return live, expired, work

    def claims(self) -> list[tuple]:
        with reg.taskdb.reading() as conn:
            return [tuple(r) for r in conn.execute("SELECT * FROM claims ORDER BY task_id")]

    def test_an_older_store_with_claims_opens_without_a_refiners_branch(self):
        for version in (2, 1, 0):
            with self.subTest(version=version):
                live, expired, work = self.old_store(version)
                before = self.claims()
                self.assertEqual([c[2] for c in before], ["invented", "invented", "fix-it"])
                reg.taskdb.init()
                with reg.taskdb.reading() as conn:
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                                     reg.taskdb.SCHEMA_VERSION)
                    branch = [c for c in conn.execute("PRAGMA table_info(claims)")
                              if c["name"] == "branch"]
                self.assertEqual(branch[0]["notnull"], 0)
                self.assertEqual(self.claims(), [
                    (*c[:2], None if c[0] in (live, expired) else c[2], *c[3:])
                    for c in before])
                self.assertEqual(reads.get_task(live)["claim"]["branch"], None)
                self.assertEqual(reads.get_task(work)["claim"]["branch"], "fix-it")

    def test_a_step_that_fails_partway_leaves_the_store_as_it_was(self):
        self.old_store(2)
        with reg.taskdb.reading() as conn:
            before = [tuple(r) for r in conn.execute(
                "SELECT type, name, sql FROM sqlite_master ORDER BY name")]
        claims = self.claims()
        failing = reg.taskdb._TO_V3 + "SELECT no_such_function();"
        with mock.patch.object(reg.taskdb, "_TO_V3", failing), \
                self.assertRaises(sqlite3.OperationalError):
            reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual([tuple(r) for r in conn.execute(
                "SELECT type, name, sql FROM sqlite_master ORDER BY name")], before)
        self.assertEqual(self.claims(), claims)
        reg.taskdb.init()
        self.assertEqual([c[2] for c in self.claims()], [None, None, "fix-it"])

    def tables(self) -> set[str]:
        with reg.taskdb.reading() as conn:
            return {r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}

    def test_each_older_store_and_an_unversioned_one_gain_the_decision_tables(self):
        # 0 is a v1-shaped store whose user_version was never set, as the other
        # migration tests build it, not a file `_SCHEMA` never ran in.
        for version in (3, 2, 1, 0):
            with self.subTest(version=version):
                reg.taskdb.DB_PATH = os.path.join(self.dir, f"plans-v{version}.db")
                reg.taskdb.init()
                op.add_repo("widgets")
                task = op.create("widgets", "A task", "B", "proposed")["task"]
                as_version(reg.taskdb.DB_PATH, version)
                self.assertEqual(self.tables() & set(V4_TABLES), set())
                reg.taskdb.init()
                with reg.taskdb.reading() as conn:
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                                     reg.taskdb.SCHEMA_VERSION)
                self.assertLessEqual(set(V4_TABLES), self.tables())
                self.assertEqual(reads.get_task(task)["answers"], [])

    def test_a_v3_stores_plans_open_with_no_decisions_and_take_them_after(self):
        task = self.propose()
        token = agent.claim_plan(ALICE, "widgets", task, ["."])["token"]
        plan = dict(approach="A.", footprint=["src"], tests="T.", out_of_scope="None.",
                    risks="R.", review_rounds=1, review_verdict="Passes.")
        agent.submit_plan(ALICE, "widgets", task, token, **plan)
        as_version(reg.taskdb.DB_PATH, 3)
        reg.taskdb.init()
        self.assertEqual(reads.get_task(task)["plan"]["decisions"], [])
        op.approve(task, self.revision(task))
        self.assertEqual(reads.get_task(task)["state"], "open")
        other = self.propose("Another")
        token = agent.claim_plan(ALICE, "widgets", other, ["."])["token"]
        agent.submit_plan(ALICE, "widgets", other, token, **plan, decisions=[{
            "question": "Q?", "why": "W.", "assumes": ["A"],
            "options": [{"label": "A", "meaning": "a"}, {"label": "B", "meaning": "b"}]}])
        self.assertEqual(len(reads.get_task(other)["plan"]["decisions"]), 1)

    def test_a_new_store_is_at_the_current_version(self):
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
        self.assertEqual(reg.taskdb.SCHEMA_VERSION, 4)
        self.assertEqual(reg.taskdb.OPENS, (0, 1, 2, 3, 4))

    def test_a_store_from_another_schema_version_is_refused(self):
        conn = sqlite3.connect(reg.taskdb.DB_PATH)
        conn.execute(f"PRAGMA user_version = {reg.taskdb.SCHEMA_VERSION + 1}")
        conn.close()
        with self.assertRaises(RuntimeError):
            reg.taskdb.init()


from test_sqlite_transaction_control import under_the_announced_default  # noqa: E402 (beside its one user)


class AnnouncedAutocommitDefaultTests(_Store):
    """The store under the ``autocommit`` default Python's docs announce, ``False``:
    ``taskdb._connect`` states legacy transaction control, so its explicit transactions
    and ``foreign_keys`` work as they do today. Each fixture is built before the patch,
    as today."""

    def test_a_fresh_store_is_created(self):
        reg.taskdb.DB_PATH = os.path.join(self.dir, "announced.db")
        with under_the_announced_default():
            reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)

    def test_an_older_store_is_taken_forward(self):
        as_version(reg.taskdb.DB_PATH, 1)
        with under_the_announced_default():
            reg.taskdb.init()
        with reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],
                             reg.taskdb.SCHEMA_VERSION)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM plans").fetchone()[0], 0)

    def test_a_write_and_a_snapshot_read(self):
        with under_the_announced_default():
            task = self.propose("Announced")
            self.assertEqual(reads.get_task(task)["title"], "Announced")
        self.assertEqual(reads.get_task(task)["title"], "Announced")

    def test_foreign_keys_are_on(self):
        with under_the_announced_default(), reg.taskdb.reading() as conn:
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)


class QuotedTests(unittest.TestCase):
    """``taskdb.quoted``: how a refusal names a value it was given."""

    def test_a_short_value_is_its_repr(self):
        quoted = reg.taskdb.quoted
        self.assertEqual([quoted("main"), quoted(7), quoted(None), quoted(["a"])],
                         ["'main'", "7", "None", "['a']"])
        at_cap = "x" * (reg.taskdb.QUOTED_MAX - 2)
        self.assertEqual(quoted(at_cap), f"'{at_cap}'")

    def test_a_long_string_is_cut_to_the_cap_and_its_length(self):
        self.assertEqual(reg.taskdb.quoted("x" * 200_000),
                         f"'{'x' * 79}... (a string of 200000 characters)")
        self.assertEqual(reg.taskdb.quoted("x" * (reg.taskdb.QUOTED_MAX - 1)),
                         f"'{'x' * 79}... (a string of 79 characters)")

    def test_a_lone_surrogate_is_escaped_before_the_cut(self):
        got = reg.taskdb.quoted("\ud800" * 1000)
        self.assertEqual(got, "'" + "\\ud800" * 13 + "\\... (a string of 1000 characters)")
        got.encode()

    def test_a_value_not_a_string_is_cut_by_its_repr(self):
        self.assertEqual(reg.taskdb.quoted([0] * 100_000),
                         f"[{'0, ' * 26}0... (300000 characters written out)")

    def test_names_past_the_count_are_counted(self):
        names = [f"n{i}" for i in range(reg.taskdb.FAULTS_SHOWN + 3)]
        self.assertEqual(reg.taskdb.quoted_names(names),
                         "'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7', 'n8', 'n9', "
                         "and 3 more")
        self.assertEqual(reg.taskdb.quoted_names(names[:reg.taskdb.FAULTS_SHOWN]),
                         "'n0', 'n1', 'n2', 'n3', 'n4', 'n5', 'n6', 'n7', 'n8', 'n9'")
        self.assertEqual(reg.taskdb.quoted_names(["x" * 1000]),
                         f"'{'x' * 79}... (a string of 1000 characters)")


class RefusalTextTests(unittest.TestCase):
    #: What builds a refusal's message: its exceptions, and the agent listener's
    #: JSON-RPC error.
    REFUSING = frozenset({"Refused", "Missing", "Stale", "_error"})

    #: A repr asked for in a template ``.format`` or ``%`` fills: ``{!r}``, ``%r``.
    TEMPLATE_REPR = re.compile(r"![ra]}|%[ra]")

    @classmethod
    def _repr_in(cls, node: ast.AST) -> list[ast.AST]:
        return [n for n in ast.walk(node)
                if (isinstance(n, ast.FormattedValue) and n.conversion in (ord("r"), ord("a")))
                or (isinstance(n, ast.Name) and n.id in ("repr", "ascii"))
                or (isinstance(n, ast.Constant) and isinstance(n.value, str)
                    and cls.TEMPLATE_REPR.search(n.value))]

    def test_no_refusal_formats_a_value_with_repr(self):
        """A value a refusal names goes through ``taskdb.quoted``, which cuts it short;
        ``!r``, ``%r`` and ``repr`` would hand it back whole. The guard reads only a
        message built inside the call: one built elsewhere and passed in, as
        ``agent_moves._unclaimable`` and an ending's ``refusal`` are, and a value
        formatted as plain ``{}``, are beyond it."""
        found, wrong = 0, []
        for path in sorted((ROOT / "task-registry").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text())):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
                if name not in self.REFUSING:
                    continue
                found += 1
                wrong += [f"{path.name}:{n.lineno}"
                          for arg in (*node.args, *(k.value for k in node.keywords))
                          for n in self._repr_in(arg)]
        self.assertGreater(found, 50)
        self.assertEqual(wrong, [])


if __name__ == "__main__":
    unittest.main()
