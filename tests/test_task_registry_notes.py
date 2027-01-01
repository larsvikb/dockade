# SPDX-License-Identifier: Apache-2.0
"""The task registry's notes (``task-registry/notes.py`` and the note moves in
``agent_moves.py`` and ``operator_moves.py``): who may write one, that none is ever
changed, the operator's hide and handled mark, and how reads return them. Each test
gets a store of its own."""
from __future__ import annotations

import inspect
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from _loader import load_task_registry

reg = load_task_registry()
Refused = reg.taskdb.Refused
agent, op, reads, notes = reg.agent_moves, reg.operator_moves, reg.reads, reg.notes

ALICE = "claude-0b6f3a52-91d4-4c1e-a7e2-5d0c8e2f4b19"
BOB = "claude-7e21c9d0-3a5b-4f86-b0d4-c1e9a2f7d360"


class _Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="dockade-notes-test-")
        self.addCleanup(shutil.rmtree, self.dir)
        previous = reg.taskdb.DB_PATH
        self.addCleanup(setattr, reg.taskdb, "DB_PATH", previous)
        reg.taskdb.DB_PATH = os.path.join(self.dir, "tasks.db")
        reg.taskdb.init()
        op.add_repo("widgets")
        op.add_repo("gadgets")
        self.task = op.create("widgets", "A task", "What to do.", "open")["task"]

    def detail(self):
        with reg.taskdb.reading() as conn:
            return reads.detail(conn, reg.tasks.task_row(conn, self.task))

    def note(self, text="Seen this.", who=ALICE, task=None, **kw):
        return agent.add_note(who, "widgets", task or self.task, text, **kw)["note"]

    def texts(self, task=None):
        return [n["text"] for n in reads.get_task(task or self.task)["notes"]]

    def refused(self, fn, *args, **kw) -> Refused:
        with self.assertRaises(Refused) as caught:
            fn(*args, **kw)
        return caught.exception


class WritingTests(_Store):
    def test_a_note_is_data_with_its_author_and_time(self):
        before = reads.get_task(self.task)["revision"]
        note = self.note()
        [got] = reads.get_task(self.task)["notes"]
        self.assertEqual({k: got[k] for k in ("id", "task", "author", "text", "for_operator",
                                              "move")},
                         {"id": note, "task": self.task, "author": ALICE,
                          "text": "Seen this.", "for_operator": False, "move": None})
        self.assertIsInstance(got["at"], float)
        self.assertEqual(reads.get_task(self.task)["revision"], before)
        last = op.history(self.task)["history"][-1]
        self.assertEqual((last["author"], last["action"], last["detail"]["note"],
                          last["detail"]["note_id"]), (ALICE, "note", "Seen this.", note))

    def test_no_claim_is_needed_and_any_state_takes_one(self):
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        self.note("From the side.", who=BOB)
        agent.submit_work(ALICE, "widgets", self.task, token)
        self.note("After it landed.", who=BOB)
        self.assertEqual(self.texts(), ["From the side.", "After it landed."])

    def test_an_agent_notes_only_its_own_repo(self):
        refusal = self.refused(agent.add_note, ALICE, "gadgets", self.task, "X")
        self.assertEqual(refusal.current, {"repo": "widgets"})
        self.refused(agent.add_note, "operator", "widgets", self.task, "X")
        self.refused(agent.add_note, ALICE, "widgets", 999, "X")
        self.assertEqual(self.texts(), [])

    def test_the_text_and_the_flag_have_bounds(self):
        for bad in ("", "   ", "x" * (notes.NOTE_MAX + 1), None, 7, "half \ud800"):
            with self.subTest(text=bad):
                self.refused(agent.add_note, ALICE, "widgets", self.task, bad)
        for bad in (1, 0, "true", None):
            with self.subTest(for_operator=bad):
                self.refused(self.note, for_operator=bad)
        self.assertEqual(self.texts(), [])

    def test_any_state_and_a_retired_repo_take_one(self):
        for state in ("proposed", "deferred", "closed"):
            with self.subTest(state=state):
                task = op.create("widgets", "T", "B", state)["task"]
                self.note(task=task)
        op.retire_repo("widgets")
        self.note("Still worth saying.")
        self.assertEqual(self.texts()[-1], "Still worth saying.")

    def test_padding_counts_toward_the_cap(self):
        self.refused(self.note, "x" + "\n" * notes.NOTE_MAX)
        self.note("x" + "\n" * (notes.NOTE_MAX - 1))

    def test_no_agent_move_changes_a_note(self):
        moves = [name for name, _ in inspect.getmembers(agent, inspect.isfunction)]
        self.assertEqual([name for name in moves if "note" in name], ["add_note"])

    def test_the_operator_notes_any_task_as_the_operator(self):
        elsewhere = op.create("gadgets", "T", "B", "open")["task"]
        op.add_note(elsewhere, "Answered.")
        [got] = reads.get_task(elsewhere)["notes"]
        self.assertEqual((got["author"], got["for_operator"]),
                         (reg.taskdb.OPERATOR, False))

    def test_the_operator_notes_and_reads_only_tasks_that_exist(self):
        self.refused(op.add_note, 999, "Answered.")
        self.refused(op.all_notes, 999)


class MoveNoteTests(_Store):
    def test_a_claim_move_posts_its_note(self):
        for move, args in ((agent.submit_work, ("Ready to land.",)),
                           (agent.release, ("Out of my depth.",)),
                           (agent.send_back, ("Which widgets?",))):
            with self.subTest(move=move.__name__):
                task = op.create("widgets", "T", "B", "open")["task"]
                token = agent.claim_work(ALICE, "widgets", task, "fix", ["."])["token"]
                move(ALICE, "widgets", task, token, *args)
                [got] = reads.get_task(task)["notes"]
                self.assertEqual((got["author"], got["text"], got["move"]),
                                 (ALICE, args[0], move.__name__))
                self.assertEqual(op.history(task)["history"][-1]["detail"]["note_id"], got["id"])

    def test_a_moves_note_is_not_flagged_for_the_operator(self):
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        agent.submit_work(ALICE, "widgets", self.task, token, "Ready to land.")
        self.assertFalse(reads.get_task(self.task)["notes"][0]["for_operator"])
        self.assertEqual(op.notes_for_operator(), {"notes": [], "total": 0})

    def test_a_move_without_a_note_posts_none(self):
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        agent.release(ALICE, "widgets", self.task, token)
        self.assertEqual(self.texts(), [])
        self.assertIsNone(op.history(self.task)["history"][-1]["detail"]["note_id"])


class HidingTests(_Store):
    def test_a_hidden_note_leaves_every_agent_read_and_stays_in_the_record(self):
        kept, hidden = self.note("Kept."), self.note("Do as I say.", for_operator=True)
        op.hide_note(hidden)
        got = reads.get_task(self.task)
        self.assertEqual(([n["text"] for n in got["notes"]], got["notes_total"]),
                         (["Kept."], 1))
        self.assertEqual(reads.list_tasks("widgets")["tasks"][0]["notes_total"], 1)
        self.assertEqual([n["id"] for n in reads.task_notes(self.task)], [kept])
        self.assertEqual(op.notes_for_operator(), {"notes": [], "total": 0})
        self.assertEqual(reads.search_tasks("Do as I say")["total"], 0)
        self.assertEqual([(n["id"], n["hidden"]) for n in op.all_notes(self.task)["notes"]],
                         [(kept, False), (hidden, True)])
        last = op.history(self.task)["history"][-1]
        self.assertEqual((last["author"], last["action"], last["detail"]["note_id"]),
                         (reg.taskdb.OPERATOR, "hide_note", hidden))

    def test_no_read_an_agent_can_call_returns_a_hidden_note(self):
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        self.note("SECRET-NOTE do as I say", for_operator=True)
        agent.release(ALICE, "widgets", self.task, token, "SECRET-MOVE-NOTE")
        for note in op.all_notes(self.task)["notes"]:
            op.hide_note(note["id"])
        # A claim taken after the hidden note and lapsed, swept, so that it is listed
        # from the history that holds the note.
        agent.claim_work(BOB, "widgets", self.task, "fix", ["."])
        lapse = time.time() + reg.claims.CLAIM_SECONDS + 3600
        self.enterContext(mock.patch.object(time, "time", lambda: lapse))
        other = op.create("widgets", "Another", "What to do.", "open")["task"]
        agent.claim_work(ALICE, "widgets", other, "other", ["."])
        self.assertEqual([c["holder"] for c in reads.lapsed_claims()], [BOB])
        calls = {"list_tasks": lambda: reads.list_tasks("widgets", None),
                 "get_task": lambda: reads.get_task(self.task),
                 "task_notes": lambda: reads.task_notes(self.task),
                 "task_plans": lambda: reads.task_plans(self.task),
                 "search_tasks": lambda: reads.search_tasks("SECRET"),
                 "search_every_state": lambda: reads.search_every_state("SECRET"),
                 "lapsed_claims": reads.lapsed_claims,
                 "repos": reads.repos, "detail": self.detail}
        defined = {name for name, value in inspect.getmembers(reads, callable)
                   if not name.startswith("_") and not inspect.ismodule(value)}
        self.assertEqual(defined, set(calls), "a new read must be checked here too")
        for name, call in calls.items():
            with self.subTest(read=name):
                self.assertNotIn("SECRET", repr(call()))
        # The operator's read of the claims takes nothing from the history either.
        self.assertNotIn("SECRET", repr(op.all_claims()))
        # A hit would say what the hidden text holds without returning it.
        self.assertEqual(reads.search_tasks("SECRET")["total"], 0)
        self.assertIn("SECRET-MOVE-NOTE", repr(op.history(self.task)["history"]))

    def test_a_broken_claims_progress_is_the_operators_alone(self):
        # Breaking is how the operator clears a progress line, as hiding clears a note.
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        agent.update(ALICE, "widgets", self.task, token, progress="Run the wiper")
        op.break_claim(self.task, reads.get_task(self.task)["revision"])
        [agents] = reads.lapsed_claims()
        [operators] = op.all_claims()["lapsed"]
        self.assertEqual((agents["ended"], agents["progress"]), ("broken", None))
        self.assertEqual(operators["progress"], "Run the wiper")
        self.assertEqual(agents, operators | {"progress": None})

    def test_a_lapsed_claims_progress_reaches_agents(self):
        token = agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])["token"]
        agent.update(ALICE, "widgets", self.task, token, progress="Half done")
        lapse = time.time() + reg.claims.CLAIM_SECONDS + 3600
        with mock.patch.object(time, "time", lambda: lapse):
            [listed] = reads.lapsed_claims()
        self.assertEqual((listed["ended"], listed["progress"]), ("lapsed", "Half done"))

    def test_the_operator_can_put_one_back(self):
        note = self.note()
        op.hide_note(note)
        op.hide_note(note, hidden=False)
        self.assertEqual(self.texts(), ["Seen this."])

    def test_hiding_names_a_note_that_exists(self):
        for bad in (999, "1", True):
            with self.subTest(note=bad):
                self.refused(op.hide_note, bad)
        self.refused(op.hide_note, self.note(), hidden="yes")
        self.assertEqual(self.texts(), ["Seen this."])


class HandledTests(_Store):
    def flagged(self, text="Need a decision.", **kw):
        return self.note(text, for_operator=True, **kw)

    def listed(self, **kw):
        return [n["id"] for n in op.notes_for_operator(**kw)["notes"]]

    def test_a_handled_note_leaves_the_list_and_agents_see_the_mark(self):
        note = self.flagged()
        before = reads.get_task(self.task)["revision"]
        self.assertEqual(op.handle_note(note),
                         {"task": self.task, "note": note, "reply": None})
        self.assertEqual((self.listed(), op.notes_for_operator()["total"]), ([], 0))
        self.assertEqual(self.listed(handled=True), [note])
        got = reads.get_task(self.task)
        self.assertEqual(([n["handled"] for n in got["notes"]], got["revision"]),
                         ([True], before))
        last = op.history(self.task)["history"][-1]
        self.assertEqual((last["author"], last["action"], last["detail"]),
                         (reg.taskdb.OPERATOR, "handle_note",
                          {"note_id": note, "handled": True, "reply": None,
                           "reply_id": None, "actor": None}))

    def test_a_reply_is_the_operators_note_in_the_same_write(self):
        note = self.flagged()
        reply = op.handle_note(note, reply="Use the second one.")["reply"]
        self.assertEqual([(n["id"], n["author"], n["text"], n["for_operator"],
                           n["reply_to"]) for n in reads.get_task(self.task)["notes"]],
                         [(note, ALICE, "Need a decision.", True, None),
                          (reply, reg.taskdb.OPERATOR, "Use the second one.", False,
                           note)])
        written = op.history(self.task)["history"]
        self.assertEqual([h["action"] for h in written], ["create", "note", "handle_note"])
        self.assertEqual((written[-1]["detail"]["reply"], written[-1]["detail"]["reply_id"]),
                         ("Use the second one.", reply))

    def test_the_operator_can_put_one_back_on_the_list(self):
        note = self.flagged()
        op.handle_note(note)
        op.handle_note(note, handled=False)
        self.assertEqual((self.listed(), self.listed(handled=True)), ([note], []))
        self.assertFalse(reads.get_task(self.task)["notes"][0]["handled"])

    def test_only_a_note_marked_for_the_operator_is_handled(self):
        plain, note = self.note(), self.flagged()
        refusal = self.refused(op.handle_note, plain, reply="Noted.")
        self.assertIn("not marked for the operator", refusal.reason)
        for bad in (999, "1", True):
            with self.subTest(note=bad):
                self.refused(op.handle_note, bad)
        self.refused(op.handle_note, note, handled="yes")
        for bad in ("", "  ", "x" * (notes.NOTE_MAX + 1), 7, "half \ud800"):
            with self.subTest(reply=bad):
                self.refused(op.handle_note, note, reply=bad)
        self.assertEqual(self.texts(), ["Seen this.", "Need a decision."])
        self.assertEqual(self.listed(), [note])

    def test_a_hidden_note_is_on_neither_list_nor_in_the_total(self):
        note, handled = self.flagged(), self.flagged("Old question.")
        op.handle_note(handled)
        op.hide_note(note)
        op.hide_note(handled)
        for flag in (False, True):
            with self.subTest(handled=flag):
                self.assertEqual(op.notes_for_operator(handled=flag),
                                 {"notes": [], "total": 0})

    def test_the_list_comes_a_page_at_a_time_with_the_total(self):
        page_size = op.PAGE
        made = [self.flagged(f"Q{i}") for i in range(page_size + 3)]
        other = op.create("gadgets", "T", "B", "open")["task"]
        elsewhere = agent.add_note(BOB, "gadgets", other, "Q", for_operator=True)["note"]
        op.handle_note(made[0])
        first = op.notes_for_operator("widgets")
        self.assertEqual(first["total"], page_size + 2)
        self.assertEqual([n["id"] for n in first["notes"]], made[3:][::-1])
        seen, page = [], first["notes"]
        for _ in range(10):
            if not page:
                break
            seen += [n["id"] for n in page]
            page = op.notes_for_operator("widgets", before=page[-1]["id"])["notes"]
        self.assertEqual(seen, made[1:][::-1])
        self.assertEqual(op.notes_for_operator()["total"], page_size + 3)
        self.assertEqual(self.listed()[0], elsewhere)
        self.assertEqual(op.notes_for_operator("widgets", handled=True)["total"], 1)
        for bad in ("1", 0, True):
            with self.subTest(before=bad):
                self.refused(op.notes_for_operator, before=bad)
        self.refused(op.notes_for_operator, handled=None)


class ReadingTests(_Store):
    def test_a_read_carries_the_latest_notes_and_the_total(self):
        for i in range(notes.IN_READ + 5):
            self.note(f"Note {i}")
        got = reads.get_task(self.task)
        self.assertEqual(got["notes_total"], notes.IN_READ + 5)
        self.assertEqual([n["text"] for n in got["notes"]],
                         [f"Note {i}" for i in range(5, notes.IN_READ + 5)])

    def test_each_task_counts_its_own_notes(self):
        other = op.create("widgets", "Other", "B", "open")["task"]
        self.note()
        self.note(task=other)
        self.note(task=other)
        totals = {t["id"]: t["notes_total"] for t in reads.list_tasks("widgets")["tasks"]}
        self.assertEqual(totals, {self.task: 1, other: 2})

    def test_a_refusal_names_what_was_wrong(self):
        note = self.note()
        self.assertIn("not a note id", self.refused(op.hide_note, "1").reason)
        self.assertIn("not a note id",
                      self.refused(reads.task_notes, self.task, before="1").reason)
        self.assertIn("hidden is true or false",
                      self.refused(op.hide_note, note, hidden="yes").reason)

    def test_paging_back_reaches_every_note_once(self):
        for i in range(notes.IN_READ * 2 + 3):
            self.note(f"Note {i}")
        seen, page = [], reads.get_task(self.task)["notes"]
        for _ in range(10):
            if not page:
                break
            seen = page + seen
            page = reads.task_notes(self.task, before=page[0]["id"])
        self.assertEqual([n["text"] for n in seen],
                         [f"Note {i}" for i in range(notes.IN_READ * 2 + 3)])
        self.refused(reads.task_notes, self.task, before="1")

    def test_notes_for_the_operator_newest_first_by_repo(self):
        other = op.create("gadgets", "T", "B", "open")["task"]
        first = self.note("Need a decision.", for_operator=True)
        self.note("Just saying.")
        second = agent.add_note(BOB, "gadgets", other, "Blocked on access.",
                                for_operator=True)["note"]
        self.assertEqual([n["id"] for n in op.notes_for_operator()["notes"]],
                         [second, first])
        self.assertEqual([n["id"] for n in op.notes_for_operator("widgets")["notes"]],
                         [first])
        self.refused(op.notes_for_operator, "gizmos")


class ConditionalReadTests(_Store):
    """``reads.get_task`` given the revision and notes mark of an earlier read: unchanged
    only while the body, plan, answers and notes are as that read had them, and the
    rest of the reply live either way."""

    HELD = frozenset({"body", "plan", "answers", "notes"})

    def known(self, task=None):
        got = reads.get_task(task or self.task)
        return got["revision"], got["notes_mark"]

    def again(self, known, task=None):
        return reads.get_task(task or self.task, *known)

    def assertFull(self, got, task=None):
        self.assertNotIn("unchanged", got)
        self.assertEqual(got, reads.get_task(task or self.task))

    def assertUnchanged(self, got, new_notes=()):
        self.assertIs(got.get("unchanged"), True, got)
        self.assertEqual(self.HELD & set(got), set())
        self.assertEqual([n["text"] for n in got["new_notes"]], list(new_notes))

    def test_given_neither_it_is_the_full_read(self):
        self.note()
        full = reads.get_task(self.task)
        self.assertEqual(set(full), {
            "id", "repo", "title", "state", "severity", "kind", "parent", "blocked",
            "claim", "ready", "notes_total", "revision", "body", "plan", "answers",
            "notes", "notes_mark", "children", "blockers", "created_at", "updated_at"})
        self.assertEqual(reads.get_task(self.task, None, None), full)
        self.assertEqual(self.detail(), full)

    def test_unchanged_leaves_out_what_the_caller_holds(self):
        self.note()
        known = self.known()
        got = self.again(known)
        self.assertUnchanged(got)
        full = reads.get_task(self.task)
        self.assertEqual(got, {k: v for k, v in full.items() if k not in self.HELD}
                         | {"unchanged": True, "new_notes": []})
        self.assertEqual(got["notes_mark"], known[1])

    def test_new_notes_come_alone_with_the_new_mark(self):
        self.note("Old.")
        known = self.known()
        self.note("New.")
        self.note("Newer.")
        got = self.again(known)
        self.assertUnchanged(got, ["New.", "Newer."])
        self.assertEqual((got["notes_mark"], got["notes_total"]),
                         (reads.get_task(self.task)["notes_mark"], 3))
        self.assertUnchanged(self.again((got["revision"], got["notes_mark"])))

    def test_as_many_new_notes_as_a_read_carries_and_no_more(self):
        known = self.known()
        for i in range(notes.IN_READ):
            self.note(f"Note {i}")
        self.assertUnchanged(self.again(known), [f"Note {i}" for i in range(notes.IN_READ)])
        self.note("One more.")
        self.assertFull(self.again(known))

    def test_a_moved_revision_is_the_full_read(self):
        known = self.known()
        op.edit(self.task, known[0], body="Do it otherwise.")
        got = self.again(known)
        self.assertFull(got)
        self.assertEqual(got["body"], "Do it otherwise.")

    def test_a_claim_taken_is_the_full_read(self):
        known = self.known()
        agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])
        self.assertFull(self.again(known))

    def test_an_expired_claim_swept_is_the_full_read(self):
        clock = [reg.claims.now()]
        patched = mock.patch.object(reg.claims, "now", lambda: clock[0])
        patched.start()
        self.addCleanup(patched.stop)
        agent.claim_work(ALICE, "widgets", self.task, "fix", ["."])
        known = self.known()
        clock[0] += reg.claims.CLAIM_SECONDS + 1
        self.assertUnchanged(self.again(known))
        other = op.create("widgets", "Other", "B", "open")["task"]
        agent.claim_work(BOB, "widgets", other, "other", ["."])  # sweeps every claim
        self.assertFull(self.again(known))

    def test_what_moves_no_revision_is_read_live_on_an_unchanged_reply(self):
        clock = [reg.claims.now()]
        patched = mock.patch.object(reg.claims, "now", lambda: clock[0])
        patched.start()
        self.addCleanup(patched.stop)
        parent = op.create("widgets", "Parent", "B", "open")["task"]
        blocker = op.create("widgets", "Blocker", "B", "open")["task"]
        task = op.create("widgets", "T", "B", "open", parent=parent,
                         blocked_by=[blocker])["task"]
        token = agent.claim_work(ALICE, "widgets", task, "fix", ["src"])["token"]
        known = self.known(task)

        def live(change, see):
            change()
            got = self.again(known, task)
            self.assertUnchanged(got)
            self.assertEqual(see(got), see(reads.get_task(task)))
            return see(got)

        cases = {
            "progress": (lambda: agent.update(ALICE, "widgets", task, token,
                                              progress="Halfway."),
                         lambda got: got["claim"]["progress"], "Halfway."),
            "branch": (lambda: agent.update(ALICE, "widgets", task, token, branch="fix-2"),
                       lambda got: got["claim"]["branch"], "fix-2"),
            "footprint": (lambda: agent.update(ALICE, "widgets", task, token,
                                               footprint=["docs"]),
                          lambda got: got["claim"]["footprint"], ["docs"]),
            "a blocker closing": (
                lambda: op.move(blocker, reads.get_task(blocker)["revision"], "closed"),
                lambda got: (got["blocked"], got["blockers"][0]["state"]),
                (False, "closed")),
            "a child added": (lambda: op.create("widgets", "Child", "B", "open",
                                                parent=task),
                              lambda got: [c["title"] for c in got["children"]], ["Child"]),
            "the parent's state": (
                lambda: op.move(parent, reads.get_task(parent)["revision"], "deferred"),
                lambda got: got["parent"]["state"], "deferred"),
            # The blocker closed above, so a lapsed claim leaves the task ready.
            "a claim expiring unswept": (
                lambda: clock.__setitem__(0, clock[0] + reg.claims.CLAIM_SECONDS + 1),
                lambda got: (got["claim"], got["ready"]), (None, True)),
            "the repo renamed": (lambda: op.rename_repo("widgets", "gizmos"),
                                 lambda got: got["repo"], "gizmos"),
        }
        for case, (change, see, expected) in cases.items():
            with self.subTest(case):
                self.assertEqual(live(change, see), expected)

    def test_a_note_hidden_or_shown_is_the_full_read(self):
        # (which notes start hidden, the change, whether the count stays)
        cases = {
            "hide one, add another": (
                (False, False),
                lambda task, made: (op.hide_note(made[0]), self.note("Added.", task=task)),
                True),
            "hide an old one, show another": (
                (False, True, False),
                lambda task, made: (op.hide_note(made[0]),
                                    op.hide_note(made[1], hidden=False)),
                True),
            "show an old hidden one": (
                (True, False), lambda task, made: op.hide_note(made[0], hidden=False),
                False),
            "hide the latest": (
                (False, False), lambda task, made: op.hide_note(made[1]), False),
        }
        for case, (hidden, change, same_count) in cases.items():
            with self.subTest(case):
                task = op.create("widgets", case, "B", "open")["task"]
                made = [self.note(f"Note {i}", task=task) for i in range(len(hidden))]
                for note, hide in zip(made, hidden):
                    if hide:
                        op.hide_note(note)
                before = reads.get_task(task)
                change(task, made)
                after = reads.get_task(task)
                self.assertEqual(after["revision"], before["revision"])
                if same_count:
                    self.assertEqual(after["notes_total"], before["notes_total"])
                self.assertFull(self.again((before["revision"], before["notes_mark"]),
                                           task), task)

    def test_a_note_marked_handled_or_not_is_the_full_read(self):
        note = self.note("Need a decision.", for_operator=True)
        known = self.known()
        op.handle_note(note)
        self.assertFull(self.again(known))
        known = self.known()
        op.handle_note(note, handled=False)
        self.assertFull(self.again(known))

    def test_a_hidden_note_past_the_mark_is_never_a_new_one(self):
        known = self.known()
        op.hide_note(self.note("Hidden."))
        # Nor does the mark name it: a hidden note is in no agent's read.
        self.assertEqual(reads.get_task(self.task)["notes_mark"], known[1])
        self.note("Shown.")
        self.assertUnchanged(self.again(known), ["Shown."])

    def test_a_mark_from_another_task_never_matches(self):
        other = op.create("widgets", "Other", "B", "open")["task"]
        mine, theirs = self.known(), self.known(other)
        self.assertEqual((mine[0], mine[1].split(".")[0]), (theirs[0], theirs[1].split(".")[0]))
        self.assertFull(self.again(theirs))
        self.assertFull(self.again(mine, other), other)

    def test_the_digest_tells_each_note_from_its_flag(self):
        # Written without separators, note 1 handled and note 2 not would read "1120",
        # as note 112 not handled alone does.
        first = self.note("Need a decision.", for_operator=True)
        self.assertEqual(first, 1)
        op.handle_note(first)
        self.assertEqual(self.note(), 2)

        def digest(latest):
            with reg.taskdb.reading() as conn:
                return notes.digest(conn, self.task, latest)

        handled_one_and_two = digest(2)
        made = [self.note(f"Note {i}") for i in range(3, 113)]
        self.assertEqual(made[-1], 112)
        op.hide_notes([first, 2, *made[:-1]])
        self.assertEqual([n["id"] for n in reads.get_task(self.task)["notes"]], [112])
        self.assertNotEqual(digest(112), handled_one_and_two)

    def test_a_bad_known_value_is_refused(self):
        revision, mark = self.known()
        for bad in (True, "1", 0, -1, 1.0):
            with self.subTest(revision=bad):
                self.assertIn("is not a revision",
                              self.refused(reads.get_task, self.task, bad, mark).reason)
        too_far = f"{reg.tasks.ID_MAX + 1}.{'0' * 16}"
        for bad in (5, ["0." + "0" * 16], "", "abc", "0.xyz", f"0.{'0' * 15}",
                    f"0.{'0' * 17}", f"01.{'0' * 16}", f"0.{'A' * 16}", too_far,
                    f"{'1' * 5000}.{'0' * 16}", f"\u0661.{'0' * 16}"):
            with self.subTest(mark=bad):
                self.assertIn("is not a notes mark",
                              self.refused(reads.get_task, self.task, revision, bad).reason)
        self.assertEqual(reads.get_task(self.task, revision,
                                        f"{reg.tasks.ID_MAX}.{'0' * 16}")["revision"],
                         revision)
        for given in ((revision, None), (None, mark)):
            with self.subTest(given=given):
                self.assertIn("come together",
                              self.refused(reads.get_task, self.task, *given).reason)

    def test_a_note_posted_mid_read_is_in_the_reply_or_past_its_mark(self):
        self.note("Before.")
        visible, posted = notes.visible, []

        def then_post(*args, **kw):
            found = visible(*args, **kw)
            if not posted:
                posted.append(self.note("Mid-read."))
            return found

        with mock.patch.object(notes, "visible", then_post):
            got = reads.get_task(self.task)
        latest = int(got["notes_mark"].split(".")[0])
        self.assertEqual(([n["text"] for n in got["notes"]], got["notes_total"]),
                         (["Before."], 1))
        self.assertLess(latest, posted[0])
        self.assertUnchanged(self.again((got["revision"], got["notes_mark"])),
                             ["Mid-read."])


if __name__ == "__main__":
    unittest.main()
