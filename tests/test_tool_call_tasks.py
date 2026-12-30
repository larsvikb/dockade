# SPDX-License-Identifier: Apache-2.0
"""Guards over what the gateway keeps of held calls followed as MCP tasks.

The map alone, under a clock the tests move. That a poll claims once and only on an
approval is tests/test_tool_execution.py's; here is what the map must do for that to
hold, how long it keeps what, and what a finished result may cost.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from _loader import load_call_tasks

A, B, C = "a" * 32, "b" * 32, "c" * 32
CLIENT, OTHER = "172.30.0.5", "172.30.0.6"
HOUR = 3600


class CallTaskTestCase(unittest.TestCase):

    def setUp(self):
        self.tasks = load_call_tasks()
        self.now = 1000.0
        for name in ("time", "monotonic"):
            patcher = mock.patch.object(self.tasks.time, name, lambda: self.now)
            patcher.start()
            self.addCleanup(patcher.stop)

    def status(self, token=A, client=CLIENT) -> str:
        return self.tasks.current(token, client).status

    def finished(self, token, wire: bytes = b"{}", client=CLIENT) -> None:
        self.tasks.start(token, client)
        self.tasks.finish(token, client, wire)

    def kept(self, *tokens) -> list[str]:
        return [token for token in tokens if self.tasks.claimed(token, CLIENT)]


class StateTests(CallTaskTestCase):

    def test_a_task_goes_from_waiting_through_running_to_its_result(self):
        self.assertEqual(self.tasks.confirm(A, CLIENT),
                         (A, "working", 1000.0, 1000.0, "Held for human approval.", None))
        self.now = 1010.0
        running = (A, "working", 1000.0, 1010.0, "Approved; its result is on its way.",
                   None)
        self.assertEqual(self.tasks.start(A, CLIENT), running)
        self.now = 1020.0
        self.assertEqual(self.tasks.current(A, CLIENT), running)
        self.tasks.finish(A, CLIENT, b'{"b": 1}')
        self.now = 1030.0
        done = self.tasks.current(A, CLIENT)
        self.assertEqual(done[:5], (A, "completed", 1000.0, 1020.0, "Finished."))
        self.assertEqual(done.result.wire, b'{"b": 1}')

    def test_an_id_not_known_here_reads_as_waiting_and_is_not_kept(self):
        self.assertEqual(self.tasks.current(A, CLIENT),
                         (A, "working", 1000.0, 1000.0, "Held for human approval.", None))
        self.now = 1001.0
        self.assertEqual(self.tasks.current(A, CLIENT).created, 1001.0)

    def test_confirming_again_changes_nothing(self):
        self.tasks.confirm(A, CLIENT)
        self.finished(B)
        self.now = 1005.0
        self.assertEqual(self.tasks.confirm(A, CLIENT).created, 1000.0)
        self.assertEqual(self.tasks.confirm(B, CLIENT).status, "completed")

    def test_one_poll_may_claim_at_a_time(self):
        self.assertIsNone(self.tasks.begin(A, CLIENT))
        self.assertEqual(self.tasks.begin(A, CLIENT).status, "working")
        self.assertIsNone(self.tasks.begin(B, CLIENT))
        self.tasks.end(A, CLIENT)
        self.assertIsNone(self.tasks.begin(A, CLIENT))

    def test_a_claimed_task_is_never_claimed_again(self):
        self.tasks.start(A, CLIENT)
        self.assertEqual(self.tasks.begin(A, CLIENT).status, "working")
        self.tasks.finish(A, CLIENT, b"{}")
        self.assertEqual(self.tasks.begin(A, CLIENT).status, "completed")

    def test_each_client_has_its_own(self):
        self.finished(A)
        self.assertIsNone(self.tasks.begin(A, OTHER))
        self.assertEqual(self.status(A, OTHER), "working")
        self.assertFalse(self.tasks.claimed(B, CLIENT))
        self.tasks.forget(A, OTHER)
        self.assertEqual(self.status(), "completed")

    def test_claimed_covers_a_claim_on_its_way(self):
        self.tasks.confirm(A, CLIENT)
        self.assertFalse(self.tasks.claimed(A, CLIENT))
        self.tasks.begin(A, CLIENT)
        self.assertTrue(self.tasks.claimed(A, CLIENT))
        self.assertFalse(self.tasks.claimed(A, OTHER))

    def test_only_a_waiting_task_is_forgotten(self):
        self.tasks.confirm(A, CLIENT)
        self.tasks.start(B, CLIENT)
        self.now = 1005.0
        self.tasks.forget(A, CLIENT)
        self.tasks.forget(B, CLIENT)
        self.tasks.forget(C, CLIENT)
        self.assertEqual(self.tasks.current(A, CLIENT).created, 1005.0)
        self.assertEqual(self.kept(A, B), [B])


class KeepTests(CallTaskTestCase):

    def test_a_waiting_task_goes_an_hour_after_its_last_poll(self):
        for touch in (self.tasks.confirm, self.tasks.current,
                      lambda *key: (self.tasks.begin(*key), self.tasks.current(*key))):
            with self.subTest(touch=touch):
                self.tasks.clear()
                self.now = 1000.0
                self.tasks.confirm(A, CLIENT)
                self.now += HOUR - 1
                touch(A, CLIENT)
                self.now += HOUR - 1
                self.assertEqual(self.tasks.current(A, CLIENT).created, 1000.0)
                self.now += HOUR
                self.assertEqual(self.tasks.current(A, CLIENT).created, self.now)

    def test_a_finished_task_goes_an_hour_after_it_finished_however_often_polled(self):
        self.finished(A)
        self.now += HOUR - 1
        self.assertEqual(self.status(), "completed")
        self.now += 1
        self.assertEqual(self.status(), "working")
        self.assertFalse(self.tasks.claimed(A, CLIENT))

    def test_a_running_task_is_never_dropped(self):
        self.tasks.start(A, CLIENT)
        self.now += 100 * HOUR
        self.assertTrue(self.tasks.claimed(A, CLIENT))
        self.tasks.finish(A, CLIENT, b"{}")
        self.assertEqual(self.status(), "completed")


class BytesTests(CallTaskTestCase):

    def setUp(self):
        super().setUp()
        self.tasks.MAX_BYTES = 1000

    def test_the_oldest_results_go_first_and_no_more_than_needed(self):
        # Started in the other order: it is the finish that ages a result.
        for token in (C, B, A):
            self.tasks.start(token, CLIENT)
        self.finished(A, b"x" * 400)
        self.finished(B, b"x" * 400)
        self.tasks.finish(C, CLIENT, b"x" * 200)
        self.assertEqual([self.status(t) for t in (A, B, C)], ["completed"] * 3)
        self.finished("d" * 32, b"x" * 300)
        self.assertEqual(self.kept(A, B, C, "d" * 32), [B, C, "d" * 32])

    def test_what_holds_no_result_is_not_dropped_for_room(self):
        self.tasks.confirm(A, CLIENT)
        self.tasks.start(B, CLIENT)
        self.finished(C, b"x" * 1000)
        self.now = 1001.0
        self.assertEqual(self.tasks.current(A, CLIENT).created, 1000.0)
        self.assertEqual(self.kept(B, C), [B, C])

    def test_a_result_at_the_bound_is_kept_and_one_past_it_says_the_call_ran(self):
        self.finished(A, b"x" * 1000)
        self.assertEqual(self.tasks.current(A, CLIENT).result.wire, b"x" * 1000)
        self.finished(B, b"x" * 1001)
        task = self.tasks.current(B, CLIENT)
        self.assertEqual(task.status, "completed")
        self.assertEqual(json.loads(task.result.wire), {
            "content": [{"type": "text", "text":
                         "The call was made and answered, but its result, 1001 bytes, is "
                         "more than the gateway keeps for a task, so it cannot reach you. "
                         "Do not assume the call did not happen."}],
            "isError": True})


if __name__ == "__main__":
    unittest.main()
