import json
import tempfile
import unittest
from pathlib import Path

from casehunter.interchange import export_bundle, export_html, timeline
from casehunter.storage import Store


class TasksTimelineTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "test.db")
        self.case = self.store.create_case("Synthetic case")
        self.other = self.store.create_case("Other case")

    def test_task_crud_scoped_to_case(self):
        task_id = self.store.add_task(
            self.case, "Review synthetic finding", assignee="analyst",
            status="todo", priority="high", due_date="2026-12-20")
        tasks = self.store.list_tasks(self.case)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["due_date"], "2026-12-20")
        self.assertEqual(tasks[0]["completed_at"], "")
        self.store.update_task(
            self.case, task_id, title="Review synthetic finding",
            assignee="analyst", status="done", priority="high",
            due_date="2026-12-20")
        done = self.store.list_tasks(self.case, status="done")
        self.assertEqual(len(done), 1)
        self.assertTrue(done[0]["completed_at"])
        # Reopening clears the completion stamp.
        self.store.update_task(
            self.case, task_id, title="Review synthetic finding",
            status="doing")
        self.assertEqual(self.store.list_tasks(self.case)[0]
                         ["completed_at"], "")
        # Another case cannot see, edit or delete the task.
        self.assertEqual(self.store.list_tasks(self.other), [])
        with self.assertRaises(ValueError):
            self.store.update_task(self.other, task_id, title="Hijack")
        with self.assertRaises(ValueError):
            self.store.delete_task(self.other, task_id)
        self.store.delete_task(self.case, task_id)
        self.assertEqual(self.store.list_tasks(self.case), [])

    def test_task_validation(self):
        with self.assertRaises(ValueError):
            self.store.add_task(self.case, "  ")
        with self.assertRaises(ValueError):
            self.store.add_task(self.case, "Task", status="whenever")
        with self.assertRaises(ValueError):
            self.store.add_task(self.case, "Task", due_date="20/12/2026")
        with self.assertRaises(ValueError):
            self.store.add_task(self.case, "Task", due_date="2026-02-30")

    def test_open_tasks_sort_before_done_by_due_date(self):
        self.store.add_task(self.case, "Done task", status="done")
        self.store.add_task(self.case, "Later", due_date="2027-01-10")
        self.store.add_task(self.case, "Sooner", due_date="2026-12-19")
        self.store.add_task(self.case, "No due date")
        titles = [row["title"] for row in self.store.list_tasks(self.case)]
        self.assertEqual(titles,
                         ["Sooner", "Later", "No due date", "Done task"])

    def test_unified_timeline_covers_everything(self):
        self.store.add_finding(
            self.case, title="Synthetic finding",
            event_at="2026-01-01T10:00:00+00:00",
            observed_at="2026-01-02T10:00:00+00:00")
        self.store.add_entity(self.case, "domain", "example.test")
        self.store.add_note(self.case, "Synthetic note")
        self.store.add_attachment(
            self.case, "evidence.txt", b"synthetic",
            collected_by="analyst")
        self.store.add_task(self.case, "Open task", assignee="analyst",
                            due_date="2027-01-01")
        self.store.add_task(self.case, "Finished task", status="done")
        events = timeline(self.store.snapshot(self.case))
        types = {row["type"] for row in events}
        self.assertTrue(
            {"event_at", "observed_at", "entity", "note", "attachment",
             "custody", "task", "task_due", "task_done"} <= types)
        # A completed task has no pending due entry.
        self.assertFalse(any(row["type"] == "task_due"
                             and row["title"] == "Finished task"
                             for row in events))
        # Search reaches tasks and entities too.
        self.assertTrue(timeline(self.store.snapshot(self.case),
                                 "Open task"))
        self.assertTrue(timeline(self.store.snapshot(self.case),
                                 "example.test"))
        # Newest first.
        dates = [row["date"] for row in events]
        self.assertEqual(dates[0], max(dates))

    def test_tasks_travel_in_bundle_and_html(self):
        self.store.add_task(self.case, "<script>alert(1)</script>",
                            assignee="analyst", due_date="2026-12-20")
        snapshot = self.store.snapshot(self.case)
        bundle = json.loads(export_bundle(snapshot))
        self.assertEqual(len(bundle["tasks"]), 1)
        report = export_html(snapshot).decode("utf-8")
        self.assertIn("Tareas", report)
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;", report)

    def test_demo_case_has_synthetic_tasks(self):
        demo = self.store.create_demo()
        tasks = self.store.list_tasks(demo)
        self.assertEqual(len(tasks), 2)
        self.assertTrue(all("DEMO" in row["title"] for row in tasks))


if __name__ == "__main__":
    unittest.main()
