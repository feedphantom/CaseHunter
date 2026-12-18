import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from casehunter import storage
from casehunter.interchange import export_bundle, export_html
from casehunter.storage import Store

CONTENT = b"Synthetic evidence bytes for tests only.\n"


class AttachmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "casehunter.db")
        self.case = self.store.create_case("Investigation")

    def add(self, case=None, **kwargs):
        kwargs.setdefault("collected_by", "synthetic analyst")
        kwargs.setdefault("source", "Synthetic fixture")
        return self.store.add_attachment(case or self.case, "evidence.txt", CONTENT, **kwargs)

    def test_add_records_sha256_size_and_opening_custody_event(self):
        attachment_id = self.add(description="Fictional file", content_type="text/plain",
                                 collected_at="2026-01-15T10:00:00+00:00")
        row = Store(self.store.path).get_attachment(self.case, attachment_id)
        self.assertEqual(row["sha256"], hashlib.sha256(CONTENT).hexdigest())
        self.assertEqual(row["size_bytes"], len(CONTENT))
        self.assertEqual(row["content_type"], "text/plain")
        self.assertEqual(self.store.read_attachment(self.case, attachment_id), CONTENT)
        events = self.store.list_custody_events(self.case, attachment_id)
        self.assertEqual([event["event_type"] for event in events], ["added"])
        self.assertEqual(events[0]["actor"], "synthetic analyst")
        self.assertEqual(events[0]["prev_hash"], "0" * 64)
        self.assertEqual(events[0]["attachment_sha256"], row["sha256"])
        self.assertTrue(self.store.verify_custody_chain(self.case, attachment_id)["ok"])
        stored = self.store.attachments_dir / row["stored_name"]
        self.assertTrue(stored.is_file())
        self.assertEqual(stored.read_bytes(), CONTENT)

    def test_filename_cannot_escape_and_content_type_is_sanitized(self):
        attachment_id = self.store.add_attachment(
            self.case, "../../outside/<script>.txt", CONTENT, content_type="text/html; charset=utf-8")
        row = self.store.get_attachment(self.case, attachment_id)
        self.assertEqual(row["filename"], "<script>.txt")
        self.assertEqual(row["content_type"], "application/octet-stream")
        self.assertFalse((Path(self.temp.name) / "outside").exists())
        windows_id = self.store.add_attachment(self.case, "..\\..\\evil.bin", CONTENT)
        self.assertEqual(self.store.get_attachment(self.case, windows_id)["filename"], "evil.bin")
        with self.assertRaises(ValueError):
            self.store.add_attachment(self.case, "../", CONTENT)

    def test_attachments_are_case_scoped_and_finding_link_is_checked(self):
        other = self.store.create_case("Other")
        finding_id = self.store.add_finding(self.case, title="Synthetic finding")
        attachment_id = self.add(finding_id=finding_id)
        self.assertEqual(self.store.list_attachments(other), [])
        for call in (lambda: self.store.get_attachment(other, attachment_id),
                     lambda: self.store.read_attachment(other, attachment_id),
                     lambda: self.store.verify_attachment(other, attachment_id),
                     lambda: self.store.list_custody_events(other, attachment_id),
                     lambda: self.store.log_custody_event(other, attachment_id, "note", "x"),
                     lambda: self.add(other, finding_id=finding_id)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(len(self.store.list_attachments(other)), 0)

    def test_oversize_and_bad_inputs_write_nothing(self):
        with patch.object(storage, "MAX_ATTACHMENT_BYTES", 4):
            with self.assertRaises(ValueError):
                self.add()
        with self.assertRaises(ValueError):
            self.store.add_attachment(self.case, "x.txt", "not bytes")
        with self.assertRaises(ValueError):
            self.add(collected_at="2026-01-15")
        with self.assertRaises(ValueError):
            self.add("missing-case")
        self.assertEqual(self.store.list_attachments(self.case), [])
        self.assertFalse(self.store.attachments_dir.exists())

    def test_manual_custody_events_extend_the_chain(self):
        attachment_id = self.add()
        self.store.log_custody_event(self.case, attachment_id, "accessed", "analyst a", "Reviewed locally")
        self.store.log_custody_event(self.case, attachment_id, "transferred", "analyst a",
                                     "Copy handed to synthetic recipient for training")
        self.store.log_custody_event(self.case, attachment_id, "exported", "analyst b")
        events = self.store.list_custody_events(self.case, attachment_id)
        self.assertEqual([e["event_type"] for e in events],
                         ["added", "accessed", "transferred", "exported"])
        for previous, current in zip(events, events[1:], strict=False):
            self.assertEqual(current["prev_hash"], previous["event_hash"])
        self.assertTrue(self.store.verify_custody_chain(self.case, attachment_id)["ok"])
        # Analysts cannot forge application events, omit the actor, or
        # record a transfer without saying to whom and why.
        for args in (("verified", "a", ""), ("added", "a", ""), ("note", " ", ""),
                     ("transferred", "a", "  "), ("deleted", "a", "")):
            with self.assertRaises(ValueError):
                self.store.log_custody_event(self.case, attachment_id, *args)
        self.assertEqual(len(self.store.list_custody_events(self.case, attachment_id)), 4)

    def test_verify_logs_success_and_detects_tampered_or_missing_file(self):
        attachment_id = self.add()
        result = self.store.verify_attachment(self.case, attachment_id, "analyst a")
        self.assertTrue(result["ok"] and result["chain_ok"])
        row = self.store.get_attachment(self.case, attachment_id)
        stored = self.store.attachments_dir / row["stored_name"]
        stored.write_bytes(b"tampered synthetic bytes")
        result = self.store.verify_attachment(self.case, attachment_id, "analyst a")
        self.assertFalse(result["ok"])
        self.assertEqual(result["actual_sha256"],
                         hashlib.sha256(b"tampered synthetic bytes").hexdigest())
        with self.assertRaises(ValueError):
            self.store.read_attachment(self.case, attachment_id)
        stored.unlink()
        result = self.store.verify_attachment(self.case, attachment_id)
        self.assertFalse(result["ok"])
        self.assertTrue(result["missing"])
        types = [e["event_type"] for e in self.store.list_custody_events(self.case, attachment_id)]
        self.assertEqual(types, ["added", "verified", "verification_failed", "verification_failed"])

    def test_rewriting_a_custody_event_breaks_the_chain(self):
        attachment_id = self.add()
        self.store.log_custody_event(self.case, attachment_id, "note", "analyst a", "Original note")
        with self.store.connection() as conn:
            conn.execute("UPDATE custody_events SET note='Rewritten' WHERE event_type='note'")
        chain = self.store.verify_custody_chain(self.case, attachment_id)
        self.assertFalse(chain["ok"])
        self.assertIsNotNone(chain["broken_at_seq"])
        result = self.store.verify_attachment(self.case, attachment_id, "analyst a")
        self.assertTrue(result["ok"])  # the file itself is untouched
        self.assertFalse(result["chain_ok"])
        last = self.store.list_custody_events(self.case, attachment_id)[-1]
        self.assertEqual(last["event_type"], "verification_failed")

    def test_same_content_can_be_acquired_twice_with_separate_logs(self):
        first, second = self.add(), self.add()
        self.assertNotEqual(first, second)
        rows = self.store.list_attachments(self.case)
        self.assertEqual(rows[0]["sha256"], rows[1]["sha256"])
        self.assertNotEqual(rows[0]["stored_name"], rows[1]["stored_name"])

    def test_empty_file_is_allowed_and_hashes_as_empty(self):
        attachment_id = self.store.add_attachment(self.case, "empty.log", b"")
        row = self.store.get_attachment(self.case, attachment_id)
        self.assertEqual(row["sha256"], hashlib.sha256(b"").hexdigest())
        self.assertTrue(self.store.verify_attachment(self.case, attachment_id)["ok"])

    def test_delete_case_removes_attachment_files_and_rows(self):
        attachment_id = self.add()
        stored = self.store.attachments_dir / self.store.get_attachment(self.case, attachment_id)["stored_name"]
        self.store.delete_case(self.case, "Investigation")
        self.assertFalse(stored.exists())
        with self.store.connection() as conn:
            for table in ("attachments", "custody_events"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)

    def test_existing_database_without_attachment_tables_is_migrated(self):
        path = Path(self.temp.name) / "old.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE cases (id TEXT PRIMARY KEY, title TEXT NOT NULL,"
                     " description TEXT NOT NULL, status TEXT NOT NULL, priority TEXT NOT NULL,"
                     " tags TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,"
                     " closed_at TEXT NOT NULL DEFAULT '')")
        conn.commit()
        conn.close()
        store = Store(path)
        case = store.create_case("Migrated")
        attachment_id = store.add_attachment(case, "evidence.txt", CONTENT)
        self.assertTrue(store.verify_attachment(case, attachment_id)["ok"])

    def test_exports_carry_metadata_and_custody_but_never_contents(self):
        attachment_id = self.store.add_attachment(
            self.case, "<script>alert(1)</script>.txt", CONTENT,
            description="<b>synthetic</b>", source="Fixture", collected_by="analyst a")
        self.store.log_custody_event(self.case, attachment_id, "transferred", "analyst a",
                                     "Synthetic handover <script>alert(2)</script>")
        snapshot = self.store.snapshot(self.case)
        self.assertEqual(len(snapshot["attachments"]), 1)
        self.assertEqual(len(snapshot["attachments"][0]["custody_events"]), 2)

        bundle = json.loads(export_bundle(snapshot))
        exported = bundle["attachments"][0]
        self.assertEqual(exported["sha256"], hashlib.sha256(CONTENT).hexdigest())
        self.assertNotIn("stored_name", exported)
        self.assertEqual(len(exported["custody_events"]), 2)
        self.assertNotIn(CONTENT.decode().strip(), json.dumps(bundle))

        for language, heading in (("es", "Adjuntos de evidencia y cadena de custodia"),
                                  ("en", "Evidence attachments and chain of custody")):
            report = export_html(snapshot, language).decode("utf-8")
            self.assertIn(heading, report)
            self.assertIn(hashlib.sha256(CONTENT).hexdigest(), report)
            self.assertNotIn("<script>alert(1)</script>", report)
            self.assertNotIn("<script>alert(2)</script>", report)
            self.assertNotIn(CONTENT.decode().strip(), report)

        empty = export_html(self.store.snapshot(self.store.create_case("Empty")), "en").decode("utf-8")
        self.assertIn("This case has no evidence attachments.", empty)

    def test_demo_includes_a_synthetic_attachment(self):
        demo = self.store.create_demo()
        attachments = self.store.list_attachments(demo)
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]["filename"], "synthetic-evidence.txt")
        self.assertTrue(self.store.verify_attachment(demo, attachments[0]["id"])["ok"])


if __name__ == "__main__":
    unittest.main()
