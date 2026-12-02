import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from casehunter.storage import Store
from hunter_common import make_bundle


def sample_bundle(producer="WatchHunter", identifier="observation-1"):
    return make_bundle(producer, [{
        "id": identifier, "title": "Observation", "summary": "Evidence, not attribution",
        "source": "Local fixture", "source_url": "https://example.com/source",
        "observed_at": "2026-01-20T12:00:00+00:00", "event_at": "2026-01-19T10:00:00+00:00",
        "severity": "low", "kind": "fixture", "entity_values": ["example.test"],
        "evidence": {"synthetic": True}, "confidence": "high", "validation": "corroborated",
    }], [{"type": "domain", "value": "example.test", "label": "Synthetic"}])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "casehunter.db")
        self.case = self.store.create_case("Investigation", "Description", "medium", ["test"])

    def test_create_update_close_reopen_and_persistence(self):
        case = self.store.get_case(self.case)
        self.assertEqual(case["tags"], ["test"])
        self.assertEqual(case["status"], "open")
        self.store.update_case(self.case, "Renamed", "New description", "in_progress", "high", ["x"])
        self.store.update_case(self.case, "Renamed", "New description", "closed", "critical", ["x"])
        case = Store(self.store.path).get_case(self.case)
        self.assertEqual(case["status"], "closed")
        self.assertTrue(case["closed_at"])
        self.store.update_case(self.case, "Renamed", "", "open", "low", [])
        self.assertEqual(self.store.get_case(self.case)["closed_at"], "")

    def test_invalid_update_leaves_case_unchanged(self):
        original = self.store.get_case(self.case)
        with self.assertRaises(ValueError):
            self.store.update_case(self.case, "Changed", "", "invalid", "high", [])
        self.assertEqual(self.store.get_case(self.case), original)

    def test_notes_are_dated_persistent_and_case_scoped(self):
        other = self.store.create_case("Other")
        note_id = self.store.add_note(self.case, "Analyst note")
        row = Store(self.store.path).list_notes(self.case)[0]
        self.assertEqual(row["id"], note_id)
        self.assertTrue(row["created_at"])
        self.assertEqual(self.store.list_notes(other), [])
        with self.assertRaises(ValueError):
            self.store.add_note("missing", "No orphan")
        with self.assertRaises(ValueError):
            self.store.add_note(self.case, "   ")

    def test_delete_requires_exact_title_and_cascades(self):
        self.store.import_bundle(self.case, sample_bundle())
        self.store.add_note(self.case, "Delete with case")
        with self.assertRaises(ValueError):
            self.store.delete_case(self.case, "wrong")
        self.assertEqual(len(self.store.list_findings(self.case)), 1)
        self.store.delete_case(self.case, "Investigation")
        self.assertEqual(self.store.list_cases(), [])
        with self.store.connection() as conn:
            for table in ("entities", "findings", "entity_links", "notes"):
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_entities_deduplicate_and_links_cannot_cross_cases(self):
        other = self.store.create_case("Other")
        entity = self.store.add_entity(self.case, "domain", "example.test")
        self.assertEqual(self.store.add_entity(self.case, "domain", "example.test"), entity)
        external = self.store.add_entity(other, "actor", "Fictional")
        with self.assertRaises(ValueError):
            self.store.add_link(self.case, entity, external, "forbidden")
        with self.assertRaises(ValueError):
            self.store.add_link(self.case, entity, entity, "self")
        actor = self.store.add_entity(self.case, "actor", "Synthetic actor")
        self.store.add_link(self.case, actor, entity, "training relation")
        self.assertEqual(self.store.list_links(other), [])
        self.assertEqual(len(self.store.list_links(self.case)), 1)

    def test_import_deduplicates_by_case_producer_id_and_preserves_provenance(self):
        bundle = sample_bundle()
        self.assertEqual(self.store.import_bundle(self.case, bundle), {"added": 1, "skipped": 0})
        finding = self.store.list_findings(self.case)[0]
        self.assertEqual(finding["producer"], "WatchHunter")
        self.assertEqual(finding["external_id"], "observation-1")
        self.assertEqual(finding["confidence"], "unknown")
        self.assertEqual(finding["validation"], "unverified")
        self.assertEqual(finding["evidence"]["_casehunter_import"]["original_record"]["confidence"], "high")
        self.store.update_finding_review(self.case, finding["id"], "high", "corroborated")
        self.assertEqual(self.store.import_bundle(self.case, bundle), {"added": 0, "skipped": 1})
        self.assertEqual(self.store.list_findings(self.case)[0]["validation"], "corroborated")
        other = self.store.create_case("Other")
        self.assertEqual(self.store.import_bundle(other, bundle)["added"], 1)
        self.assertEqual(self.store.import_bundle(self.case, sample_bundle("DetectionHunter"))["added"], 1)
        self.assertEqual(len(self.store.list_findings(self.case)), 2)

    def test_duplicate_ids_inside_bundle_are_skipped(self):
        bundle = sample_bundle()
        bundle["findings"].append(dict(bundle["findings"][0]))
        self.assertEqual(self.store.import_bundle(self.case, bundle), {"added": 1, "skipped": 1})

    def test_watch_keyword_entities_import_without_losing_type(self):
        bundle = sample_bundle()
        bundle["entities"] = [{"type": "keyword", "value": "synthetic keyword", "label": "WatchHunter rule"}]
        self.store.import_bundle(self.case, bundle)
        self.assertEqual(self.store.list_entities(self.case)[0]["type"], "keyword")

    def test_malformed_import_is_all_or_nothing(self):
        for field, value in (("title", ""), ("observed_at", "yesterday"), ("event_at", "2026-01-01"), ("source_url", "javascript:alert(1)"), ("entity_values", "not-list")):
            with self.subTest(field=field):
                bundle = sample_bundle()
                bad = dict(bundle["findings"][0], id="bad")
                bad[field] = value
                bundle["findings"].append(bad)
                with self.assertRaises((ValueError, TypeError)):
                    self.store.import_bundle(self.case, bundle)
                self.assertEqual(self.store.list_findings(self.case), [])
                self.assertEqual(self.store.list_entities(self.case), [])
        with self.assertRaises(ValueError):
            self.store.import_bundle(self.case, b"not JSON")

    def test_database_failure_rolls_back_findings_and_entities(self):
        with self.store.connection() as conn:
            conn.execute("CREATE TRIGGER reject_entity BEFORE INSERT ON entities BEGIN SELECT RAISE(ABORT, 'fixture rejection'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.import_bundle(self.case, sample_bundle())
        self.assertEqual(self.store.list_findings(self.case), [])
        self.assertEqual(self.store.list_entities(self.case), [])

    def test_finding_review_cannot_write_another_case(self):
        self.store.import_bundle(self.case, sample_bundle())
        finding = self.store.list_findings(self.case)[0]
        other = self.store.create_case("Other")
        with self.assertRaises(ValueError):
            self.store.update_finding_review(other, finding["id"], "high", "corroborated")
        self.assertEqual(self.store.list_findings(self.case)[0]["validation"], "unverified")

    def test_search_filters_and_demo_are_local(self):
        demo = self.store.create_demo()
        findings = self.store.list_findings(demo, "synthetic", "info", "unverified")
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["evidence"]["synthetic"])
        self.assertEqual(self.store.list_findings(demo, severity="critical"), [])
        self.assertEqual(len(self.store.list_notes(demo)), 1)
        self.assertEqual(len(self.store.list_links(demo)), 1)


if __name__ == "__main__":
    unittest.main()
