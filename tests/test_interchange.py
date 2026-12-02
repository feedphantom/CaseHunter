import csv
import io
import json
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from casehunter.interchange import csv_safe, export_bundle, export_csv, export_html, mapped_bundle, read_legacy, timeline
from casehunter.storage import Store
from hunter_common import load_bundle


class DocumentParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []
        self.hrefs = []
    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, attrs))
        self.hrefs.extend(value for name, value in attrs if name == "href")


class InterchangeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "test.db")
        self.case = self.store.create_case('<script>alert("case")</script>', '<img src=x onerror=alert(1)>', tags=['<b>unsafe</b>'])
        self.store.add_note(self.case, '<script>alert("note")</script>')
        self.store.add_entity(self.case, "actor", '<script>alert("actor")</script>')
        self.store.add_finding(self.case, title='<script>alert("finding")</script>', summary='<iframe src="evil"></iframe>', source='" onmouseover="alert(1)', source_url='https://example.com/?q=\"><script>alert(1)</script>', event_at="2026-01-01T10:00:00+00:00", observed_at="2026-01-01T12:00:00+00:00", evidence={"payload": "</pre><script>alert(1)</script>"})

    def test_html_escapes_all_content_and_retains_safe_links(self):
        report = export_html(self.store.snapshot(self.case)).decode("utf-8")
        self.assertNotIn("<script>", report)
        self.assertNotIn("<iframe", report)
        self.assertIn("&lt;script&gt;", report)
        parser = DocumentParser()
        parser.feed(report)
        self.assertTrue(parser.hrefs)
        self.assertTrue(all(href.startswith("https://example.com/") for href in parser.hrefs))
        self.assertTrue(all(not key.startswith("on") for _, attrs in parser.elements for key, _ in attrs))
        self.assertIn("Content-Security-Policy", report)

    def test_export_defensively_blocks_unsafe_href(self):
        snapshot = self.store.snapshot(self.case)
        snapshot["findings"][0]["source_url"] = "javascript:alert(1)"
        snapshot["entities"].append({"type": "url", "value": "data:text/html,<script>alert(1)</script>", "label": "unsafe"})
        parser = DocumentParser()
        parser.feed(export_html(snapshot).decode("utf-8"))
        self.assertEqual(parser.hrefs, [])

    def test_manual_unsafe_source_url_is_rejected(self):
        for url in ("javascript:alert(1)", "file:///C:/Windows/win.ini", "https://user:password@example.com", "data:text/html,test"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.store.add_finding(self.case, title="Must reject", source_url=url)

    def test_csv_neutralizes_formulas_even_after_whitespace(self):
        for value in ("=1+1", "+cmd", "-1", "@SUM(A1)", "  =HYPERLINK(1)", "\ttext", "\r=cmd"):
            self.assertTrue(csv_safe(value).startswith("'"), value)
        self.assertEqual(csv_safe("ordinary text"), "ordinary text")
        self.store.add_finding(self.case, title="=HYPERLINK(1)", summary="@SUM(A1)")
        rows = list(csv.DictReader(io.StringIO(export_csv(self.store.snapshot(self.case)).decode("utf-8-sig"))))
        formula_row = next(row for row in rows if "HYPERLINK" in row["title"])
        self.assertTrue(formula_row["title"].startswith("'="))
        self.assertTrue(formula_row["summary"].startswith("'@"))

    def test_bundle_roundtrip_preserves_case_extensions_and_evidence(self):
        snapshot = self.store.snapshot(self.case)
        result = load_bundle(export_bundle(snapshot))
        self.assertEqual(result["schema"], "hunter.bundle/v1")
        self.assertEqual(result["producer"], "CaseHunter")
        self.assertEqual(result["notes"][0]["body"], snapshot["notes"][0]["body"])
        self.assertEqual(result["findings"][0]["evidence"], snapshot["findings"][0]["evidence"])

    def test_explicit_legacy_mapping_keeps_original_and_stable_ids(self):
        raw = 'Nombre,ID ATT&CK,MITRE,Descripción\r\nSynthetic actor,G0000,https://example.com,Fictional\r\n'.encode()
        rows = read_legacy(raw, "csv")
        mapping = {"title": "Nombre", "id": "ID ATT&CK", "source_url": "MITRE", "summary": "Descripción"}
        bundle = mapped_bundle(rows, mapping, "APTHunter")
        self.assertEqual(bundle["findings"][0]["id"], "G0000")
        self.assertEqual(bundle["findings"][0]["evidence"]["legacy_record"], rows[0])
        del mapping["id"]
        first = mapped_bundle(rows, mapping, "APTHunter")
        second = mapped_bundle(rows, mapping, "APTHunter")
        self.assertEqual(first["findings"][0]["id"], second["findings"][0]["id"])
        self.store.import_bundle(self.case, bundle)
        self.assertEqual(len(self.store.list_findings(self.case)), 2)

    def test_legacy_json_requires_array_key_and_valid_records(self):
        raw = json.dumps({"results": [{"title": "Synthetic"}]}).encode()
        with self.assertRaises(ValueError):
            read_legacy(raw, "json")
        self.assertEqual(len(read_legacy(raw, "json", "results")), 1)
        for raw in (b'["not object"]', b'{"x":1}'):
            with self.assertRaises(ValueError):
                read_legacy(raw, "json")
        with self.assertRaises(ValueError):
            read_legacy(b"title,title\na,b\n", "csv")
        with self.assertRaises(ValueError):
            mapped_bundle([{"title": "x"}], {}, "legacy")

    def test_timeline_separates_event_observation_and_note(self):
        events = timeline(self.store.snapshot(self.case))
        self.assertEqual({row["type"] for row in events}, {"event_at", "observed_at", "note"})
        self.assertEqual(len(timeline(self.store.snapshot(self.case), "finding")), 2)


if __name__ == "__main__":
    unittest.main()
