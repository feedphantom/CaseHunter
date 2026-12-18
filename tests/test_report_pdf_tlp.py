"""Synthetic, offline tests for the PDF case report and TLP exports."""
import base64
import json
import re
import unittest
import zlib

from casehunter.interchange import export_bundle, export_html
from casehunter.report_pdf import export_pdf
from casehunter.stix_export import export_stix
from casehunter.tlp import DEFAULT_TLP, normalize_tlp
from hunter_common import load_bundle


def pdf_text(data: bytes) -> str:
    """Decompressed PDF content with TJ kerning splits removed."""
    chunks = [data.decode("latin-1", "ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip()
        for candidate in (raw, None):
            try:
                if candidate is None:
                    candidate = base64.a85decode(raw, adobe=True)
                chunks.append(zlib.decompress(candidate)
                              .decode("latin-1", "ignore"))
                break
            except (zlib.error, ValueError):
                continue
    text = "\n".join(chunks)
    # ReportLab splits words in TJ arrays: [(Sin) 20 (verificar)] TJ
    text = re.sub(r"\)\s*-?\d+(?:\.\d+)?\s*\(", "", text)
    return text.replace("\\(", "(").replace("\\)", ")")


def snapshot():
    return {
        "case": {"id": "case-1", "title": "Synthetic case",
                 "description": "Fictional training case.",
                 "status": "open", "priority": "low", "tags": ["demo"],
                 "created_at": "2026-01-01T00:00:00+00:00",
                 "updated_at": "2026-01-02T00:00:00+00:00",
                 "closed_at": ""},
        "findings": [{
            "id": "f1", "title": "Synthetic observation",
            "summary": "Invented.", "source": "CaseHunter demo",
            "source_url": "https://example.com",
            "observed_at": "2026-01-01T12:00:00+00:00",
            "event_at": "2026-01-01T10:00:00+00:00",
            "entity_values": ["example.test", "T1071.001"],
            "severity": "low", "kind": "demo",
            "evidence": {"synthetic": True}, "confidence": "low",
            "validation": "unverified", "producer": "demo",
            "external_id": "f1", "imported_at": ""}],
        "entities": [
            {"id": "e1", "type": "domain", "value": "example.test",
             "label": "Synthetic domain"},
            {"id": "e2", "type": "technique", "value": "T1071.001",
             "label": "Web protocols (synthetic)"}],
        "links": [], "notes": [],
        "attachments": [{
            "filename": "synthetic-evidence.txt", "sha256": "ab" * 32,
            "size_bytes": 42, "content_type": "text/plain",
            "source": "demo", "collected_by": "demo",
            "collected_at": "2026-01-01T00:00:00+00:00",
            "created_at": "2026-01-01T00:00:00+00:00", "finding_id": "f1",
            "description": "", "custody_events": [{
                "created_at": "2026-01-01T00:00:00+00:00",
                "event_type": "added", "actor": "demo", "note": "",
                "event_hash": "cd" * 32, "prev_hash": ""}]}],
    }


class TlpTests(unittest.TestCase):
    def test_normalize_and_default(self):
        self.assertEqual(normalize_tlp(None), DEFAULT_TLP)
        self.assertEqual(normalize_tlp("amber"), "TLP:AMBER")
        self.assertEqual(normalize_tlp("tlp:red"), "TLP:RED")
        self.assertEqual(normalize_tlp("TLP:WHITE"), "TLP:CLEAR")
        with self.assertRaises(ValueError):
            normalize_tlp("TLP:PURPLE")


class PdfReportTests(unittest.TestCase):
    def test_pdf_spanish_with_tlp_unverified_attack_and_annex(self):
        pdf = export_pdf(snapshot(), "es", "TLP:AMBER",
                         generated_at="2026-12-18T09:00:00+00:00")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        text = pdf_text(pdf)
        for needle in ("TLP:AMBER", "Resumen ejecutivo", "example.test",
                       "T1071.001", "Anexo de evidencia", "SHA-256",
                       "ab" * 32, "Limitaciones", "verificar"):
            self.assertIn(needle, text)
        # PDF metadata carries the classification too.
        self.assertIn(b"Keywords (TLP:AMBER", pdf)

    def test_pdf_english_empty_case(self):
        empty = {"case": {"title": "Empty"}, "findings": [],
                 "entities": [], "links": [], "notes": [],
                 "attachments": []}
        text = pdf_text(export_pdf(empty, "en", "TLP:CLEAR"))
        self.assertIn("Executive summary", text)
        self.assertIn("TLP:CLEAR", text)


class TlpExportTests(unittest.TestCase):
    def test_bundle_metadata_and_round_trip(self):
        bundle = json.loads(export_bundle(snapshot(), "TLP:RED"))
        self.assertEqual(bundle["tlp"], "TLP:RED")
        self.assertEqual(bundle["classification"]["standard"],
                         "TLP 2.0 (FIRST)")
        # Older importers keep working: load_bundle preserves the keys.
        self.assertEqual(load_bundle(json.dumps(bundle))["tlp"], "TLP:RED")

    def test_html_banner_and_meta(self):
        html = export_html(snapshot(), "en", "TLP:GREEN").decode("utf-8")
        self.assertIn('content="TLP:GREEN"', html)
        self.assertGreaterEqual(html.count("TLP:GREEN"), 3)

    def test_stix_marking_applied_to_every_object(self):
        stix = json.loads(export_stix(snapshot(), tlp="TLP:AMBER"))
        markings = [o for o in stix["objects"]
                    if o["type"] == "marking-definition"]
        self.assertEqual(len(markings), 1)
        self.assertEqual(markings[0]["name"], "TLP:AMBER")
        self.assertEqual(markings[0]["definition"], {"tlp": "amber"})
        for obj in stix["objects"]:
            if obj["type"] != "marking-definition":
                self.assertEqual(obj["object_marking_refs"],
                                 [markings[0]["id"]])

    def test_stix_clear_maps_to_white_value(self):
        stix = json.loads(export_stix(snapshot(), tlp="TLP:CLEAR"))
        marking = next(o for o in stix["objects"]
                       if o["type"] == "marking-definition")
        self.assertEqual(marking["definition"], {"tlp": "white"})
        self.assertEqual(marking["name"], "TLP:CLEAR")


if __name__ == "__main__":
    unittest.main()
